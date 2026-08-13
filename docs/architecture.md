# Arquitetura

## Visão geral

A aplicação é uma API de autenticação com segundo fator TOTP. Três dependências
de runtime: PostgreSQL (dados duráveis), Redis (estado volátil) e o próprio
processo ASGI (uvicorn). Não há tarefas em background nem filas; tudo acontece
no ciclo da requisição.

```mermaid
flowchart TB
    C[Cliente] --> SH[SecurityHeadersMiddleware]
    SH --> RID[RequestIDMiddleware]
    RID --> R["Rotas api/v1 (FastAPI)"]
    R --> D["deps.py (injeção via Depends)"]
    D --> S["Serviços (Auth, Mfa, Token)"]
    S --> REP[Repositórios]
    REP --> PG[(PostgreSQL)]
    S --> RD[(Redis)]
```

## Camadas e regra de dependência

O fluxo de dependência tem uma direção só:

```text
rotas  ->  serviços  ->  repositórios  ->  modelos
```

- **Rotas** (`app/api/v1/`): validam entrada/saída com schemas Pydantic e
  delegam para os serviços. Nunca tocam o ORM.
- **Serviços** (`app/services/`): concentram os casos de uso. Recebem
  repositórios, Redis, limiter e cifra pelo construtor e não importam nada de
  `fastapi`; dá para exercitá-los em teste sem montar HTTP.
- **Repositórios** (`app/repositories/`): única camada que fala com o
  SQLAlchemy.
- **Modelos** (`app/database/models.py`): tabelas e nada além disso.

A montagem de tudo acontece em `app/api/deps.py`. A autenticação é uma
dependency (`Depends`) declarada rota a rota, não um middleware global: fica
explícito o que exige token, e uma rota esquecida falha fechado (401) em vez de
ficar pública por omissão.

## Ciclo de vida de uma requisição

1. `SecurityHeadersMiddleware` (o mais externo) vai carimbar a resposta com
   `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` e, nas rotas
   de auth/MFA, `Cache-Control: no-store`.
2. `RequestIDMiddleware` aceita um `X-Request-ID` válido do cliente ou gera um
   UUID4, injeta o valor no contexto do structlog e devolve o header na
   resposta. Ele também é a última barreira de erro: exceções não tratadas
   viram o envelope 500 padrão ainda dentro do middleware, porque o handler
   nativo do Starlette roda fora da pilha e perderia o request_id e os headers.
3. `get_db` abre uma sessão por requisição: commit se tudo deu certo, rollback
   se algo levantou exceção.
4. A rota resolve suas dependencies (usuário autenticado, serviços, rate limit
   por IP quando aplicável) e chama o serviço.
5. Erros de domínio (`AppError`) viram respostas com o envelope
   `{"error": {"code", "message"}, "request_id"}` nos handlers globais.

Exceção deliberada ao item 3: a trilha de auditoria
(`AuthEventRepository.record`) faz commit próprio. Um login com senha errada
precisa ficar registrado mesmo com a requisição terminando em 401 e rollback.
O custo são duas transações nos caminhos de falha; perder auditoria seria pior.

## Fluxos de autenticação

### Login sem MFA

```mermaid
sequenceDiagram
    participant C as Cliente
    participant A as API
    participant P as PostgreSQL
    participant R as Redis
    C->>A: POST /auth/login {email, senha}
    A->>R: rate limit (IP+email)
    A->>P: busca usuário, verifica Argon2id
    A-->>C: 200 {access_token, refresh_token}
```

### Login com MFA

```mermaid
sequenceDiagram
    participant C as Cliente
    participant A as API
    participant R as Redis
    C->>A: POST /auth/login {email, senha}
    A->>R: cria session mfa:session:{token} (TTL 300s, attempts=0)
    A-->>C: 200 {mfa_required, session_token}
    C->>A: POST /mfa/login {session_token, code}
    A->>R: valida session e tentativas
    A->>A: valida TOTP (janela T-1..T+1) e anti-replay
    A->>R: consome a session (single-use)
    A-->>C: 200 {access_token, refresh_token}
```

Cinco códigos errados invalidam a session; o cliente precisa refazer o login.
O código TOTP validado grava o timestep em `mfa_configs.last_used_timestep`, e
qualquer código de timestep menor ou igual é rejeitado dali em diante. Isso
vale para todos os fluxos que aceitam TOTP (confirmação, login, disable,
regeneração de recovery codes).

### Refresh e detecção de reuso

Cada `POST /auth/refresh` emite um par novo e coloca o `jti` do refresh usado
na blacklist. Se um refresh já rotacionado for reapresentado, o serviço trata
como suspeita de roubo: incrementa `users.token_version` e responde 401. Como
todo token carrega a claim `token_version` e ela é conferida em cada uso, todos
os tokens vivos do usuário morrem de uma vez, inclusive os da sessão legítima.
Na dúvida, desloga todo mundo.

## Modelo de dados

| Tabela | Papel | Pontos de atenção |
| ------ | ----- | ----------------- |
| `users` | Conta, hash Argon2id, `uuid` (o `sub` dos JWTs), `token_version` | Email único e lowercase; username case-sensitive |
| `mfa_configs` | 1:1 com users; secret cifrado, algoritmo/dígitos/período, `confirmed_at`, `last_used_timestep` | `confirmed_at IS NULL` significa adesão pendente |
| `mfa_recovery_codes` | Um registro por código; só o digest HMAC vai ao banco | `used_at` marca consumo (single-use) |
| `auth_events` | Trilha de auditoria | `metadata` (JSONB) nunca carrega dado sensível |

Migrações com Alembic (`alembic/versions/`). As PKs são `BIGINT` com variante
`INTEGER` para o SQLite dos testes, e o `metadata` é `JSONB` no PostgreSQL com
variante `JSON` genérica, pelo mesmo motivo.

## Estado no Redis

| Chave | Conteúdo | TTL |
| ----- | -------- | --- |
| `jwt:blacklist:{jti}` | marcador de token revogado | vida restante do token |
| `mfa:session:{token}` | hash com `user_id` e `attempts` | 300 s |
| `rl:count:{escopo}` | contador da janela de rate limit | janela do escopo |
| `rl:block:{escopo}` | bloqueio pós-limite (login) | 900 s |

Não existe tabela de blacklist nem job de limpeza: tudo expira sozinho. O
Redis é dependência dura de propósito. Sem ele a API não sobe (o lifespan
verifica) e o `/health` responde 503 indicando qual dependência caiu. Uma
blacklist "best effort" seria pior do que indisponibilidade explícita.

## Rate limiting

Janela fixa com `INCR` + `EXPIRE` (`app/core/rate_limit.py`): O(1) por
requisição e fácil de auditar. O pior caso teórico é um burst de até 2x o
limite na virada da janela; com limites de 3 a 10 tentativas isso segue
inofensivo, e não justifica o custo de uma janela deslizante. O login tem um
comportamento extra: exceder o limite cria um bloqueio dedicado de 15 minutos
que segura até a senha correta. Toda resposta 429 leva `Retry-After`.

## Estratégia de testes

- O banco vem de `TEST_DATABASE_URL`. No CI ela aponta para um PostgreSQL 16
  real (é onde o gate de cobertura de 90% roda); sem a variável, a suíte cai
  para SQLite via aiosqlite e roda em qualquer máquina sem Docker.
- Redis é sempre `fakeredis`; cobre TTL, HINCRBY e expiração sem infraestrutura.
- `freezegun` controla o relógio: é o que permite testar replay de TOTP,
  expiração de session e refresh vencido de forma determinística.
- O cliente HTTP usa `ASGITransport(raise_app_exceptions=False)` para dar para
  assertar sobre a resposta 500 padronizada.
- Detalhe de configuração que custou tempo: o coverage usa `core = "sysmon"`
  no `pyproject.toml`. O core padrão (settrace) perde linhas de corrotinas
  intercaladas com os greenlets do SQLAlchemy async e a cobertura aparecia uns
  12 pontos menor do que a real.

## Trade-offs assumidos

- **HS256 com segredos separados** para access e refresh, em vez de chaves
  assimétricas: só existe um emissor e um validador. Se outros serviços um dia
  precisarem validar tokens localmente, migrar para RS256/EdDSA.
- **pwdlib/Argon2id** em vez de Passlib: Passlib está sem manutenção e quebra
  com Python 3.13 e bcrypt >= 4.
- **IP do socket** (`request.client.host`) como chave de rate limit, nunca
  `X-Forwarded-For` cru: o header é forjável. Atrás de proxy, use
  `uvicorn --proxy-headers --forwarded-allow-ips=...`, que reescreve o escopo
  ASGI na borda.
- **uv + ruff + mypy strict**: lockfile determinístico, uma ferramenta só para
  lint e formatação, e tipagem estrita porque em código de autenticação um
  `None` inesperado vira incidente.
