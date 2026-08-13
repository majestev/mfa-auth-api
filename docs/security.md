# Modelo de segurança

O que a API protege, como protege e quais limites assumimos. Referências de
código apontam para onde cada mecanismo vive.

## Senhas

- Hash com **Argon2id** (`pwdlib`, parâmetros padrão da biblioteca), em
  `app/core/security.py`.
- Política alinhada ao NIST 800-63B: mínimo de 12 e máximo de 128 caracteres,
  senha diferente do email e do username, sem regras de classes de caracteres.
  Violações respondem 422 com o código único `weak_password`.
- A verificação custa dezenas de ms por design; é isso que torna força bruta
  online cara e viabiliza o hash dummy descrito abaixo.

## Anti-enumeração no login

O login responde `401 invalid_credentials` para usuário inexistente, senha
errada e conta desativada, sem distinção de corpo nem de tempo: quando o email
não existe, uma verificação Argon2 descartável roda mesmo assim para o tempo de
resposta ficar parecido com o do caminho de senha errada.

No `/auth/register` o 409 explícito ficou (a UX precisa dizer que o email já
está em uso); a enumeração ali é contida pelo limite de 3 registros por hora
por IP. O suporte distingue os casos pela trilha `auth_events`, onde o motivo
real fica nos metadados.

## Tokens (JWT)

- HS256 com **segredos distintos** para access (15 min) e refresh (7 dias).
- Claims mínimas: `sub` (uuid do usuário), `jti`, `iat`, `exp`, `type` e
  `token_version`. Tipo e versão são conferidos em todo uso
  (`app/core/jwt.py`, `app/services/token_service.py`).
- **Rotação de refresh**: cada uso emite um par novo e coloca o `jti` antigo na
  blacklist do Redis, com TTL igual à vida restante do token.
- **Detecção de roubo**: reapresentar um refresh já rotacionado incrementa
  `users.token_version` e responde 401. Todos os tokens vivos do usuário morrem
  juntos, incluindo os da sessão legítima. Na dúvida, desloga todo mundo.
- **Logout** revoga o par atual (access do header, refresh do body). O refresh
  precisa ser do mesmo usuário; caso contrário, 401 sem revogar nada.
- **Troca de senha** (`POST /users/me/password`) exige a senha atual e
  incrementa `token_version`, revogando todos os tokens do usuário em todos os
  dispositivos de uma vez.
- Os 401 de token levam `WWW-Authenticate: Bearer`.

Trade-off assumido: HS256 amarra emissão e validação ao mesmo segredo. Vale
enquanto só esta API valida tokens; numa malha de serviços, migre para chaves
assimétricas.

## TOTP

- RFC 6238 com default SHA1, 6 dígitos e período de 30 s (o de máxima
  compatibilidade entre autenticadores); SHA256/SHA512, 8 dígitos e 60 s são
  aceitos por configuração do usuário.
- Janela de tolerância de 1 período (aceita T-1, T e T+1) para desvio de
  relógio, com comparação via `hmac.compare_digest`.
- **Anti-replay**: a validação identifica qual timestep casou e rejeita
  qualquer código de timestep menor ou igual a
  `mfa_configs.last_used_timestep`. O campo é atualizado em toda validação
  bem-sucedida (confirmação, login, disable, regeneração). Consequência
  visível: cada código vale exatamente uma vez, e logo após confirmar o MFA é
  preciso esperar a próxima janela de 30 s para logar.
- O **secret é cifrado com Fernet** antes de ir ao banco. `FERNET_KEYS` aceita
  múltiplas chaves separadas por vírgula e o `MultiFernet` cifra com a primeira
  e decifra com todas, permitindo rotação de chave sem downtime (gere a nova e
  coloque na frente da antiga). O secret é decifrado num único ponto
  (`MfaService._match_code`), nunca é logado e a API só o devolve em claro na
  resposta do `/mfa/enable`, antes da confirmação.

## Session do fluxo MFA

Entre a senha e o segundo fator existe um token opaco
(`secrets.token_urlsafe(32)`), guardado como hash no Redis com `user_id` e
contador de tentativas. TTL de 5 minutos, single-use, e cinco códigos errados
invalidam a session. Nenhum JWT existe antes do segundo fator ser validado.

## Recovery codes

- Dez códigos por usuário, `secrets.token_hex(8)` no formato
  `XXXX-XXXX-XXXX-XXXX`, exibidos uma única vez.
- No banco fica só `HMAC-SHA256(código normalizado, pepper)`, com o pepper
  derivado do `SECRET_KEY` via HMAC. O digest determinístico permite lookup
  direto pelo índice único; sem o `SECRET_KEY`, um dump da tabela não serve
  para nada.
- Single-use (`used_at`), com invalidação individual e contagem de restantes.
  A comparação normaliza caixa, hífens e espaços.
- Trocar o `SECRET_KEY` invalida todos os recovery codes existentes; os
  usuários precisam regenerá-los.

## Rate limiting

Janela fixa em Redis com `Retry-After` em toda resposta 429. Limites por rota
na [referência da API](api.md#rate-limits). O login soma um bloqueio dedicado
de 15 minutos ao exceder o limite, segurando inclusive a senha correta.

A chave de IP vem do socket (`request.client.host`), nunca de
`X-Forwarded-For` cru, que é forjável e permitiria burlar todos os limites.
Atrás de proxy reverso, configure a borda:
`uvicorn --proxy-headers --forwarded-allow-ips=<ips-do-proxy>`.

## Cabeçalhos e transporte

- Toda resposta: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `X-Request-ID`.
- Rotas de auth e MFA: `Cache-Control: no-store`.
- CORS desabilitado por padrão; habilite por env (`CORS_ORIGINS`) apenas para
  as origens necessárias.
- TLS é responsabilidade da borda (proxy/ingress); não termine TLS na
  aplicação.

## Auditoria e logs

- Todo evento de segurança é logado (structlog, JSON) **e** persistido em
  `auth_events`, com IP, user agent e metadados não sensíveis. O usuário
  enxerga a própria trilha em `GET /users/me/security-events`.
- Nunca vão para log nem para a trilha: senhas, códigos TOTP, recovery codes,
  secrets e tokens completos. De token, no máximo os 8 primeiros caracteres do
  `jti`, para correlação.
- Erros 500 respondem mensagem genérica com `request_id`; o stack trace fica
  restrito ao log.

## Limites conhecidos

- A cifra dos secrets TOTP protege contra vazamento do banco, não contra um
  atacante com acesso simultâneo ao banco e às variáveis de ambiente. Proteja
  o ambiente de execução; se o requisito subir, a interface `SecretCipher` é o
  ponto de troca por um KMS.
- Perder o Redis derruba a API (decisão consciente: melhor indisponível do que
  autenticando sem blacklist e sem rate limit). Revogações pendentes se perdem
  com ele; a mitigação é o access token viver só 15 minutos.
- Não há verificação de email, reset de senha nem WebAuthn; estão fora do
  escopo atual do projeto.
