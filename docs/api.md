# Referência da API

Base: `http://localhost:8000/api/v1`. Toda requisição com body usa
`Content-Type: application/json`. Rotas marcadas com "Bearer" exigem o header
`Authorization: Bearer <access_token>`.

A documentação interativa (Swagger em `/docs`, Redoc em `/redoc`) traz exemplos
de todos os schemas; esta página é a visão de consulta rápida.

## Convenções

### Envelope de erro

Todo erro, de 401 a 500, tem o mesmo formato:

```json
{
  "error": {
    "code": "invalid_credentials",
    "message": "Credenciais inválidas."
  },
  "request_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6"
}
```

O `code` é o contrato estável para máquinas; a `message` é para humanos e pode
mudar. O `request_id` também volta no header `X-Request-ID` de toda resposta e
serve para correlacionar com os logs.

### Códigos de erro

| Código | HTTP | Quando |
| ------ | ---- | ------ |
| `invalid_credentials` | 401 | Email, senha ou conta inválidos no login (proposital e indistinguível) |
| `invalid_token` | 401 | JWT ausente, malformado, expirado, revogado ou de tipo/versão errados |
| `inactive_user` | 401 | Token válido de usuário desativado |
| `invalid_session` | 401 | Session MFA inexistente, expirada, consumida ou com tentativas esgotadas |
| `invalid_mfa_code` | 401 | Código TOTP errado, expirado ou reutilizado |
| `invalid_recovery_code` | 401 | Recovery code inexistente ou já usado |
| `already_registered` | 409 | Email ou username já cadastrado |
| `mfa_already_enabled` | 409 | Adesão ao MFA já confirmada |
| `mfa_not_enabled` | 400 | Operação exige MFA ativo |
| `mfa_not_pending` | 400 | `verify-enable` sem adesão iniciada |
| `weak_password` | 422 | Senha fora da política |
| `validation_error` | 422 | Payload inválido (schema) |
| `rate_limit_exceeded` | 429 | Limite excedido; ver header `Retry-After` |
| `internal_error` | 500 | Falha inesperada; detalhes só no log, nunca na resposta |

### Rate limits

| Rota | Chave | Limite | Ao exceder |
| ---- | ----- | ------ | ---------- |
| `POST /auth/register` | IP | 3/hora | 429 |
| `POST /auth/login` | IP + email | 5/15 min | 429 e bloqueio de 15 min |
| `POST /mfa/login` | session | 5 tentativas | session invalidada (401) |
| `POST /mfa/login` | IP | 10/min | 429 |
| `POST /mfa/enable` | usuário | 5/15 min | 429 |
| `POST /mfa/verify-enable` | usuário | 5/15 min | 429 |
| `POST /mfa/recovery` | IP + email | 3/hora | 429 |
| `POST /mfa/disable` | usuário | 5/15 min | 429 |
| `POST /mfa/recovery/regenerate` | usuário | 5/15 min | 429 |
| `POST /users/me/password` | usuário | 5/15 min | 429 |

Limites configuráveis por variável de ambiente (tabela no README).

### Paginação

Listagens paginadas aceitam `?page=` (1-based) e `?size=` (1 a 100, padrão 20)
e respondem:

```json
{ "items": [], "total": 42, "page": 1, "size": 20, "pages": 3 }
```

## Autenticação

### POST /auth/register

Cria uma conta. Email é normalizado para lowercase; username segue
`^[a-zA-Z0-9_]{3,50}$`; a senha precisa ter de 12 a 128 caracteres e ser
diferente do email e do username.

```json
// request
{ "email": "ada@example.com", "username": "ada_lovelace", "password": "correct-horse-battery-staple" }

// 201
{ "uuid": "3fa85f64-...", "email": "ada@example.com", "username": "ada_lovelace",
  "is_active": true, "mfa_enabled": false, "created_at": "2026-07-10T12:00:00Z" }
```

Erros: 409 `already_registered`, 422 `weak_password`/`validation_error`, 429.

### POST /auth/login

Autentica email e senha. A resposta depende do estado do MFA.

Sem MFA (200):

```json
{ "access_token": "eyJ...", "refresh_token": "eyJ...", "token_type": "bearer", "expires_in": 900 }
```

Com MFA habilitado (200): nenhum JWT é emitido; o cliente recebe um desafio
para concluir em `/mfa/login` ou `/mfa/recovery` dentro de 5 minutos.

```json
{ "mfa_required": true, "session_token": "hQ3v...", "expires_in": 300 }
```

Erros: 401 `invalid_credentials` (sempre genérico), 429.

### POST /auth/refresh

Rotaciona o refresh token: o antigo é revogado e um par novo é emitido.
Reapresentar um refresh já rotacionado é tratado como roubo e revoga todos os
tokens do usuário.

```json
// request
{ "refresh_token": "eyJ..." }

// 200: mesmo formato do login sem MFA
```

Erros: 401 `invalid_token`.

### POST /auth/logout (Bearer)

Revoga o par atual: o access do header e o refresh do body entram na blacklist
pelo tempo de vida que ainda tiverem. O refresh precisa pertencer ao mesmo
usuário do access.

```json
// request
{ "refresh_token": "eyJ..." }
```

Resposta: 204 sem body. Erros: 401 `invalid_token`.

## Usuário

### GET /users/me (Bearer)

Dados públicos do usuário autenticado (mesmo formato do 201 do registro).
Nenhum campo sensível é exposto.

### POST /users/me/password (Bearer)

Troca a senha do usuário autenticado. Exige a senha atual; a nova passa pela
mesma política do registro. Ao trocar, `token_version` é incrementado e
**todos** os tokens emitidos até ali (access e refresh, em qualquer
dispositivo) são revogados: é preciso autenticar de novo.

```json
// request
{ "current_password": "correct-horse-battery-staple", "new_password": "an-even-longer-passphrase-42" }
```

Resposta: 204 sem body. Erros: 401 `invalid_credentials`/`invalid_token`,
422 `weak_password`, 429.

### GET /users/me/security-events (Bearer)

Trilha de auditoria do próprio usuário, mais recente primeiro, paginada.

```json
// 200
{
  "items": [
    { "event": "auth.login.success", "ip_address": "203.0.113.10",
      "user_agent": "curl/8.5.0", "metadata": null,
      "created_at": "2026-07-10T12:00:00Z" }
  ],
  "total": 12, "page": 1, "size": 20, "pages": 1
}
```

Eventos possíveis: `user.registered`, `user.password_changed`,
`auth.login.success`, `auth.login.failed`, `auth.password_change.failed`,
`auth.mfa.challenge_issued`, `auth.mfa.success`, `auth.mfa.failed`,
`auth.mfa.replay_detected`, `mfa.enabled`, `mfa.disabled`, `mfa.recovery.used`,
`mfa.recovery.regenerated`, `token.refreshed`, `token.reuse_detected`,
`auth.logout`, `rate_limit.exceeded`.

## MFA

### POST /mfa/enable (Bearer)

Inicia a adesão: gera um secret novo (guardado cifrado, com a confirmação
pendente) e devolve o material de provisionamento. É a única resposta da API
em que o secret aparece em claro. Repetir a chamada antes de confirmar
sobrescreve a adesão pendente com um secret novo; depois de confirmada, 409.

Body opcional para customizar o TOTP:

```json
{ "algorithm": "SHA1", "digits": 6, "period": 30 }
```

`algorithm`: `SHA1` | `SHA256` | `SHA512`; `digits`: 6 | 8; `period`: 30 | 60.
Atenção: apps como o Google Authenticator ignoram parâmetros fora do padrão
SHA1/6/30 e passam a gerar códigos errados em silêncio.

```json
// 200
{
  "secret": "JBSWY3DPEHPK3PXP...",
  "otpauth_uri": "otpauth://totp/MFA%20Auth%20API%3Aada%40example.com?secret=...&issuer=MFA%20Auth%20API&algorithm=SHA1&digits=6&period=30",
  "qr_code_base64": "iVBORw0KGgo..."
}
```

Erros: 401, 409 `mfa_already_enabled`, 429.

### POST /mfa/verify-enable (Bearer)

Confirma a adesão com um código do autenticador. Ativa o MFA e devolve os 10
recovery codes; eles não podem ser recuperados depois, só regenerados.

```json
// request
{ "code": "123456" }

// 200
{ "recovery_codes": ["A1B2-C3D4-E5F6-A7B8", "..."] }
```

Erros: 400 `mfa_not_pending`, 401 `invalid_mfa_code`, 409, 429.

### POST /mfa/login

Conclui o login iniciado em `/auth/login`. A session é single-use e aceita no
máximo 5 códigos errados. Um código TOTP nunca vale duas vezes: reuso é
rejeitado mesmo dentro da janela de validade.

```json
// request
{ "session_token": "hQ3v...", "code": "123456" }

// 200: par de JWTs, mesmo formato do login sem MFA
```

Erros: 401 `invalid_session`/`invalid_mfa_code`, 429.

### POST /mfa/recovery

Alternativa ao `/mfa/login` para quem perdeu o autenticador: consome um
recovery code (e a session) e devolve os JWTs. O código é aceito com ou sem
hífens, em qualquer caixa.

```json
// request
{ "session_token": "hQ3v...", "recovery_code": "A1B2-C3D4-E5F6-A7B8" }

// 200
{ "access_token": "eyJ...", "refresh_token": "eyJ...", "token_type": "bearer",
  "expires_in": 900, "recovery_codes_remaining": 9 }
```

Erros: 401 `invalid_session`/`invalid_recovery_code`, 429.

### POST /mfa/disable (Bearer)

Desabilita o MFA. Exige a senha e um código TOTP válidos; apaga a configuração
e todos os recovery codes.

```json
// request
{ "password": "correct-horse-battery-staple", "code": "123456" }
```

Resposta: 204. Erros: 400 `mfa_not_enabled`, 401
`invalid_credentials`/`invalid_mfa_code`, 429.

### POST /mfa/recovery/regenerate (Bearer)

Invalida todos os recovery codes e gera 10 novos (mesma resposta do
`verify-enable`). Exige senha e código TOTP válidos.

### GET /mfa/status (Bearer)

```json
// 200
{ "enabled": true, "algorithm": "SHA1", "digits": 6, "period": 30,
  "recovery_codes_remaining": 10, "confirmed_at": "2026-07-10T12:00:00Z" }
```

Sem adesão, `enabled` é `false` e os campos de configuração vêm nulos.

## Infra

### GET /health

Disponível em `/api/v1/health` e também na raiz (`/health`), onde o
HEALTHCHECK do Docker consulta. Responde 200 com tudo saudável, 503 se banco
ou Redis estiverem fora:

```json
{ "status": "ok", "database": "ok", "redis": "ok" }
```
