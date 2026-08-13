# Documentação

Guia de leitura da documentação do projeto.

| Documento | O que cobre |
| --------- | ----------- |
| [architecture.md](architecture.md) | Camadas, ciclo de vida de uma requisição, fluxos de autenticação, modelo de dados, estado no Redis e os principais trade-offs de projeto. |
| [api.md](api.md) | Referência completa dos endpoints: payloads, respostas, códigos de erro e limites de requisição. |
| [security.md](security.md) | Modelo de segurança: senhas, JWTs, TOTP e anti-replay, recovery codes, anti-enumeração, auditoria e recomendações de deploy. |

Para instalação, execução e o fluxo completo via curl, comece pelo
[README](../README.md) na raiz. A documentação interativa da API fica em
`/docs` (Swagger) e `/redoc` com a aplicação rodando.
