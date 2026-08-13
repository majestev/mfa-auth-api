from fastapi import APIRouter, Depends, status

from app.api.deps import (
    AuthContextDep,
    AuthServiceDep,
    ClientIpDep,
    TokenServiceDep,
    UserAgentDep,
    rate_limit_by_ip,
)
from app.schemas.auth import (
    LoginRequest,
    LogoutRequest,
    MFAChallengeResponse,
    RefreshRequest,
    RegisterRequest,
    TokenPairResponse,
)
from app.schemas.common import ErrorEnvelope
from app.schemas.users import UserPublic
from app.services.auth_service import MfaChallenge

router = APIRouter(prefix="/auth", tags=["auth"])

_register_rate_limit = rate_limit_by_ip(
    "auth:register",
    lambda s: s.rate_limit_register_limit,
    lambda s: s.rate_limit_register_window_seconds,
)


@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    response_model=UserPublic,
    dependencies=[Depends(_register_rate_limit)],
    responses={
        409: {"model": ErrorEnvelope, "description": "Email ou username já cadastrado."},
        422: {"model": ErrorEnvelope, "description": "Entrada inválida ou senha fraca."},
        429: {"model": ErrorEnvelope, "description": "Rate limit excedido (3/hora por IP)."},
    },
    summary="Cria uma conta de usuário",
)
async def register(
    payload: RegisterRequest,
    service: AuthServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
) -> UserPublic:
    """Valida email, username e política de senha; retorna os dados públicos do usuário."""
    user = await service.register(
        email=payload.email,
        username=payload.username,
        password=payload.password,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return UserPublic.model_validate(user)


@router.post(
    "/login",
    response_model=TokenPairResponse | MFAChallengeResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Credenciais inválidas (código genérico)."},
        429: {"model": ErrorEnvelope, "description": "Rate limit excedido (5/15min por IP+email)."},
    },
    summary="Autentica com email e senha",
)
async def login(
    payload: LoginRequest,
    service: AuthServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
) -> TokenPairResponse | MFAChallengeResponse:
    """Sem MFA retorna o par de JWTs; com MFA retorna `mfa_required` + `session_token`."""
    result = await service.login(
        email=payload.email,
        password=payload.password,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    if isinstance(result, MfaChallenge):
        return MFAChallengeResponse(
            session_token=result.session_token, expires_in=result.expires_in
        )
    return TokenPairResponse(
        access_token=result.access_token,
        refresh_token=result.refresh_token,
        expires_in=result.expires_in,
    )


@router.post(
    "/refresh",
    response_model=TokenPairResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Refresh inválido, expirado ou reutilizado."},
    },
    summary="Rotaciona o refresh token",
)
async def refresh(
    payload: RefreshRequest,
    tokens: TokenServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
) -> TokenPairResponse:
    """Cada uso emite um novo par; reuso de refresh rotacionado revoga todos."""
    pair = await tokens.rotate_refresh_token(
        payload.refresh_token, ip_address=ip_address, user_agent=user_agent
    )
    return TokenPairResponse(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
        expires_in=pair.expires_in,
    )


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {"model": ErrorEnvelope, "description": "Access ou refresh token inválidos."},
    },
    summary="Revoga o par de tokens atual",
)
async def logout(
    payload: LogoutRequest,
    context: AuthContextDep,
    tokens: TokenServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
) -> None:
    """Blacklist do `jti` do access e do refresh, com TTL igual à vida restante."""
    await tokens.logout(
        user=context.user,
        access_payload=context.payload,
        refresh_token=payload.refresh_token,
        ip_address=ip_address,
        user_agent=user_agent,
    )
