from fastapi import APIRouter, Depends, status

from app.api.deps import (
    ClientIpDep,
    CurrentUserDep,
    MfaServiceDep,
    UserAgentDep,
    rate_limit_by_ip,
)
from app.schemas.auth import TokenPairResponse
from app.schemas.common import ErrorEnvelope
from app.schemas.mfa import (
    MFADisableRequest,
    MFAEnableRequest,
    MFAEnableResponse,
    MFALoginRequest,
    MFARecoveryLoginResponse,
    MFARecoveryRequest,
    MFARegenerateRequest,
    MFAStatusResponse,
    MFAVerifyEnableRequest,
    RecoveryCodesResponse,
)

router = APIRouter(prefix="/mfa", tags=["mfa"])

_mfa_login_ip_rate_limit = rate_limit_by_ip(
    "mfa:login",
    lambda s: s.rate_limit_mfa_login_ip_limit,
    lambda s: s.rate_limit_mfa_login_ip_window_seconds,
)


@router.post(
    "/enable",
    response_model=MFAEnableResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Token ausente ou inválido."},
        409: {"model": ErrorEnvelope, "description": "MFA já habilitado."},
        429: {"model": ErrorEnvelope, "description": "Rate limit excedido (5/15min)."},
    },
    summary="Inicia a adesão ao MFA",
)
async def enable(
    user: CurrentUserDep,
    service: MfaServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
    payload: MFAEnableRequest | None = None,
) -> MFAEnableResponse:
    """Gera o secret (cifrado em repouso) e retorna otpauth URI + QR code em Base64."""
    params = payload if payload is not None else MFAEnableRequest()
    enrollment = await service.enable(
        user,
        algorithm=params.algorithm,
        digits=params.digits,
        period=params.period,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return MFAEnableResponse(
        secret=enrollment.secret,
        otpauth_uri=enrollment.otpauth_uri,
        qr_code_base64=enrollment.qr_code_base64,
    )


@router.post(
    "/verify-enable",
    response_model=RecoveryCodesResponse,
    responses={
        400: {"model": ErrorEnvelope, "description": "Nenhuma configuração pendente."},
        401: {"model": ErrorEnvelope, "description": "Código inválido."},
        409: {"model": ErrorEnvelope, "description": "MFA já habilitado."},
        429: {"model": ErrorEnvelope, "description": "Rate limit excedido (5/15min)."},
    },
    summary="Confirma a adesão ao MFA",
)
async def verify_enable(
    payload: MFAVerifyEnableRequest,
    user: CurrentUserDep,
    service: MfaServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
) -> RecoveryCodesResponse:
    """Valida o código, ativa o MFA e retorna os 10 recovery codes (única exibição)."""
    codes = await service.verify_enable(
        user, code=payload.code, ip_address=ip_address, user_agent=user_agent
    )
    return RecoveryCodesResponse(recovery_codes=codes)


@router.post(
    "/login",
    response_model=TokenPairResponse,
    dependencies=[Depends(_mfa_login_ip_rate_limit)],
    responses={
        401: {"model": ErrorEnvelope, "description": "Session ou código inválidos."},
        429: {"model": ErrorEnvelope, "description": "Rate limit excedido (10/min por IP)."},
    },
    summary="Conclui o login com código TOTP",
)
async def mfa_login(
    payload: MFALoginRequest,
    service: MfaServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
) -> TokenPairResponse:
    """Valida session (single-use, 5 tentativas) e TOTP (anti-replay); emite os JWTs."""
    pair = await service.login_with_totp(
        session_token=payload.session_token,
        code=payload.code,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return TokenPairResponse(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
        expires_in=pair.expires_in,
    )


@router.post(
    "/recovery",
    response_model=MFARecoveryLoginResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Session ou recovery code inválidos."},
        429: {"model": ErrorEnvelope, "description": "Rate limit excedido (3/hora)."},
    },
    summary="Conclui o login com recovery code",
)
async def mfa_recovery(
    payload: MFARecoveryRequest,
    service: MfaServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
) -> MFARecoveryLoginResponse:
    """Consome o recovery code e a session; retorna JWTs + códigos restantes."""
    pair, remaining = await service.login_with_recovery_code(
        session_token=payload.session_token,
        recovery_code=payload.recovery_code,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return MFARecoveryLoginResponse(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
        expires_in=pair.expires_in,
        recovery_codes_remaining=remaining,
    )


@router.post(
    "/disable",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        400: {"model": ErrorEnvelope, "description": "MFA não habilitado."},
        401: {"model": ErrorEnvelope, "description": "Senha ou código inválidos."},
        429: {"model": ErrorEnvelope, "description": "Rate limit excedido (5/15min)."},
    },
    summary="Desabilita o MFA",
)
async def disable(
    payload: MFADisableRequest,
    user: CurrentUserDep,
    service: MfaServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
) -> None:
    """Exige senha e código TOTP válidos; apaga config e recovery codes."""
    await service.disable(
        user,
        password=payload.password,
        code=payload.code,
        ip_address=ip_address,
        user_agent=user_agent,
    )


@router.post(
    "/recovery/regenerate",
    response_model=RecoveryCodesResponse,
    responses={
        400: {"model": ErrorEnvelope, "description": "MFA não habilitado."},
        401: {"model": ErrorEnvelope, "description": "Senha ou código inválidos."},
        429: {"model": ErrorEnvelope, "description": "Rate limit excedido (5/15min)."},
    },
    summary="Regenera os recovery codes",
)
async def regenerate_recovery_codes(
    payload: MFARegenerateRequest,
    user: CurrentUserDep,
    service: MfaServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
) -> RecoveryCodesResponse:
    """Invalida todos os códigos antigos e retorna 10 novos, exibidos uma única vez."""
    codes = await service.regenerate_recovery_codes(
        user,
        password=payload.password,
        code=payload.code,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return RecoveryCodesResponse(recovery_codes=codes)


@router.get(
    "/status",
    response_model=MFAStatusResponse,
    responses={401: {"model": ErrorEnvelope, "description": "Token ausente ou inválido."}},
    summary="Estado atual do MFA",
)
async def mfa_status(user: CurrentUserDep, service: MfaServiceDep) -> MFAStatusResponse:
    """Retorna o estado do MFA do usuário; o secret nunca é exposto."""
    result = await service.status(user)
    return MFAStatusResponse(
        enabled=result.enabled,
        algorithm=result.algorithm,
        digits=result.digits,
        period=result.period,
        recovery_codes_remaining=result.recovery_codes_remaining,
        confirmed_at=result.confirmed_at,
    )
