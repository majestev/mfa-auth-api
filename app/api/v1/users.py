from typing import Annotated

from fastapi import APIRouter, Query, status

from app.api.deps import (
    AuthServiceDep,
    ClientIpDep,
    CurrentUserDep,
    EventRepoDep,
    UserAgentDep,
)
from app.schemas.common import ErrorEnvelope, Page
from app.schemas.users import PasswordChangeRequest, SecurityEventOut, UserPublic

router = APIRouter(prefix="/users", tags=["users"])


@router.get(
    "/me",
    response_model=UserPublic,
    responses={401: {"model": ErrorEnvelope, "description": "Token ausente ou inválido."}},
    summary="Dados do usuário autenticado",
)
async def me(user: CurrentUserDep) -> UserPublic:
    """Retorna os dados públicos do usuário; nenhum campo sensível é exposto."""
    return UserPublic.model_validate(user)


@router.post(
    "/me/password",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {
            "model": ErrorEnvelope,
            "description": "Token ausente/inválido ou senha atual incorreta.",
        },
        422: {"model": ErrorEnvelope, "description": "Nova senha fora da política."},
        429: {"model": ErrorEnvelope, "description": "Rate limit excedido (5/15min)."},
    },
    summary="Troca a senha do usuário autenticado",
)
async def change_password(
    payload: PasswordChangeRequest,
    user: CurrentUserDep,
    service: AuthServiceDep,
    ip_address: ClientIpDep,
    user_agent: UserAgentDep,
) -> None:
    """Exige a senha atual; ao trocar, todos os tokens são revogados (novo login)."""
    await service.change_password(
        user,
        current_password=payload.current_password,
        new_password=payload.new_password,
        ip_address=ip_address,
        user_agent=user_agent,
    )


@router.get(
    "/me/security-events",
    response_model=Page[SecurityEventOut],
    responses={401: {"model": ErrorEnvelope, "description": "Token ausente ou inválido."}},
    summary="Trilha de auditoria do próprio usuário",
)
async def security_events(
    user: CurrentUserDep,
    events: EventRepoDep,
    page: Annotated[int, Query(ge=1, description="Página (1-based).")] = 1,
    size: Annotated[int, Query(ge=1, le=100, description="Itens por página.")] = 20,
) -> Page[SecurityEventOut]:
    """Eventos de segurança do usuário, mais recentes primeiro, paginados."""
    items, total = await events.list_for_user(user.id, page=page, size=size)
    return Page.build(
        items=[SecurityEventOut.model_validate(item) for item in items],
        total=total,
        page=page,
        size=size,
    )
