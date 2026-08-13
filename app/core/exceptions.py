from collections.abc import Mapping

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.middleware.request_id import get_request_id

_HTTP_ERROR_CODES = {
    status.HTTP_401_UNAUTHORIZED: "unauthorized",
    status.HTTP_403_FORBIDDEN: "forbidden",
    status.HTTP_404_NOT_FOUND: "not_found",
    status.HTTP_405_METHOD_NOT_ALLOWED: "method_not_allowed",
}


class AppError(Exception):
    status_code: int = status.HTTP_400_BAD_REQUEST
    code: str = "bad_request"
    default_message: str = "Requisição inválida."

    def __init__(
        self, message: str | None = None, *, headers: Mapping[str, str] | None = None
    ) -> None:
        self.message = message if message is not None else self.default_message
        self.headers: dict[str, str] = dict(headers) if headers else {}
        super().__init__(self.message)


class InvalidCredentialsError(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    code = "invalid_credentials"
    default_message = "Credenciais inválidas."


class InvalidTokenError(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    code = "invalid_token"
    default_message = "Token inválido, expirado ou revogado."

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message, headers={"WWW-Authenticate": "Bearer"})


class InactiveUserError(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    code = "inactive_user"
    default_message = "Usuário inativo."


class RegistrationConflictError(AppError):
    status_code = status.HTTP_409_CONFLICT
    code = "already_registered"
    default_message = "Email ou username já cadastrado."


class WeakPasswordError(AppError):
    status_code = status.HTTP_422_UNPROCESSABLE_CONTENT
    code = "weak_password"
    default_message = "A senha não atende à política de senhas."


class MFAAlreadyEnabledError(AppError):
    status_code = status.HTTP_409_CONFLICT
    code = "mfa_already_enabled"
    default_message = "MFA já está habilitado para este usuário."


class MFANotEnabledError(AppError):
    status_code = status.HTTP_400_BAD_REQUEST
    code = "mfa_not_enabled"
    default_message = "MFA não está habilitado para este usuário."


class MFANotPendingError(AppError):
    status_code = status.HTTP_400_BAD_REQUEST
    code = "mfa_not_pending"
    default_message = "Não há configuração de MFA pendente de confirmação."


class InvalidMFACodeError(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    code = "invalid_mfa_code"
    default_message = "Código MFA inválido."


class InvalidSessionError(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    code = "invalid_session"
    default_message = "Session token inválido, expirado ou esgotado."


class InvalidRecoveryCodeError(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    code = "invalid_recovery_code"
    default_message = "Recovery code inválido ou já utilizado."


class RateLimitExceededError(AppError):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    code = "rate_limit_exceeded"
    default_message = "Limite de requisições excedido. Tente novamente mais tarde."

    def __init__(self, retry_after: int) -> None:
        self.retry_after = retry_after
        super().__init__(headers={"Retry-After": str(retry_after)})


def _error_response(
    *, status_code: int, code: str, message: str, headers: Mapping[str, str] | None = None
) -> JSONResponse:
    response = JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message}, "request_id": get_request_id()},
    )
    for name, value in (headers or {}).items():
        response.headers[name] = value
    return response


def register_exception_handlers(app: FastAPI) -> None:

    @app.exception_handler(AppError)
    async def handle_app_error(_request: Request, exc: AppError) -> JSONResponse:
        return _error_response(
            status_code=exc.status_code, code=exc.code, message=exc.message, headers=exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = exc.errors()
        if errors:
            location = ".".join(str(part) for part in errors[0].get("loc", ()))
            detail = str(errors[0].get("msg", "valor inválido"))
            message = f"{location}: {detail}" if location else detail
        else:
            message = "Dados de entrada inválidos."
        return _error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="validation_error",
            message=message,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = _HTTP_ERROR_CODES.get(exc.status_code, "http_error")
        return _error_response(status_code=exc.status_code, code=code, message=str(exc.detail))
