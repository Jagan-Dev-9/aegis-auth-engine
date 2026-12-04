import logging
from typing import Any
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import (
    HTTPException as StarletteHTTPException,
)

class AppError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: list[dict[str, Any]] | None = None,
        headers: dict[str,str] | None = None
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details if details is not None else []
        self.headers = headers
        super().__init__(message)


def error_response(
    status_code: int,
    code: str,
    message: str,
    details: list[dict[str, Any]] | None = None,
    headers: dict[str,str] | None = None
):
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message, "details": details or []}},
        headers=headers
    )


def register_exception_handlers(app: FastAPI) -> None:

    # domain application errors
    async def app_error_handler(request: Request, exc: Exception):
        assert isinstance(exc, AppError)
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            details=exc.details,
            headers = exc.headers
        )

    # schema/field validation failure
    async def validation_handler_request(request: Request, exc: Exception):
        assert isinstance(exc, RequestValidationError)
        errors = exc.errors()
        for err in errors:
            if err.get("type") == "json_invalid":
                return error_response(
                    status_code=400,
                    code="MALFORMED_JSON",
                    message="Request body contains invalid JSON",
                    details=[],
                )

        details = []
        for err in errors:
            details.append(
                {
                    "field": ".".join(str(i) for i in err.get("loc", ()) if i != "body")
                    or "body",
                    "issue": err.get("msg", "Invalid value"),
                }
            )
        return error_response(
            status_code=422,
            code="VALIDATION_ERROR",
            message="Request validation failed",
            details=details,
        )

    async def http_exception_handler(request: Request, exc: Exception):
        assert isinstance(exc, StarletteHTTPException)
        return error_response(
            status_code=exc.status_code,
            code="HTTP_ERROR",
            message=str(exc.detail),
            details=[],
        )

    async def unhandled_exception_handler(request: Request, exc: Exception):
        logging.exception("Unhandled server error", exc_info=exc)
        return error_response(
            500, "INTERNAL_SERVER_ERROR", "An unexpected internal error occurred", []
        )

    app.add_exception_handler(AppError, app_error_handler)
    app.add_exception_handler(RequestValidationError, validation_handler_request)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
