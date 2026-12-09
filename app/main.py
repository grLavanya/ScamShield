"""FastAPI application factory, security headers, and static asset serving."""

import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import router as api_router

# Configure root logging format once at application startup
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("scamshield.main")

# Resolve static directory relative to the repository root
BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"


def create_app() -> FastAPI:
    """Create and configure the ScamShield FastAPI application."""
    # Initialize FastAPI instance with API metadata
    application = FastAPI(
        title="ScamShield",
        description="Explainable scam-message analyzer for Indian digital fraud.",
        version="1.0.0",
    )

    @application.middleware("http")
    async def attach_security_headers(request: Request, call_next):
        """Attach strict browser security headers on every HTTP response."""
        # Prevent MIME-sniffing, clickjacking, and inline script injection
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        # Disable sensitive browser hardware capabilities
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=()"
        )
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; "
            "script-src 'self'; img-src 'self' data:"
        )
        return response

    @application.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        """Return structured 422 details when request validation fails."""
        # Serialize Pydantic validation errors safely for JSON output
        logger.warning("Request validation failed on %s", request.url.path)
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "detail": "Invalid input payload.",
                "errors": jsonable_encoder(exc.errors()),
            },
        )

    @application.exception_handler(Exception)
    async def handle_unhandled_error(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        """Log unexpected errors and return a safe 500 JSON payload."""
        # Catch-all handler ensures internal tracebacks are never exposed
        logger.exception("Unhandled exception on %s", request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected server error occurred."},
        )

    # Register API routes before mounting static assets
    application.include_router(api_router)

    # Mount static CSS and JS assets only when the folder exists
    if STATIC_DIR.is_dir():
        application.mount(
            "/static",
            StaticFiles(directory=str(STATIC_DIR)),
            name="static",
        )

    @application.get("/", include_in_schema=False)
    def serve_frontend() -> FileResponse:
        """Serve the single-page ScamShield web interface."""
        # Return the main HTML5 page on root requests
        index_path = STATIC_DIR / "index.html"
        if not index_path.is_file():
            logger.error("Frontend entry file missing at %s", index_path)
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Frontend interface not found.",
            )
        return FileResponse(str(index_path))

    return application


# Module-level ASGI app instance used by Uvicorn and test clients
app = create_app()
