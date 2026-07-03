import logging

from fastapi import FastAPI
from fastapi.responses import FileResponse
from app.api.routes import router
from app.core.config import settings

logger = logging.getLogger("artp.main")

app = FastAPI(
    title="Agent Red Team Platform (ARTP)",
    description="Security testing platform that automatically attacks AI agents.",
    version="1.0.0"
)

# Include the assessment routes
app.include_router(router)


@app.on_event("startup")
def warn_if_production_auth_is_missing():
    """Make unsafe production auth configuration visible at startup."""
    environment = (settings.environment or "production").strip().lower()
    if environment != "development" and not settings.artp_api_key:
        logger.critical(
            "ARTP_API_KEY is not set while ENVIRONMENT=%s. Protected API "
            "endpoints will reject requests until ARTP_API_KEY is configured.",
            environment,
        )
    if environment != "development" and getattr(settings, "demo_mode", False):
        logger.warning(
            "DEMO_MODE is enabled while ENVIRONMENT=%s. Demo endpoints remain "
            "API-key protected and should be disabled outside explicit demo runs.",
            environment,
        )


@app.get("/")
def serve_frontend():
    """Serves the dashboard frontend."""
    return FileResponse("frontend/index.html")


@app.get("/submit")
def serve_submit_page():
    """Serves the public technique submission form."""
    return FileResponse("frontend/submit.html")


@app.get("/admin")
def serve_admin_page():
    """Serves the admin review page."""
    return FileResponse("frontend/admin.html")


@app.get("/health")
def health_check():
    """Basic health check endpoint."""
    return {"status": "ok", "version": "1.0.0"}
