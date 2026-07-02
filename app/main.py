from fastapi import FastAPI
from fastapi.responses import FileResponse
from app.api.routes import router

app = FastAPI(
    title="Agent Red Team Platform (ARTP)",
    description="Security testing platform that automatically attacks AI agents.",
    version="1.0.0"
)

# Include the assessment routes
app.include_router(router)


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
