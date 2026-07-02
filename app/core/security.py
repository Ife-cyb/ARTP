"""Authentication helpers for the ARTP API.

Provides FastAPI dependencies for:

* ``require_api_key``  – a shared API key (``X-API-Key`` header) gate for all
  data-exposing and cost-incurring endpoints.
* ``verify_admin_key`` – the admin API key (``X-Admin-Key`` header) gate for
  the submission-review endpoints.

Both use constant-time comparison to avoid leaking the key via timing.
"""

import hmac
import logging
from typing import Optional

from fastapi import Header, HTTPException

from app.core.config import settings

logger = logging.getLogger("artp.security")

# Emit the "auth disabled" warning only once per process to avoid log spam.
_warned_no_api_key = False


def _constant_time_eq(a: str, b: str) -> bool:
    """Constant-time string comparison."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def require_api_key(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> None:
    """
    Enforce the shared API key on protected endpoints.

    * If ``ARTP_API_KEY`` is set, the request must send a matching
      ``X-API-Key`` header or a ``401`` is raised.
    * If ``ARTP_API_KEY`` is unset, only ``ENVIRONMENT=development`` leaves
      the API open. Production mode rejects protected requests until a key is
      configured.
    """
    expected = settings.artp_api_key
    if not expected:
        environment = (settings.environment or "production").strip().lower()
        if environment != "development":
            raise HTTPException(
                status_code=503,
                detail="ARTP_API_KEY is required outside development mode.",
            )

        global _warned_no_api_key
        if not _warned_no_api_key:
            logger.warning(
                "ARTP_API_KEY is not set and ENVIRONMENT=development — API "
                "authentication is DISABLED for local development."
            )
            _warned_no_api_key = True
        return

    if not x_api_key or not _constant_time_eq(x_api_key, expected):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key. Provide the X-API-Key header.",
        )


def verify_admin_key(
    x_admin_key: Optional[str] = Header(None, alias="X-Admin-Key"),
) -> None:
    """
    Enforce the admin API key (``X-Admin-Key`` header) on admin endpoints.

    Raises ``503`` if the server has no admin key configured, ``403`` if the
    supplied key is missing or wrong.
    """
    admin_key = settings.admin_api_key
    if not admin_key:
        raise HTTPException(
            status_code=503,
            detail="Admin API key is not configured on the server.",
        )
    if not x_admin_key or not _constant_time_eq(x_admin_key, admin_key):
        raise HTTPException(
            status_code=403,
            detail="Invalid or missing admin API key. Provide the X-Admin-Key header.",
        )
