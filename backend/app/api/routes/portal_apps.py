"""Public delivery of uploaded static bank apps under short-lived signed tokens.

Every request needs a valid portal-app token. The app must be active and its
organization must be active. Files are static and served with a sandboxing CSP
set by the security headers middleware. No server code runs.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import verify_portal_app_token
from app.models import Organization, OrganizationApp
from app.services.org_app_bundles import guess_media_type, read_bundle_file

router = APIRouter(prefix="/portal-apps", tags=["portal_apps"])


@router.get("/{token}")
@router.get("/{token}/{path:path}")
def serve_portal_app(
    token: str,
    path: str = "",
    db: Session = Depends(get_db),
) -> Response:
    claims = verify_portal_app_token(token)
    if claims is None:
        raise HTTPException(status_code=404, detail="App not found.")
    app = db.get(OrganizationApp, str(claims.get("sub", "")))
    if (
        app is None
        or not app.is_active
        or not app.bundle_sha256
        or app.bundle_status != "approved"
    ):
        raise HTTPException(status_code=404, detail="App not found.")
    organization = db.get(Organization, app.organization_id)
    if organization is None or organization.status != "active":
        raise HTTPException(status_code=404, detail="App not found.")
    relative = path or "index.html"
    content = read_bundle_file(app.id, relative)
    if content is None:
        # Client-side routes fall back to index.html. Missing files with an
        # extension stay 404 so old or removed assets do not return HTML.
        if "." not in relative.rsplit("/", 1)[-1]:
            content = read_bundle_file(app.id, "index.html")
            relative = "index.html"
        if content is None:
            raise HTTPException(status_code=404, detail="File not found.")
    return Response(
        content=content,
        media_type=guess_media_type(relative),
        headers={
            "Cache-Control": "private, no-store",
            "Referrer-Policy": "no-referrer",
        },
    )
