"""Organization portal routes for banks and offices.

Every query is scoped by the authenticated user's organization_id. Platform
accounts cannot use these routes, and organization accounts cannot use the
platform routes (see ``app.api.deps``).
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import require_org_admin, require_org_analyst, require_org_any, verify_step_up
from app.api.serializers import (
    assessment_out,
    event_out,
    incident_out,
    org_app_out,
    organization_out,
    user_out,
)
from app.core.config import get_settings
from app.core.database import get_db
from app.core.utils import utcnow
from app.core.security import create_portal_app_token, hash_password, password_policy_errors
from app.events.constants import MODULES
from app.events.pipeline import ingest_event
from app.models import (
    Incident,
    IncidentAction,
    Organization,
    OrganizationApp,
    SecurityEvent,
    User,
)
from app.modules.audit.service import record_audit
from app.schemas.schemas import (
    EventIn,
    OrgAppCreate,
    OrgAppReviewRequest,
    OrgAppUpdate,
    OrgUserCreate,
    OrgUserUpdate,
)
from app.services.demo_apps import DEMO_APPS, build_demo_zip, list_demo_apps
from app.services.org_app_bundles import (
    BundleError,
    build_release_zip,
    bundle_exists,
    parse_bundle,
    remove_bundle,
    scan_bundle,
    store_bundle,
)

router = APIRouter(prefix="/org", tags=["organization"])

OPEN_INCIDENT_STATUSES = ("open", "triaged", "investigating", "contained")
MAX_ORG_APPS = 20


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _unique_app_slug(db: Session, organization_id: str, name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:56] or "app"
    candidate = base
    suffix = 2
    while (
        db.scalars(
            select(OrganizationApp).where(
                OrganizationApp.organization_id == organization_id,
                OrganizationApp.slug == candidate,
            )
        ).first()
        is not None
    ):
        candidate = f"{base}-{suffix}"
        suffix += 1
    return candidate


def _org_app_or_404(db: Session, user: User, app_id: str) -> OrganizationApp:
    app = db.get(OrganizationApp, app_id)
    if app is None or app.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Organization app not found.")
    return app


def _other_active_org_admins(db: Session, org_id: str, exclude_id: str) -> int:
    return int(
        db.scalar(
            select(func.count())
            .select_from(User)
            .where(
                User.organization_id == org_id,
                User.role == "org_admin",
                User.is_active.is_(True),
                User.id != exclude_id,
            )
        )
        or 0
    )


@router.get("/me")
def org_me(
    user: User = Depends(require_org_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    organization = db.get(Organization, user.organization_id)
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    org_id = user.organization_id
    total_events = int(
        db.scalar(
            select(func.count()).select_from(SecurityEvent).where(SecurityEvent.organization_id == org_id)
        )
        or 0
    )
    flagged_events = int(
        db.scalar(
            select(func.count())
            .select_from(SecurityEvent)
            .where(SecurityEvent.organization_id == org_id, SecurityEvent.risk_score >= 50)
        )
        or 0
    )
    open_incidents = int(
        db.scalar(
            select(func.count())
            .select_from(Incident)
            .where(Incident.organization_id == org_id, Incident.status.in_(OPEN_INCIDENT_STATUSES))
        )
        or 0
    )
    total_incidents = int(
        db.scalar(select(func.count()).select_from(Incident).where(Incident.organization_id == org_id))
        or 0
    )
    user_count = int(
        db.scalar(
            select(func.count()).select_from(User).where(User.organization_id == org_id)
        )
        or 0
    )
    latest_events = db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.organization_id == org_id)
        .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.received_at.desc())
        .limit(10)
    ).all()
    latest_incidents = db.scalars(
        select(Incident)
        .where(Incident.organization_id == org_id)
        .order_by(Incident.created_at.desc())
        .limit(5)
    ).all()
    return {
        "organization": organization_out(organization),
        "stats": {
            "total_events": total_events,
            "flagged_events": flagged_events,
            "open_incidents": open_incidents,
            "total_incidents": total_incidents,
            "users": user_count,
        },
        "latest_events": [event_out(item) for item in latest_events],
        "latest_incidents": [incident_out(item) for item in latest_incidents],
    }


@router.get("/events")
def org_events(
    module: str | None = Query(default=None),
    min_risk: float | None = Query(default=None, ge=0, le=100),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(require_org_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = [SecurityEvent.organization_id == user.organization_id]
    if module:
        if module not in MODULES:
            raise HTTPException(status_code=422, detail="Unknown module.")
        filters.append(SecurityEvent.source_module == module)
    if min_risk is not None:
        filters.append(SecurityEvent.risk_score >= min_risk)
    total = int(
        db.scalar(select(func.count()).select_from(SecurityEvent).where(*filters)) or 0
    )
    rows = db.scalars(
        select(SecurityEvent)
        .where(*filters)
        .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.received_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    pages = max(1, (total + page_size - 1) // page_size)
    return {
        "items": [event_out(item) for item in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
    }


@router.post("/events/ingest", status_code=201)
def org_ingest_event(
    payload: EventIn,
    request: Request,
    user: User = Depends(require_org_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = ingest_event(
        db,
        payload,
        actor=user.email,
        organization_id=user.organization_id,
    )
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.event.ingested",
        resource_type="event",
        resource_id=result.event.id,
        details={
            "organization_id": user.organization_id,
            "source_module": result.event.source_module,
            "category": result.event.category,
            "risk_score": result.event.risk_score,
            "is_synthetic": result.event.is_synthetic,
        },
        ip_address=_ip(request),
    )
    db.commit()
    return {
        "event": event_out(result.event),
        "assessment": assessment_out(result.assessment),
        "incident": incident_out(result.incident) if result.incident else None,
    }


@router.get("/incidents")
def org_incidents(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    user: User = Depends(require_org_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = [Incident.organization_id == user.organization_id]
    if status:
        filters.append(Incident.status == status)
    if severity:
        filters.append(Incident.severity == severity)
    total = int(
        db.scalar(select(func.count()).select_from(Incident).where(*filters)) or 0
    )
    rows = db.scalars(
        select(Incident)
        .where(*filters)
        .order_by(Incident.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    pages = max(1, (total + page_size - 1) // page_size)
    return {
        "items": [incident_out(item) for item in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
    }


@router.get("/incidents/{incident_id}")
def org_incident_detail(
    incident_id: str,
    user: User = Depends(require_org_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    incident = db.get(Incident, incident_id)
    if incident is None or incident.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Incident not found.")
    actions = db.scalars(
        select(IncidentAction)
        .where(IncidentAction.incident_id == incident.id)
        .order_by(IncidentAction.created_at.asc())
    ).all()
    event_ids = list(incident.event_ids or [])
    events = (
        list(
            db.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.id.in_(event_ids),
                    SecurityEvent.organization_id == user.organization_id,
                )
            ).all()
        )
        if event_ids
        else []
    )
    return incident_out(incident, actions=list(actions), events=events)


@router.get("/users")
def org_users(
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.scalars(
        select(User)
        .where(User.organization_id == user.organization_id)
        .order_by(User.created_at.asc())
    ).all()
    return {"items": [user_out(item) for item in rows], "total": len(rows)}


@router.post("/users", status_code=201)
def create_org_user(
    payload: OrgUserCreate,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    errors = password_policy_errors(payload.password)
    if errors:
        raise HTTPException(status_code=422, detail=" ".join(errors))
    existing = db.scalars(select(User).where(User.email == payload.email)).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="A user with this email already exists.")
    created = User(
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role=payload.role,
        is_active=True,
        organization_id=user.organization_id,
    )
    db.add(created)
    db.flush()
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.user.created",
        resource_type="user",
        resource_id=created.id,
        details={
            "email": created.email,
            "role": created.role,
            "organization_id": user.organization_id,
        },
        ip_address=_ip(request),
    )
    db.commit()
    return user_out(created)


@router.patch("/users/{user_id}")
def update_org_user(
    user_id: str,
    payload: OrgUserUpdate,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = db.get(User, user_id)
    if target is None or target.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="User not found.")
    changes: dict[str, Any] = {}
    if payload.role is not None and payload.role != target.role:
        if target.id == user.id:
            raise HTTPException(status_code=400, detail="You cannot change your own role.")
        changes["role"] = {"from": target.role, "to": payload.role}
    if payload.is_active is not None and payload.is_active != target.is_active:
        if target.id == user.id and payload.is_active is False:
            raise HTTPException(status_code=400, detail="You cannot disable your own account.")
        changes["is_active"] = {"from": target.is_active, "to": payload.is_active}
    if payload.full_name is not None and payload.full_name != target.full_name:
        changes["full_name"] = payload.full_name

    if (
        "role" in changes
        and target.role == "org_admin"
        and changes["role"]["to"] != "org_admin"
        and target.is_active
        and _other_active_org_admins(db, user.organization_id, target.id) < 1
    ):
        raise HTTPException(status_code=400, detail="At least one active organization administrator is required.")
    if (
        "is_active" in changes
        and changes["is_active"]["to"] is False
        and target.role == "org_admin"
        and _other_active_org_admins(db, user.organization_id, target.id) < 1
    ):
        raise HTTPException(status_code=400, detail="At least one active organization administrator is required.")

    step_up_method: str | None = None
    if "role" in changes or ("is_active" in changes and target.role == "org_admin"):
        step_up_method = verify_step_up(
            db,
            user,
            request,
            current_password=payload.current_password,
            totp_code=payload.totp_code,
            action="org.user.role_or_admin_update",
        )

    if payload.role is not None:
        target.role = payload.role
    if payload.is_active is not None:
        target.is_active = payload.is_active
    if payload.full_name is not None:
        target.full_name = payload.full_name
    if "role" in changes or "is_active" in changes:
        target.token_version += 1
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.user.updated",
        resource_type="user",
        resource_id=target.id,
        details={
            "changes": changes,
            "organization_id": user.organization_id,
            **({"step_up_method": step_up_method} if step_up_method else {}),
        },
        ip_address=_ip(request),
    )
    db.commit()
    return user_out(target)


@router.get("/apps")
def org_apps(
    user: User = Depends(require_org_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filters = [OrganizationApp.organization_id == user.organization_id]
    if user.role != "org_admin":
        filters.append(OrganizationApp.is_active.is_(True))
        # Members only see apps that can open: approved bundles or link-only apps.
        filters.append(
            or_(
                and_(
                    OrganizationApp.bundle_sha256 != "",
                    OrganizationApp.bundle_status == "approved",
                ),
                and_(
                    OrganizationApp.bundle_sha256 == "",
                    OrganizationApp.embed_url != "",
                ),
            )
        )
    rows = db.scalars(
        select(OrganizationApp)
        .where(*filters)
        .order_by(OrganizationApp.created_at.asc())
    ).all()
    return {"items": [org_app_out(item) for item in rows], "total": len(rows)}


@router.get("/demo-apps")
def get_demo_apps(user: User = Depends(require_org_admin)) -> dict[str, Any]:
    """List built-in demo apps that an organization admin can import."""
    return {"items": list_demo_apps()}


@router.post("/demo-apps/{demo_id}/import", status_code=201)
def import_demo_app(
    demo_id: str,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Add a built-in demo app through the same ZIP scan and approval flow."""
    raw = build_demo_zip(demo_id)
    if raw is None:
        raise HTTPException(status_code=404, detail="Demo app not found.")
    meta = DEMO_APPS[demo_id]
    existing = db.scalars(
        select(OrganizationApp).where(
            OrganizationApp.organization_id == user.organization_id,
            OrganizationApp.name == meta["name"],
        )
    ).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="This demo app is already in your organization.")
    count = int(
        db.scalar(
            select(func.count())
            .select_from(OrganizationApp)
            .where(OrganizationApp.organization_id == user.organization_id)
        )
        or 0
    )
    if count >= MAX_ORG_APPS:
        raise HTTPException(status_code=409, detail="Organization app limit reached.")
    try:
        parsed = parse_bundle(raw)
    except BundleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    scan = scan_bundle(parsed)
    if scan["blocking_count"]:
        labels = sorted(
            {f"{item['rule']} in {item['file']}" for item in scan["findings"] if item["severity"] == "block"}
        )
        raise HTTPException(
            status_code=422,
            detail="Demo app failed the security scan: " + "; ".join(labels[:10]),
        )
    created = OrganizationApp(
        organization_id=user.organization_id,
        name=meta["name"],
        slug=_unique_app_slug(db, user.organization_id, meta["name"]),
        description=meta["description"],
        embed_url="",
        is_active=True,
        is_demo=True,
        created_by=user.email,
        bundle_sha256=parsed.sha256,
        bundle_size_bytes=parsed.size_bytes,
        bundle_file_count=parsed.file_count,
        bundle_uploaded_by=user.email,
        bundle_uploaded_at=utcnow(),
        bundle_status="pending",
        bundle_approved_by="",
        bundle_approved_at=None,
        bundle_review_note="",
        bundle_scan_summary=scan,
    )
    db.add(created)
    db.flush()
    try:
        store_bundle(created.id, parsed)
    except (BundleError, OSError) as exc:
        db.rollback()
        remove_bundle(created.id)
        raise HTTPException(status_code=500, detail="Could not store the demo app bundle.") from exc
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.app.created",
        resource_type="organization_app",
        resource_id=created.id,
        details={
            "organization_id": user.organization_id,
            "name": created.name,
            "slug": created.slug,
            "embed_url": created.embed_url,
            "is_active": created.is_active,
            "is_demo": True,
        },
        ip_address=_ip(request),
    )
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.app.bundle_uploaded",
        resource_type="organization_app",
        resource_id=created.id,
        details={
            "organization_id": user.organization_id,
            "app_id": created.id,
            "sha256": parsed.sha256,
            "size_bytes": parsed.size_bytes,
            "file_count": parsed.file_count,
            "previous_sha256": "",
            "status": "pending",
            "scan_status": scan["status"],
            "scan_warnings": scan["warning_count"],
            "demo_id": demo_id,
        },
        ip_address=_ip(request),
    )
    db.commit()
    db.refresh(created)
    return org_app_out(created)


@router.post("/apps", status_code=201)
def create_org_app(
    payload: OrgAppCreate,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    count = int(
        db.scalar(
            select(func.count())
            .select_from(OrganizationApp)
            .where(OrganizationApp.organization_id == user.organization_id)
        )
        or 0
    )
    if count >= MAX_ORG_APPS:
        raise HTTPException(status_code=409, detail="Organization app limit reached.")
    created = OrganizationApp(
        organization_id=user.organization_id,
        name=payload.name,
        slug=_unique_app_slug(db, user.organization_id, payload.name),
        description=payload.description,
        embed_url=payload.embed_url or "",
        is_active=payload.is_active,
        created_by=user.email,
    )
    db.add(created)
    db.flush()
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.app.created",
        resource_type="organization_app",
        resource_id=created.id,
        details={
            "organization_id": user.organization_id,
            "name": created.name,
            "slug": created.slug,
            "embed_url": created.embed_url,
            "is_active": created.is_active,
        },
        ip_address=_ip(request),
    )
    db.commit()
    return org_app_out(created)


@router.patch("/apps/{app_id}")
def update_org_app(
    app_id: str,
    payload: OrgAppUpdate,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = _org_app_or_404(db, user, app_id)
    changes: dict[str, Any] = {}
    if payload.name is not None and payload.name != target.name:
        changes["name"] = {"from": target.name, "to": payload.name}
        target.name = payload.name
    if payload.embed_url is not None and payload.embed_url != target.embed_url:
        changes["embed_url"] = {"from": target.embed_url, "to": payload.embed_url}
        target.embed_url = payload.embed_url
    if payload.description is not None and payload.description != target.description:
        changes["description"] = {"from": target.description, "to": payload.description}
        target.description = payload.description
    if payload.is_active is not None and payload.is_active != target.is_active:
        changes["is_active"] = {"from": target.is_active, "to": payload.is_active}
        target.is_active = payload.is_active
    if changes:
        record_audit(
            db,
            actor=user.email,
            actor_role=user.role,
            action="org.app.updated",
            resource_type="organization_app",
            resource_id=target.id,
            details={"organization_id": user.organization_id, "changes": changes},
            ip_address=_ip(request),
        )
        db.commit()
    return org_app_out(target)


@router.delete("/apps/{app_id}", status_code=204)
def delete_org_app(
    app_id: str,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> Response:
    target = _org_app_or_404(db, user, app_id)
    old_bundle_sha = target.bundle_sha256
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.app.deleted",
        resource_type="organization_app",
        resource_id=target.id,
        details={
            "organization_id": user.organization_id,
            "name": target.name,
            "slug": target.slug,
            "embed_url": target.embed_url,
            "bundle_sha256": old_bundle_sha,
        },
        ip_address=_ip(request),
    )
    remove_bundle(target.id)
    db.delete(target)
    db.commit()
    return Response(status_code=204)


@router.post("/apps/{app_id}/bundle")
async def upload_org_app_bundle(
    app_id: str,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = _org_app_or_404(db, user, app_id)
    settings = get_settings()
    raw = await request.body()
    if len(raw) > settings.app_bundle_max_bytes:
        raise HTTPException(status_code=413, detail="App bundle is too large.")
    try:
        parsed = parse_bundle(raw)
        store_bundle(target.id, parsed)
    except BundleError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(status_code=500, detail="Could not store the app bundle.") from exc
    scan = scan_bundle(parsed)
    if scan["blocking_count"]:
        labels = sorted(
            {f"{item['rule']} in {item['file']}" for item in scan["findings"] if item["severity"] == "block"}
        )
        raise HTTPException(
            status_code=422,
            detail="App bundle failed the security scan: " + "; ".join(labels[:10]),
        )
    previous_sha = target.bundle_sha256
    target.bundle_sha256 = parsed.sha256
    target.bundle_size_bytes = parsed.size_bytes
    target.bundle_file_count = parsed.file_count
    target.bundle_uploaded_by = user.email
    target.bundle_uploaded_at = utcnow()
    # A new upload is a draft until a different organization admin approves it.
    target.bundle_status = "pending"
    target.bundle_approved_by = ""
    target.bundle_approved_at = None
    target.bundle_review_note = ""
    target.bundle_scan_summary = scan
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.app.bundle_uploaded",
        resource_type="organization_app",
        resource_id=target.id,
        details={
            "organization_id": user.organization_id,
            "app_id": target.id,
            "sha256": parsed.sha256,
            "size_bytes": parsed.size_bytes,
            "file_count": parsed.file_count,
            "previous_sha256": previous_sha,
            "status": "pending",
            "scan_status": scan["status"],
            "scan_warnings": scan["warning_count"],
        },
        ip_address=_ip(request),
    )
    db.commit()
    db.refresh(target)
    return org_app_out(target)


@router.post("/apps/{app_id}/bundle/approve")
def approve_org_app_bundle(
    app_id: str,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = _org_app_or_404(db, user, app_id)
    if not target.bundle_sha256 or not bundle_exists(target.id):
        raise HTTPException(status_code=404, detail="App bundle has not been uploaded.")
    if target.bundle_status != "pending":
        raise HTTPException(status_code=409, detail="App bundle is not waiting for approval.")
    if target.bundle_uploaded_by.strip().lower() == user.email.strip().lower():
        raise HTTPException(
            status_code=403,
            detail="A second organization administrator must approve the bundle. You uploaded it.",
        )
    target.bundle_status = "approved"
    target.bundle_approved_by = user.email
    target.bundle_approved_at = utcnow()
    target.bundle_review_note = ""
    scan = target.bundle_scan_summary or {}
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.app.bundle_approved",
        resource_type="organization_app",
        resource_id=target.id,
        details={
            "organization_id": user.organization_id,
            "app_id": target.id,
            "sha256": target.bundle_sha256,
            "uploaded_by": target.bundle_uploaded_by,
            "scan_warnings": scan.get("warning_count", 0),
        },
        ip_address=_ip(request),
    )
    db.commit()
    db.refresh(target)
    return org_app_out(target)


@router.post("/apps/{app_id}/bundle/reject")
def reject_org_app_bundle(
    app_id: str,
    payload: OrgAppReviewRequest,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = _org_app_or_404(db, user, app_id)
    if not target.bundle_sha256:
        raise HTTPException(status_code=404, detail="App bundle has not been uploaded.")
    if target.bundle_status != "pending":
        raise HTTPException(status_code=409, detail="App bundle is not waiting for approval.")
    if target.bundle_uploaded_by.strip().lower() == user.email.strip().lower():
        raise HTTPException(
            status_code=403,
            detail="A second organization administrator must review the bundle. You uploaded it.",
        )
    note = payload.note.strip()
    target.bundle_status = "rejected"
    target.bundle_approved_by = ""
    target.bundle_approved_at = None
    target.bundle_review_note = note
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.app.bundle_rejected",
        resource_type="organization_app",
        resource_id=target.id,
        details={
            "organization_id": user.organization_id,
            "app_id": target.id,
            "sha256": target.bundle_sha256,
            "uploaded_by": target.bundle_uploaded_by,
            "note": note,
        },
        ip_address=_ip(request),
    )
    db.commit()
    db.refresh(target)
    return org_app_out(target)


@router.delete("/apps/{app_id}/bundle")
def delete_org_app_bundle(
    app_id: str,
    request: Request,
    user: User = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = _org_app_or_404(db, user, app_id)
    old_sha = target.bundle_sha256
    remove_bundle(target.id)
    target.bundle_sha256 = ""
    target.bundle_size_bytes = 0
    target.bundle_file_count = 0
    target.bundle_uploaded_by = ""
    target.bundle_uploaded_at = None
    target.bundle_status = ""
    target.bundle_approved_by = ""
    target.bundle_approved_at = None
    target.bundle_review_note = ""
    target.bundle_scan_summary = {}
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.app.bundle_deleted",
        resource_type="organization_app",
        resource_id=target.id,
        details={
            "organization_id": user.organization_id,
            "app_id": target.id,
            "previous_sha256": old_sha,
        },
        ip_address=_ip(request),
    )
    db.commit()
    db.refresh(target)
    return org_app_out(target)


@router.post("/apps/{app_id}/launch")
def launch_org_app(
    app_id: str,
    request: Request,
    user: User = Depends(require_org_any),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = _org_app_or_404(db, user, app_id)
    if not target.is_active:
        raise HTTPException(status_code=409, detail="App is disabled.")
    if target.bundle_sha256 and bundle_exists(target.id):
        if target.bundle_status != "approved":
            if target.bundle_status == "rejected":
                raise HTTPException(
                    status_code=409,
                    detail="App bundle was rejected. Upload a new bundle for review.",
                )
            raise HTTPException(
                status_code=409,
                detail="App bundle is waiting for a second organization administrator to approve it.",
            )
        settings = get_settings()
        token, _ = create_portal_app_token(target.id, settings.portal_app_token_minutes)
        base = settings.apps_public_origin or str(request.base_url).rstrip("/")
        return {
            "mode": "bundle",
            "url": f"{base}/api/v1/portal-apps/{token}/",
            "expires_in_seconds": settings.portal_app_token_minutes * 60,
        }
    if target.embed_url:
        return {"mode": "link", "url": target.embed_url}
    raise HTTPException(status_code=409, detail="App has no link or uploaded app bundle.")


@router.get("/apps/{app_id}/download")
def download_org_app_bundle(
    app_id: str,
    request: Request,
    user: User = Depends(require_org_analyst),
    db: Session = Depends(get_db),
) -> Response:
    target = _org_app_or_404(db, user, app_id)
    if not target.bundle_sha256 or not bundle_exists(target.id):
        raise HTTPException(status_code=404, detail="App bundle has not been uploaded.")
    if target.bundle_status != "approved":
        raise HTTPException(
            status_code=409,
            detail="App bundle must be approved by a second administrator before download.",
        )
    organization = db.get(Organization, user.organization_id)
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found.")
    try:
        archive = build_release_zip(target, organization)
    except BundleError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    filename = f"{organization.slug}-{target.slug}.zip"
    record_audit(
        db,
        actor=user.email,
        actor_role=user.role,
        action="org.app.downloaded",
        resource_type="organization_app",
        resource_id=target.id,
        details={
            "organization_id": user.organization_id,
            "app_id": target.id,
            "filename": filename,
            "bundle_sha256": target.bundle_sha256,
        },
        ip_address=_ip(request),
    )
    db.commit()
    return Response(
        content=archive,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
