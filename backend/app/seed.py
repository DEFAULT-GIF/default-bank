"""Bootstrap data: rule weights and the first administrator account."""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_password
from app.models import User
from app.modules.risk.service import seed_rule_weights


def bootstrap(db: Session) -> dict:
    seed_rule_weights(db)
    user_count = int(db.scalar(select(func.count()).select_from(User)) or 0)
    created_admin = False
    if user_count == 0:
        settings = get_settings()
        admin = User(
            email=settings.seed_admin_email.lower(),
            full_name="Platform Administrator",
            hashed_password=hash_password(settings.seed_admin_password),
            role="admin",
            is_active=True,
        )
        db.add(admin)
        db.commit()
        created_admin = True
    return {"admin_created": created_admin, "users": user_count + (1 if created_admin else 0)}
