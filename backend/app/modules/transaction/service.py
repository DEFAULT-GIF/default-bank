"""TRANSACTION module: synthetic transaction monitoring only.

DEFAULT BANK never initiates, executes or modifies real financial transactions.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.events.pipeline import ingest_event
from app.schemas.schemas import EventIn, TransactionSimulationIn


def simulate_transaction(db: Session, payload: TransactionSimulationIn, actor: str) -> Any:
    return ingest_event(
        db,
        EventIn(
            source_module="transaction",
            category="transaction",
            severity="low",
            entity_id=payload.entity_id,
            title=f"Simulated transfer of {payload.amount:,.0f} {payload.currency}",
            description=(
                f"Synthetic transaction simulation on channel {payload.channel}. "
                "No real funds are moved."
            ),
            metadata={
                "amount": payload.amount,
                "currency": payload.currency,
                "beneficiary_id": payload.beneficiary_id,
                "beneficiary_is_new": payload.beneficiary_is_new,
                "channel": payload.channel,
                "local_hour": payload.local_hour,
                "transaction_type": payload.transaction_type,
                "simulated": True,
            },
            is_synthetic=True,
        ),
        actor=actor,
    )
