"""Live anomaly model status and manual retraining."""

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import require_admin
from app.ml.live import live_scorer

router = APIRouter(prefix="/api/v1/ml", tags=["ml"], dependencies=[Depends(require_admin)])


@router.get("/status")
def ml_status() -> dict[str, Any]:
    return live_scorer.status()


@router.post("/train")
def ml_train(db: Session = Depends(get_db)) -> dict[str, Any]:
    trained = live_scorer.train_now(db)
    return {"trained": trained, **live_scorer.status()}
