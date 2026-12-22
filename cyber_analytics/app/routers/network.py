"""Network inventory: observations from the network watcher, and operator review."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import require_admin
from app.models import NetworkDevice
from app.network_inventory import normalize_mac, record_observations
from app.routers.cameras import require_collector_key

router = APIRouter(prefix="/api/v1/network", tags=["network"])


class Observation(BaseModel):
    ip: str = Field(max_length=45)
    mac: str = Field(max_length=32)


class ObservationBatch(BaseModel):
    network: str | None = Field(default=None, max_length=64)
    devices: list[Observation] = Field(max_length=4096)


class DeviceUpdate(BaseModel):
    approved: bool | None = None
    label: str | None = Field(default=None, max_length=128)


def _view(d: NetworkDevice) -> dict[str, Any]:
    return {"mac": d.mac, "ip": d.ip, "first_seen": d.first_seen.isoformat(), "last_seen": d.last_seen.isoformat(),
            "approved": d.approved, "label": d.label, "camera_id": d.camera_id}


@router.post("/observations", dependencies=[Depends(require_collector_key)])
def post_observations(body: ObservationBatch, db: Session = Depends(get_db)) -> dict[str, Any]:
    return record_observations(db, [d.model_dump() for d in body.devices], network=body.network)


@router.get("/devices", dependencies=[Depends(require_admin)])
def list_devices(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.scalars(select(NetworkDevice).order_by(NetworkDevice.approved, NetworkDevice.last_seen.desc()))
    return [_view(d) for d in rows]


@router.patch("/devices/{mac}", dependencies=[Depends(require_admin)])
def update_device(mac: str, body: DeviceUpdate, db: Session = Depends(get_db)) -> dict[str, Any]:
    key = normalize_mac(mac)
    row = db.get(NetworkDevice, key) if key else None
    if row is None:
        raise HTTPException(status_code=404, detail="Device not found")
    if body.approved is not None:
        row.approved = body.approved
    if body.label is not None:
        row.label = body.label or None
    db.commit()
    return _view(row)
