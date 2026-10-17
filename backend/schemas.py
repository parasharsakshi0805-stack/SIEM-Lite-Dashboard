from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime
from typing import Optional, Literal

class LogCreate(BaseModel):
    source_ip: str = Field(max_length=128)
    event_type: str = Field(max_length=128)
    severity: str = Field(max_length=64)
    raw_message: str = Field(max_length=4000)
    tenant_id: Optional[str] = Field(default="default", max_length=128)
    timestamp: Optional[datetime] = None            # when the event really happened
    username: Optional[str] = Field(default=None, max_length=128)
    host: Optional[str] = Field(default=None, max_length=128)
    outcome: Optional[Literal["success", "failure"]] = None

class LogResponse(BaseModel):
    id: int
    timestamp: datetime
    source_ip: str
    event_type: str
    severity: str
    raw_message: str
    tenant_id: str
    username: Optional[str] = None
    host: Optional[str] = None
    outcome: Optional[str] = None


class AlertUpdate(BaseModel):
    """
    NEW (Phase 2). Body of PATCH /incidents/{id} and PATCH /anomalies/{id}.
    Every field is optional: send only what you want to change.
    """
    status: Optional[Literal["open", "acknowledged", "resolved"]] = None
    assignee: Optional[str] = Field(default=None, max_length=128)
    notes: Optional[str] = Field(default=None, max_length=4000)


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    id: int
    username: str
    is_active: bool

    model_config = ConfigDict(from_attributes=True)
