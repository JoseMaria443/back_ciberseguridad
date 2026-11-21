from pydantic import BaseModel, ConfigDict, Field


class HeartbeatIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    honeypot: str | None = Field(None, max_length=32)   # por ejemplo "cowrie"
    version: str | None = Field(None, max_length=32)
