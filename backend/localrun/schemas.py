from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field
from typing import Any, Literal


class EventCreate(BaseModel):
    timestamp: datetime
    source: str
    category: str
    action: str
    process_pid: int | None = None
    process_ppid: int | None = None
    process_name: str | None = None
    process_path: str | None = None
    target: str | None = None
    detail: str | None = None
    protocol: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    domain: str | None = None
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    raw_json: str | None = None


class EventRead(EventCreate):
    model_config = ConfigDict(from_attributes=True)
    id: int
    analysis_id: int


class AnalysisRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    source_name: str | None
    created_at: datetime
    root_process_pid: int | None = None


class RootProcessUpdate(BaseModel):
    process_pid: int | None = Field(default=None, ge=1)


class LabContextImport(BaseModel):
    schema_: Literal["localrun.lab-context/v1"] = Field(alias="schema")
    environment_type: Literal["hyper-v", "vmware", "virtualbox", "qemu", "physical", "unknown"] = "unknown"
    hostname: str | None = None
    os_name: str | None = None
    os_build: str | None = None
    network_mode: Literal["private", "internal", "external", "default_switch", "unknown"] = "unknown"
    checkpoint_name: str | None = None
    checkpoint_created_at: datetime | None = None
    sysmon_installed: bool | None = None
    sysmon_running: bool | None = None
    collector_versions: dict[str, str] = Field(default_factory=dict)
    captured_at: datetime | None = None
    network_isolated: bool | None = None
    internet_access: bool | None = None
    default_gateway_present: bool | None = None
    dns_present: bool | None = None
    checkpoint_age: str | None = None
    shared_resources_enabled: bool | None = None
    agent_version: str | None = None

    model_config = ConfigDict(populate_by_name=True)

    def model_dump_for_storage(self) -> dict:
        return self.model_dump(by_alias=True)


class AgentSessionStart(BaseModel):
    session_id: str = Field(min_length=8, max_length=64)
    name: str | None = Field(default=None, max_length=200)
    hostname: str | None = Field(default=None, max_length=255)
    agent_version: str | None = Field(default=None, max_length=50)
    started_at: datetime


class AgentEvent(BaseModel):
    event_id: str = Field(min_length=1, max_length=64)
    session_id: str | None = Field(default=None, min_length=8, max_length=64)
    timestamp: datetime
    category: str = Field(min_length=1, max_length=40)
    action: str = Field(min_length=1, max_length=100)
    process_id: int | None = None
    parent_process_id: int | None = None
    process_name: str | None = None
    command_line: str | None = None
    path: str | None = None
    registry_key: str | None = None
    remote_ip: str | None = None
    remote_port: int | None = Field(default=None, ge=0, le=65535)
    local_ip: str | None = None
    local_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None
    domain: str | None = None
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentEventBatch(BaseModel):
    session_id: str = Field(min_length=8, max_length=64)
    events: list[AgentEvent] = Field(min_length=1, max_length=1000)


class AgentSessionStop(BaseModel):
    stopped_at: datetime
