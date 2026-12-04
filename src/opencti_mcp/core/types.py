from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict


Data = TypeVar("Data")


class ToolFailure(BaseModel):
    code: str
    message: str


class Pagination(BaseModel):
    model_config = ConfigDict(extra="allow")

    has_next_page: bool
    next_cursor: str | None = None


class ToolMetadata(BaseModel):
    model_config = ConfigDict(extra="allow")

    request_id: str
    source: str
    duration_ms: int


class ToolResponse(BaseModel, Generic[Data]):
    model_config = ConfigDict(extra="allow")

    success: bool
    data: Data | None
    pagination: Pagination | None
    error: ToolFailure | None
    meta: ToolMetadata


class EntityCount(BaseModel):
    count: int
    total: int


class ObjectRecord(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str


class CaseRecord(ObjectRecord):
    entity_type: Literal["Case-Incident", "Case-Rfi", "Case-Rft"]
    name: str


class IncidentRecord(ObjectRecord):
    entity_type: Literal["Incident"]
    name: str


class ObjectPage(BaseModel, Generic[Data]):
    model_config = ConfigDict(extra="allow")

    items: list[Data]


class CaseTasks(ObjectPage[ObjectRecord]):
    case_id: str
    total_count: int | None


class StixBundle(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: Literal["bundle"]
    id: str
    objects: list[ObjectRecord]


class StixExport(BaseModel):
    model_config = ConfigDict(extra="allow")

    bundle: StixBundle
    missing_ids: list[str]


GenericToolResponse = ToolResponse[Any]
