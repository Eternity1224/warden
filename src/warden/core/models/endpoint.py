from pydantic import BaseModel, Field, field_validator

from warden.core.models.param import Param
from warden.utils.url_tools import normalize_url, strip_query


class Endpoint(BaseModel):
    url: str
    method: str = "GET"
    params: list[Param] = Field(default_factory=list)
    source: str = "crawl"
    status_code: int | None = None
    content_type: str | None = None

    @field_validator("url")
    @classmethod
    def _normalize_url(cls, value: str) -> str:
        return normalize_url(value)

    @field_validator("method")
    @classmethod
    def _upper_method(cls, value: str) -> str:
        return value.upper()

    @property
    def key(self) -> str:
        return f"{self.method}|{strip_query(self.url)}"

    @property
    def param_names(self) -> list[str]:
        return [p.name for p in self.params]

    def has_param(self, param: Param) -> bool:
        return any(p.key == param.key for p in self.params)

    def add_param(self, param: Param) -> bool:
        if self.has_param(param):
            return False
        self.params.append(param)
        return True

    def merge(self, other: "Endpoint") -> None:
        for param in other.params:
            self.add_param(param)
        if self.status_code is None:
            self.status_code = other.status_code
        if self.content_type is None:
            self.content_type = other.content_type
