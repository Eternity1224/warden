from enum import Enum

from pydantic import BaseModel, ConfigDict


class ParamLocation(str, Enum):
    QUERY = "query"
    BODY = "body"
    JSON = "json"
    HEADER = "header"
    COOKIE = "cookie"
    PATH = "path"


class Param(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    location: ParamLocation = ParamLocation.QUERY
    sample_value: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return (self.location.value, self.name)
