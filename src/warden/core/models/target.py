from pydantic import BaseModel, ConfigDict

from warden.utils.url_tools import default_port, origin_of, parse_target


class Target(BaseModel):
    model_config = ConfigDict(frozen=True)

    url: str
    scheme: str
    host: str
    port: int
    path: str = "/"

    @classmethod
    def from_url(cls, raw: str) -> "Target":
        parts = parse_target(raw)
        scheme = parts.scheme
        return cls(
            url=parts.geturl(),
            scheme=scheme,
            host=parts.hostname or "",
            port=parts.port or default_port(scheme),
            path=parts.path or "/",
        )

    @property
    def origin(self) -> str:
        return origin_of(self.url)
