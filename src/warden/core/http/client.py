import asyncio
import time
from urllib.parse import urljoin

import httpx

from warden.core.exceptions import HttpClientError, ScopeViolationError
from warden.core.http.rate_limiter import RateLimiter
from warden.core.scope import Scope

REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
BODY_KEYS = ("data", "json", "content")
DEFAULT_USER_AGENT = "Warden/0.1"


class HttpClient:
    def __init__(
        self,
        scope: Scope,
        rate: float = 10.0,
        timeout: float = 10.0,
        retries: int = 2,
        concurrency: int = 10,
        proxy: str | None = None,
        verify: bool = True,
        user_agent: str = DEFAULT_USER_AGENT,
        headers: dict[str, str] | None = None,
        max_redirects: int = 5,
        failure_limit: int = 6,
        cooldown: float = 15.0,
    ):
        self.scope = scope
        self.retries = retries
        self.max_redirects = max_redirects
        self.failure_limit = failure_limit
        self.cooldown = cooldown
        self.limiter = RateLimiter(rate)
        self.request_count = 0
        self.blocked_count = 0
        self.network_errors = 0
        self._consecutive_failures = 0
        self._blocked_until = 0.0
        self._semaphore = asyncio.Semaphore(concurrency)
        base_headers = {"User-Agent": user_agent, "Accept": "*/*"}
        if headers:
            base_headers.update(headers)
        self._client = httpx.AsyncClient(
            timeout=timeout,
            verify=verify,
            proxy=proxy,
            headers=base_headers,
            follow_redirects=False,
        )

    async def __aenter__(self) -> "HttpClient":
        return self

    async def __aexit__(self, *exc_info) -> None:
        await self.close()

    async def close(self) -> None:
        await self._client.aclose()

    def _guard(self, url: str) -> None:
        try:
            self.scope.ensure(url)
        except ScopeViolationError:
            self.blocked_count += 1
            raise

    async def _send(self, method: str, url: str, options: dict) -> httpx.Response:
        remaining = self._blocked_until - time.monotonic()
        if remaining > 0:
            raise HttpClientError(
                f"{method} {url} not sent: target unresponsive, pausing {remaining:.0f}s"
            )
        last_error: Exception | None = None
        for attempt in range(self.retries + 1):
            await self.limiter.acquire()
            try:
                async with self._semaphore:
                    self.request_count += 1
                    response = await self._client.request(method, url, **options)
            except httpx.TransportError as exc:
                last_error = exc
                self.network_errors += 1
                self._consecutive_failures += 1
                if self._consecutive_failures >= self.failure_limit:
                    self._blocked_until = time.monotonic() + self.cooldown
                    self._consecutive_failures = self.failure_limit - 1
                    break
                if attempt < self.retries:
                    await asyncio.sleep(0.5 * 2**attempt)
                continue
            except (httpx.HTTPError, httpx.InvalidURL) as exc:
                raise HttpClientError(f"{method} {url} failed: {exc!r}") from exc
            self._consecutive_failures = 0
            return response
        raise HttpClientError(f"{method} {url} failed: {last_error!r}") from last_error

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: dict | list | None = None,
        data: dict | None = None,
        json: object | None = None,
        content: bytes | str | None = None,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
    ) -> httpx.Response:
        raw_options = {
            "params": params,
            "data": data,
            "json": json,
            "content": content,
            "headers": headers,
        }
        options = {key: value for key, value in raw_options.items() if value is not None}
        current_method = method.upper()
        current_url = url
        self._guard(current_url)

        for _ in range(self.max_redirects + 1):
            response = await self._send(current_method, current_url, options)
            if not follow_redirects or response.status_code not in REDIRECT_CODES:
                return response
            location = response.headers.get("location")
            if not location:
                return response
            next_url = urljoin(str(response.url), location)
            if not self.scope.is_allowed(next_url):
                self.blocked_count += 1
                return response
            status = response.status_code
            if (status == 303 and current_method not in ("GET", "HEAD")) or (
                status in (301, 302) and current_method == "POST"
            ):
                current_method = "GET"
                for key in BODY_KEYS:
                    options.pop(key, None)
            options.pop("params", None)
            current_url = next_url

        raise HttpClientError(f"too many redirects for {url}")

    async def get(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def head(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs) -> httpx.Response:
        return await self.request("OPTIONS", url, **kwargs)
