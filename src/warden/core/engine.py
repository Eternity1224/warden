import asyncio
from datetime import datetime, timezone

from warden.core.context import Context
from warden.core.events import SCAN_FINISHED, SCAN_STARTED, EventBus
from warden.core.http.client import HttpClient
from warden.core.models import Endpoint
from warden.core.pipeline import Pipeline
from warden.core.plugins.loader import build_registry
from warden.core.plugins.registry import PluginRegistry
from warden.core.result import ScanResult
from warden.core.settings import ScanConfig

DEFAULT_PLUGIN_TIMEOUT = 300.0
DEFAULT_PLUGIN_PARALLELISM = 4


async def run_scan_async(
    config: ScanConfig,
    registry: PluginRegistry | None = None,
    bus: EventBus | None = None,
) -> ScanResult:
    config.validate()
    target = config.build_target()
    scope = config.build_scope()
    scope.ensure(target.url)

    if registry is None:
        registry, _ = build_registry()
    plugin_classes = registry.select(names=config.plugins)
    bus = bus or EventBus()

    started_at = datetime.now(timezone.utc)
    async with HttpClient(
        scope,
        rate=config.rate,
        timeout=config.timeout,
        concurrency=config.concurrency,
        proxy=config.proxy,
        verify=config.verify_tls,
    ) as http:
        ctx = Context(target=target, scope=scope, http=http)
        ctx.add_endpoint(Endpoint(url=target.url, source="seed"))

        bus.emit(
            SCAN_STARTED,
            target=target.url,
            mode=config.mode,
            plugins=[plugin_cls.name for plugin_cls in plugin_classes],
        )
        pipeline = Pipeline(
            ctx,
            plugin_classes,
            bus,
            plugin_timeout=DEFAULT_PLUGIN_TIMEOUT,
            max_parallel=DEFAULT_PLUGIN_PARALLELISM,
        )
        outcomes = await pipeline.run()

        result = ScanResult(
            target=target.url,
            config=config.to_dict(),
            started_at=started_at,
            finished_at=datetime.now(timezone.utc),
            endpoints=list(ctx.endpoints.values()),
            technologies=dict(ctx.technologies),
            subdomains=sorted(ctx.subdomains),
            findings=ctx.findings_sorted(),
            outcomes=outcomes,
            request_count=http.request_count,
            blocked_count=http.blocked_count,
        )

    bus.emit(SCAN_FINISHED, result=result)
    return result


def run_scan(config: ScanConfig, bus: EventBus | None = None) -> ScanResult:
    return asyncio.run(run_scan_async(config, bus=bus))
