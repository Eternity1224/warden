import asyncio
import time
from dataclasses import dataclass, field

from warden.core.context import Context
from warden.core.events import (
    FINDING,
    PLUGIN_FAILED,
    PLUGIN_FINISHED,
    PLUGIN_SKIPPED,
    PLUGIN_STARTED,
    EventBus,
)
from warden.core.models import Finding
from warden.core.plugins.base import Plugin

STATUS_OK = "ok"
STATUS_SKIPPED = "skipped"
STATUS_FAILED = "failed"
STATUS_TIMEOUT = "timeout"

REQUIREMENT_LABELS = {
    "endpoints": "aucun endpoint découvert",
    "params": "aucun paramètre découvert",
    "technologies": "aucune technologie détectée",
    "subdomains": "aucun sous-domaine découvert",
    "pages": "aucune page HTML analysée",
    "scripts": "aucun fichier JavaScript découvert",
}


@dataclass
class PluginOutcome:
    name: str
    phase: str
    status: str
    findings: list[Finding] = field(default_factory=list)
    detail: str = ""
    duration: float = 0.0


def describe_missing(requirements: list[str]) -> str:
    labels = []
    for item in requirements:
        if item.startswith("tech:"):
            labels.append(f"technologie {item[5:]} non détectée")
        else:
            labels.append(REQUIREMENT_LABELS.get(item, f"prérequis manquant : {item}"))
    return ", ".join(labels)


async def _execute(plugin_cls: type[Plugin], ctx: Context, timeout: float) -> PluginOutcome:
    started = time.monotonic()
    try:
        findings = await asyncio.wait_for(plugin_cls().run(ctx), timeout)
    except asyncio.TimeoutError:
        return PluginOutcome(
            plugin_cls.name,
            plugin_cls.phase,
            STATUS_TIMEOUT,
            detail=f"timeout après {timeout:g} s",
            duration=time.monotonic() - started,
        )
    except Exception as exc:
        return PluginOutcome(
            plugin_cls.name,
            plugin_cls.phase,
            STATUS_FAILED,
            detail=f"{type(exc).__name__}: {exc}",
            duration=time.monotonic() - started,
        )
    return PluginOutcome(
        plugin_cls.name,
        plugin_cls.phase,
        STATUS_OK,
        findings=list(findings or []),
        duration=time.monotonic() - started,
    )


async def run_batch(
    plugin_classes: list[type[Plugin]],
    ctx: Context,
    bus: EventBus,
    timeout: float = 300.0,
    max_parallel: int = 4,
) -> list[PluginOutcome]:
    semaphore = asyncio.Semaphore(max(1, max_parallel))

    async def worker(plugin_cls: type[Plugin]) -> PluginOutcome:
        missing = plugin_cls.missing_requirements(ctx)
        if missing:
            outcome = PluginOutcome(
                plugin_cls.name,
                plugin_cls.phase,
                STATUS_SKIPPED,
                detail=describe_missing(missing),
            )
            bus.emit(PLUGIN_SKIPPED, name=plugin_cls.name, reason=outcome.detail)
            return outcome

        async with semaphore:
            bus.emit(PLUGIN_STARTED, name=plugin_cls.name, phase=plugin_cls.phase)
            outcome = await _execute(plugin_cls, ctx, timeout)

        if outcome.status == STATUS_OK:
            for finding in outcome.findings:
                if ctx.add_finding(finding):
                    bus.emit(FINDING, finding=finding)
            bus.emit(
                PLUGIN_FINISHED,
                name=plugin_cls.name,
                findings=len(outcome.findings),
                duration=outcome.duration,
            )
        else:
            bus.emit(PLUGIN_FAILED, name=plugin_cls.name, error=outcome.detail)
        return outcome

    return list(await asyncio.gather(*(worker(plugin_cls) for plugin_cls in plugin_classes)))
