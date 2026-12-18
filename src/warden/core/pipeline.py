from warden.core.context import Context
from warden.core.events import PHASE_STARTED, EventBus
from warden.core.plugins.base import Plugin
from warden.core.plugins.resolver import resolve
from warden.core.scheduler import STATUS_OK, STATUS_SKIPPED, PluginOutcome, run_batch


class Pipeline:
    def __init__(
        self,
        ctx: Context,
        plugin_classes: list[type[Plugin]],
        bus: EventBus,
        plugin_timeout: float = 300.0,
        max_parallel: int = 4,
    ):
        self.ctx = ctx
        self.plugin_classes = plugin_classes
        self.bus = bus
        self.plugin_timeout = plugin_timeout
        self.max_parallel = max_parallel

    async def run(self) -> list[PluginOutcome]:
        outcomes: list[PluginOutcome] = []
        current_phase: str | None = None

        for batch in resolve(self.plugin_classes):
            phase = batch[0].phase
            if phase != current_phase:
                current_phase = phase
                self.bus.emit(PHASE_STARTED, phase=phase)

            batch_outcomes = await run_batch(
                batch, self.ctx, self.bus, self.plugin_timeout, self.max_parallel
            )
            for outcome in batch_outcomes:
                if outcome.status == STATUS_OK:
                    self.ctx.executed.append(outcome.name)
                elif outcome.status == STATUS_SKIPPED:
                    self.ctx.skipped[outcome.name] = outcome.detail
            outcomes.extend(batch_outcomes)

        return outcomes
