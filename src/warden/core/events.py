import logging
from collections import defaultdict
from collections.abc import Callable
from typing import Any

SCAN_STARTED = "scan_started"
PHASE_STARTED = "phase_started"
PLUGIN_STARTED = "plugin_started"
PLUGIN_FINISHED = "plugin_finished"
PLUGIN_SKIPPED = "plugin_skipped"
PLUGIN_FAILED = "plugin_failed"
FINDING = "finding"
SCAN_FINISHED = "scan_finished"
ANY = "*"

Handler = Callable[[str, dict[str, Any]], None]

logger = logging.getLogger(__name__)


class EventBus:
    def __init__(self) -> None:
        self._handlers: dict[str, list[Handler]] = defaultdict(list)

    def subscribe(self, event: str, handler: Handler) -> None:
        self._handlers[event].append(handler)

    def emit(self, event: str, **payload: Any) -> None:
        handlers = (*self._handlers.get(event, ()), *self._handlers.get(ANY, ()))
        for handler in handlers:
            try:
                handler(event, payload)
            except Exception:
                logger.debug("event handler failed for %s", event, exc_info=True)
