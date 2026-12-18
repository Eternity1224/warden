class WardenError(Exception):
    pass


class ConfigError(WardenError):
    pass


class InvalidTargetError(WardenError):
    pass


class ScopeViolationError(WardenError):
    def __init__(self, target: str, reason: str = "target is outside the authorized scope"):
        self.target = target
        self.reason = reason
        super().__init__(f"{target}: {reason}")


class HttpClientError(WardenError):
    pass


class PluginError(WardenError):
    pass


class PluginLoadError(PluginError):
    pass


class DependencyCycleError(PluginError):
    pass


class StorageError(WardenError):
    pass


class ReportError(WardenError):
    pass
