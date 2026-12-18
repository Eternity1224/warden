from enum import Enum


class _RankedEnum(str, Enum):
    @property
    def rank(self) -> int:
        return list(type(self)).index(self)

    def __lt__(self, other):
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other):
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other):
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other):
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.rank >= other.rank

    def __str__(self) -> str:
        return self.value


class Severity(_RankedEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(_RankedEnum):
    TENTATIVE = "tentative"
    PROBABLE = "probable"
    CONFIRMED = "confirmed"
