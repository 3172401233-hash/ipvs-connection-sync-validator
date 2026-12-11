"""Bounded in-memory containers used by every safety-critical store."""

from __future__ import annotations

import sys
from collections import OrderedDict
from typing import Any, Callable, Dict, Generic, Iterator, Optional, Tuple, TypeVar

K = TypeVar("K")
V = TypeVar("V")


class CapacityExceeded(RuntimeError):
    """Raised when a safety-critical store reaches its configured bound."""


def _default_size(key: Any, value: Any) -> int:
    size = sys.getsizeof(key) + sys.getsizeof(value)
    estimated = getattr(value, "estimated_bytes", None)
    if callable(estimated):
        try:
            size = max(size, int(estimated()))
        except Exception:
            pass
    return size


class BoundedMap(Generic[K, V]):
    """Ordered map with hard entry and approximate byte limits.

    The default policy is fail-closed: inserting a new key beyond a limit raises
    :class:`CapacityExceeded` instead of silently dropping safety state.  Cache
    tables that only retain recent receipts may use ``evict_on_full=True`` and
    get deterministic LRU eviction.
    """

    def __init__(
        self,
        max_entries: int,
        name: str,
        max_bytes: Optional[int] = None,
        entry_size: Optional[Callable[[K, V], int]] = None,
        evict_on_full: bool = False,
    ) -> None:
        if not isinstance(max_entries, int) or max_entries <= 0:
            raise ValueError("max_entries must be a positive integer")
        if max_bytes is not None and max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._entry_size = entry_size or _default_size
        self.evict_on_full = evict_on_full
        self._data: "OrderedDict[K, V]" = OrderedDict()
        self._bytes = 0
        self.insert_rejections = 0
        self.evictions = 0

    def _size_of(self, key: K, value: V) -> int:
        try:
            size = int(self._entry_size(key, value))
        except Exception:
            size = sys.getsizeof(key) + sys.getsizeof(value)
        return max(0, size)

    def __setitem__(self, key: K, value: V) -> None:
        if key in self._data:
            old = self._data[key]
            new_size = self._size_of(key, value)
            old_size = self._size_of(key, old)
            self._data[key] = value
            self._data.move_to_end(key)
            self._bytes += new_size - old_size
            if self.max_bytes is not None and self._bytes > self.max_bytes:
                raise CapacityExceeded(
                    "%s byte limit exceeded: %d > %d"
                    % (self.name, self._bytes, self.max_bytes)
                )
            return

        size = self._size_of(key, value)
        if self.max_bytes is not None and self._bytes + size > self.max_bytes:
            if not self.evict_on_full:
                self.insert_rejections += 1
                raise CapacityExceeded(
                    "%s byte limit reached: %d + %d > %d"
                    % (self.name, self._bytes, size, self.max_bytes)
                )
            while self._data and self._bytes + size > self.max_bytes:
                self._evict_oldest()

        if len(self._data) >= self.max_entries:
            if not self.evict_on_full:
                self.insert_rejections += 1
                raise CapacityExceeded(
                    "%s entry limit reached: %d/%d"
                    % (self.name, len(self._data), self.max_entries)
                )
            while len(self._data) >= self.max_entries:
                self._evict_oldest()

        self._data[key] = value
        self._data.move_to_end(key)
        self._bytes += size

    def __getitem__(self, key: K) -> V:
        value = self._data[key]
        self._data.move_to_end(key)
        return value

    def get(self, key: K, default: Optional[V] = None) -> Optional[V]:
        if key not in self._data:
            return default
        return self[key]

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __len__(self) -> int:
        return len(self._data)

    def __iter__(self) -> Iterator[K]:
        return iter(self._data)

    def keys(self) -> "OrderedDict[K, V].keys":
        return self._data.keys()

    def values(self) -> "OrderedDict[K, V].values":
        return self._data.values()

    def items(self) -> "OrderedDict[K, V].items":
        return self._data.items()

    def pop(self, key: K, default: Any = None) -> V:
        if key not in self._data:
            if default is not None or default is None:
                return default  # type: ignore[return-value]
            raise KeyError(key)
        value = self._data.pop(key)
        self._bytes -= self._size_of(key, value)
        return value

    def clear(self) -> None:
        self._data.clear()
        self._bytes = 0

    def _evict_oldest(self) -> None:
        key, value = self._data.popitem(last=False)
        self._bytes -= self._size_of(key, value)
        self.evictions += 1

    def memory_bytes(self) -> int:
        return max(0, self._bytes)

    def usage(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "entries": len(self._data),
            "max_entries": self.max_entries,
            "estimated_bytes": self.memory_bytes(),
            "max_bytes": self.max_bytes,
            "insert_rejections": self.insert_rejections,
            "evictions": self.evictions,
        }


class MemoryLimits:
    """Hard bounds for all five named state families plus audit ring."""

    def __init__(
        self,
        templates: int = 100_000,
        sync_batches: int = 10_000,
        nat_mappings: int = 65_536,
        waiting_flows: int = 10_000,
        backends: int = 1_024,
        virtual_services: int = 256,
        directors: int = 4_096,
        tombstones: int = 100_000,
        findings: int = 10_000,
        packet_decisions: int = 10_000,
        max_store_bytes: Optional[int] = None,
    ) -> None:
        values = {
            "templates": templates,
            "sync_batches": sync_batches,
            "nat_mappings": nat_mappings,
            "waiting_flows": waiting_flows,
            "backends": backends,
            "virtual_services": virtual_services,
            "directors": directors,
            "tombstones": tombstones,
            "findings": findings,
            "packet_decisions": packet_decisions,
        }
        for name, value in values.items():
            if not isinstance(value, int) or value <= 0:
                raise ValueError("memory limit %s must be positive" % name)
        if max_store_bytes is not None and max_store_bytes <= 0:
            raise ValueError("max_store_bytes must be positive")
        self.templates = templates
        self.sync_batches = sync_batches
        self.nat_mappings = nat_mappings
        self.waiting_flows = waiting_flows
        self.backends = backends
        self.virtual_services = virtual_services
        self.directors = directors
        self.tombstones = tombstones
        self.findings = findings
        self.packet_decisions = packet_decisions
        self.max_store_bytes = max_store_bytes

    def as_dict(self) -> Dict[str, int]:
        return {
            "templates": self.templates,
            "sync_batches": self.sync_batches,
            "nat_mappings": self.nat_mappings,
            "waiting_flows": self.waiting_flows,
            "backends": self.backends,
            "virtual_services": self.virtual_services,
            "directors": self.directors,
            "tombstones": self.tombstones,
            "findings": self.findings,
            "packet_decisions": self.packet_decisions,
        }
