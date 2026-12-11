"""IPVS connection-sync generation/fencing validator.

This package is a deterministic, offline state-machine validator for the
failure modes described by the IPVS connection synchronization task.  It does
not send packets or configure a kernel; it models logical time, director
generations, flow incarnations, sync batches, NAT allocations and backend
drain barriers.
"""

from .bounded import BoundedMap, CapacityExceeded, MemoryLimits
from .engine import IpvsSyncValidator
from .metrics import SloLimits, SloMeasurement, evaluate_slo
from .models import (
    Finding,
    FiveTuple,
    FlowKey,
    NatMapping,
    Packet,
    SyncBatch,
    TemplateEntry,
)
from .scenario import canonical_incident, run_acceptance

__all__ = [
    "BoundedMap",
    "CapacityExceeded",
    "Finding",
    "FiveTuple",
    "FlowKey",
    "IpvsSyncValidator",
    "MemoryLimits",
    "NatMapping",
    "Packet",
    "SloLimits",
    "SloMeasurement",
    "SyncBatch",
    "TemplateEntry",
    "canonical_incident",
    "evaluate_slo",
    "run_acceptance",
]

__version__ = "0.1.0"
