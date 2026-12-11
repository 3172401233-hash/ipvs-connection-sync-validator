"""Domain models for generation-aware IPVS connection synchronization."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


PROTOCOL_TCP = "TCP"
PROTOCOL_UDP = "UDP"


class DirectorState:
    REGISTERED = "REGISTERED"
    ACTIVE = "ACTIVE"
    STANDBY = "STANDBY"
    CANDIDATE = "CANDIDATE"
    PARTITIONED = "PARTITIONED"
    RECOVERING = "RECOVERING"
    FENCED = "FENCED"


class FlowState:
    WAITING = "WAITING"
    ACTIVE = "ACTIVE"
    CLOSING = "CLOSING"
    CLOSED = "CLOSED"


class BackendState:
    HEALTHY = "HEALTHY"
    UNHEALTHY = "UNHEALTHY"
    DEGRADED = "DEGRADED"
    DRAINING = "DRAINING"
    REMOVED = "REMOVED"


class NatState:
    FREE = "FREE"
    ALLOCATED = "ALLOCATED"
    RECLAIMING = "RECLAIMING"


class Severity:
    BLOCKED = "BLOCKED_ATTEMPT"
    REJECTED = "REJECTED_COMMAND"
    INFO = "INFO"
    CAPACITY = "CAPACITY_LIMIT"
    SAFETY = "SAFETY_VIOLATION"


def _int(value: Any, default: int = 0) -> int:
    if value is None:
        return default
    return int(value)


@dataclass(frozen=True)
class FiveTuple:
    """A conventional IP five-tuple.

    The tuple is only a lookup key.  Reuse of its numeric values after closure
    creates a new :class:`FlowRecord` incarnation rather than mutating the old
    flow identity.
    """

    protocol: str = PROTOCOL_TCP
    src_ip: str = "192.0.2.10"
    src_port: int = 51000
    dst_ip: str = "10.0.0.1"
    dst_port: int = 80

    def __post_init__(self) -> None:
        if self.protocol.upper() not in (PROTOCOL_TCP, PROTOCOL_UDP):
            raise ValueError("unsupported protocol: %r" % self.protocol)
        if not (0 <= self.src_port <= 65535 and 0 <= self.dst_port <= 65535):
            raise ValueError("ports must be in 0..65535")

    def canonical(self) -> str:
        return "%s/%s:%d->%s:%d" % (
            self.protocol.upper(),
            self.src_ip,
            self.src_port,
            self.dst_ip,
            self.dst_port,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol": self.protocol.upper(),
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FiveTuple":
        return cls(
            protocol=str(data.get("protocol", PROTOCOL_TCP)),
            src_ip=str(data["src_ip"]),
            src_port=_int(data.get("src_port")),
            dst_ip=str(data["dst_ip"]),
            dst_port=_int(data.get("dst_port")),
        )

    def estimated_bytes(self) -> int:
        return 64 + len(self.canonical())


@dataclass(frozen=True)
class FlowKey:
    """Virtual-service-scoped five-tuple lookup key."""

    vs_id: str
    tuple: FiveTuple

    def canonical(self) -> str:
        return "%s|%s" % (self.vs_id, self.tuple.canonical())

    def to_dict(self) -> Dict[str, Any]:
        return {"vs_id": self.vs_id, "tuple": self.tuple.to_dict()}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FlowKey":
        return cls(
            vs_id=str(data["vs_id"]),
            tuple=FiveTuple.from_dict(data.get("tuple", data)),
        )

    def estimated_bytes(self) -> int:
        return 48 + len(self.vs_id) + self.tuple.estimated_bytes()


@dataclass(frozen=True)
class FlowIdentity:
    flow_id: str
    key: FlowKey
    incarnation: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "key": self.key.to_dict(),
            "incarnation": self.incarnation,
        }


@dataclass
class VirtualService:
    vs_id: str
    vip: str
    port: int
    protocol: str = PROTOCOL_TCP

    def estimated_bytes(self) -> int:
        return 96 + len(self.vs_id) + len(self.vip)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vs_id": self.vs_id,
            "vip": self.vip,
            "port": self.port,
            "protocol": self.protocol,
        }


@dataclass
class DirectorRecord:
    vs_id: str
    director_id: str
    term: int = 0
    state: str = DirectorState.REGISTERED
    fence_token: int = 0
    lease_expires_at: int = 0
    last_seen_at: int = 0
    config_version: int = 0
    sync_failures: int = 0
    active_since: Optional[int] = None

    @property
    def effective_active(self) -> bool:
        return self.state == DirectorState.ACTIVE

    def estimated_bytes(self) -> int:
        return 160 + len(self.vs_id) + len(self.director_id)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vs_id": self.vs_id,
            "director_id": self.director_id,
            "term": self.term,
            "state": self.state,
            "fence_token": self.fence_token,
            "lease_expires_at": self.lease_expires_at,
            "last_seen_at": self.last_seen_at,
            "config_version": self.config_version,
            "sync_failures": self.sync_failures,
            "active_since": self.active_since,
        }


@dataclass
class BackendRecord:
    vs_id: str
    backend_id: str
    address: str
    state: str = BackendState.HEALTHY
    health_epoch: int = 1
    drain_epoch: int = 0
    admission_epoch: int = 1
    healthy: bool = True
    last_health_at: int = 0
    drain_started_at: Optional[int] = None
    drain_reason: Optional[str] = None
    updated_at: int = 0

    def estimated_bytes(self) -> int:
        return 192 + len(self.vs_id) + len(self.backend_id) + len(self.address)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vs_id": self.vs_id,
            "backend_id": self.backend_id,
            "address": self.address,
            "state": self.state,
            "health_epoch": self.health_epoch,
            "drain_epoch": self.drain_epoch,
            "admission_epoch": self.admission_epoch,
            "healthy": self.healthy,
            "last_health_at": self.last_health_at,
            "drain_started_at": self.drain_started_at,
            "drain_reason": self.drain_reason,
            "updated_at": self.updated_at,
        }


@dataclass
class NatMapping:
    mapping_id: str
    nat_ip: str
    nat_port: int
    protocol: str
    tenant_id: str
    flow_id: str
    incarnation: int
    backend_id: str
    allocation_epoch: int
    version: int = 1
    state: str = NatState.ALLOCATED
    created_at: int = 0
    released_at: Optional[int] = None

    def estimated_bytes(self) -> int:
        return 224 + sum(
            len(x)
            for x in (
                self.mapping_id,
                self.nat_ip,
                self.protocol,
                self.tenant_id,
                self.flow_id,
                self.backend_id,
            )
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mapping_id": self.mapping_id,
            "nat_ip": self.nat_ip,
            "nat_port": self.nat_port,
            "protocol": self.protocol,
            "tenant_id": self.tenant_id,
            "flow_id": self.flow_id,
            "incarnation": self.incarnation,
            "backend_id": self.backend_id,
            "allocation_epoch": self.allocation_epoch,
            "version": self.version,
            "state": self.state,
            "created_at": self.created_at,
            "released_at": self.released_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NatMapping":
        return cls(
            mapping_id=str(data["mapping_id"]),
            nat_ip=str(data["nat_ip"]),
            nat_port=_int(data["nat_port"]),
            protocol=str(data.get("protocol", PROTOCOL_TCP)),
            tenant_id=str(data["tenant_id"]),
            flow_id=str(data["flow_id"]),
            incarnation=_int(data.get("incarnation", 1)),
            backend_id=str(data["backend_id"]),
            allocation_epoch=_int(data.get("allocation_epoch", 1)),
            version=_int(data.get("version", 1)),
            state=str(data.get("state", NatState.ALLOCATED)),
            created_at=_int(data.get("created_at")),
            released_at=data.get("released_at"),
        )


@dataclass
class WaitingFlow:
    flow_id: str
    key: FlowKey
    created_at: int
    director_id: str
    timeout_at: int
    client_isn: int = 0

    def estimated_bytes(self) -> int:
        return 128 + len(self.flow_id) + len(self.director_id) + self.key.estimated_bytes()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "key": self.key.to_dict(),
            "created_at": self.created_at,
            "director_id": self.director_id,
            "timeout_at": self.timeout_at,
            "client_isn": self.client_isn,
        }


@dataclass
class FlowRecord:
    flow_id: str
    vs_id: str
    key: FlowKey
    incarnation: int
    state: str = FlowState.WAITING
    owner_director_id: Optional[str] = None
    director_term: int = 0
    backend_id: Optional[str] = None
    backend_generation: int = 0
    nat_mapping_id: Optional[str] = None
    nat_allocation_epoch: int = 0
    nat_ip: Optional[str] = None
    nat_port: Optional[int] = None
    tenant_id: Optional[str] = None
    template_version: int = 0
    created_at: int = 0
    updated_at: int = 0
    closed_at: Optional[int] = None
    client_isn: int = 0
    expected_client_seq: int = 0
    client_seq_high: int = 0
    packet_count: int = 0
    byte_count: int = 0
    close_reason: Optional[str] = None

    @property
    def identity(self) -> FlowIdentity:
        return FlowIdentity(self.flow_id, self.key, self.incarnation)

    def estimated_bytes(self) -> int:
        return 320 + len(self.flow_id) + len(self.vs_id) + self.key.estimated_bytes()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "vs_id": self.vs_id,
            "key": self.key.to_dict(),
            "incarnation": self.incarnation,
            "state": self.state,
            "owner_director_id": self.owner_director_id,
            "director_term": self.director_term,
            "backend_id": self.backend_id,
            "backend_generation": self.backend_generation,
            "nat_mapping_id": self.nat_mapping_id,
            "nat_allocation_epoch": self.nat_allocation_epoch,
            "nat_ip": self.nat_ip,
            "nat_port": self.nat_port,
            "tenant_id": self.tenant_id,
            "template_version": self.template_version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "closed_at": self.closed_at,
            "client_isn": self.client_isn,
            "expected_client_seq": self.expected_client_seq,
            "client_seq_high": self.client_seq_high,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "close_reason": self.close_reason,
        }


@dataclass
class FlowTombstone:
    flow_id: str
    key: FlowKey
    incarnation: int
    closed_at: int
    reason: str
    client_isn: int
    final_client_seq: int
    backend_id: Optional[str] = None
    nat_allocation_epoch: int = 0

    def estimated_bytes(self) -> int:
        return 160 + len(self.flow_id) + len(self.reason) + self.key.estimated_bytes()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "key": self.key.to_dict(),
            "incarnation": self.incarnation,
            "closed_at": self.closed_at,
            "reason": self.reason,
            "client_isn": self.client_isn,
            "final_client_seq": self.final_client_seq,
            "backend_id": self.backend_id,
            "nat_allocation_epoch": self.nat_allocation_epoch,
        }


@dataclass
class TemplateEntry:
    template_id: str
    flow_id: str
    vs_id: str
    key: FlowKey
    incarnation: int
    version: int
    director_id: str
    term: int
    state: str
    backend_id: str
    backend_generation: int
    nat_mapping_id: str
    nat_ip: str
    nat_port: int
    nat_allocation_epoch: int
    tenant_id: str
    client_isn: int = 0
    client_seq_high: int = 0
    updated_at: int = 0
    checksum: str = ""

    def estimated_bytes(self) -> int:
        return 384 + self.key.estimated_bytes() + sum(
            len(x)
            for x in (
                self.template_id,
                self.flow_id,
                self.vs_id,
                self.director_id,
                self.backend_id,
                self.nat_mapping_id,
                self.nat_ip,
                self.tenant_id,
                self.checksum,
            )
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "flow_id": self.flow_id,
            "vs_id": self.vs_id,
            "key": self.key.to_dict(),
            "incarnation": self.incarnation,
            "version": self.version,
            "director_id": self.director_id,
            "term": self.term,
            "state": self.state,
            "backend_id": self.backend_id,
            "backend_generation": self.backend_generation,
            "nat_mapping_id": self.nat_mapping_id,
            "nat_ip": self.nat_ip,
            "nat_port": self.nat_port,
            "nat_allocation_epoch": self.nat_allocation_epoch,
            "tenant_id": self.tenant_id,
            "client_isn": self.client_isn,
            "client_seq_high": self.client_seq_high,
            "updated_at": self.updated_at,
            "checksum": self.checksum,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TemplateEntry":
        return cls(
            template_id=str(data["template_id"]),
            flow_id=str(data["flow_id"]),
            vs_id=str(data["vs_id"]),
            key=FlowKey.from_dict(data["key"]),
            incarnation=_int(data.get("incarnation", 1)),
            version=_int(data.get("version", 1)),
            director_id=str(data["director_id"]),
            term=_int(data.get("term", 1)),
            state=str(data.get("state", FlowState.ACTIVE)),
            backend_id=str(data["backend_id"]),
            backend_generation=_int(data.get("backend_generation", 1)),
            nat_mapping_id=str(data["nat_mapping_id"]),
            nat_ip=str(data["nat_ip"]),
            nat_port=_int(data["nat_port"]),
            nat_allocation_epoch=_int(data.get("nat_allocation_epoch", 1)),
            tenant_id=str(data["tenant_id"]),
            client_isn=_int(data.get("client_isn")),
            client_seq_high=_int(data.get("client_seq_high")),
            updated_at=_int(data.get("updated_at")),
            checksum=str(data.get("checksum", "")),
        )


@dataclass
class BackendHealthEntry:
    vs_id: str
    backend_id: str
    healthy: bool
    at: int
    observer_director_id: Optional[str] = None
    health_epoch: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vs_id": self.vs_id,
            "backend_id": self.backend_id,
            "healthy": self.healthy,
            "at": self.at,
            "observer_director_id": self.observer_director_id,
            "health_epoch": self.health_epoch,
        }


@dataclass
class SyncBatch:
    batch_id: str
    vs_id: str
    source_director: str
    term: int
    sequence: int
    created_at: int
    templates: List[TemplateEntry] = field(default_factory=list)
    nat_mappings: List[NatMapping] = field(default_factory=list)
    backend_updates: List[BackendHealthEntry] = field(default_factory=list)
    checksum: str = ""

    def estimated_bytes(self) -> int:
        return 256 + sum(item.estimated_bytes() for item in self.templates) + sum(
            item.estimated_bytes() for item in self.nat_mappings
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "vs_id": self.vs_id,
            "source_director": self.source_director,
            "term": self.term,
            "sequence": self.sequence,
            "created_at": self.created_at,
            "templates": [item.to_dict() for item in self.templates],
            "nat_mappings": [item.to_dict() for item in self.nat_mappings],
            "backend_updates": [item.to_dict() for item in self.backend_updates],
            "checksum": self.checksum,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SyncBatch":
        return cls(
            batch_id=str(data["batch_id"]),
            vs_id=str(data["vs_id"]),
            source_director=str(data["source_director"]),
            term=_int(data.get("term", 1)),
            sequence=_int(data.get("sequence", 1)),
            created_at=_int(data.get("created_at")),
            templates=[TemplateEntry.from_dict(x) for x in data.get("templates", [])],
            nat_mappings=[NatMapping.from_dict(x) for x in data.get("nat_mappings", [])],
            backend_updates=[
                BackendHealthEntry(**x) for x in data.get("backend_updates", [])
            ],
            checksum=str(data.get("checksum", "")),
        )


@dataclass
class Packet:
    at: int
    vs_id: str
    tuple: FiveTuple
    flags: str = "DATA"
    seq: int = 0
    ack: int = 0
    payload_bytes: int = 0
    director_id: Optional[str] = None
    flow_id: Optional[str] = None
    proposed_backend_id: Optional[str] = None
    proposed_nat_mapping_id: Optional[str] = None
    proposed_nat_epoch: Optional[int] = None
    proposed_tenant_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "at": self.at,
            "vs_id": self.vs_id,
            "tuple": self.tuple.to_dict(),
            "flags": self.flags,
            "seq": self.seq,
            "ack": self.ack,
            "payload_bytes": self.payload_bytes,
            "director_id": self.director_id,
            "flow_id": self.flow_id,
            "proposed_backend_id": self.proposed_backend_id,
            "proposed_nat_mapping_id": self.proposed_nat_mapping_id,
            "proposed_nat_epoch": self.proposed_nat_epoch,
            "proposed_tenant_id": self.proposed_tenant_id,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Packet":
        return cls(
            at=_int(data.get("at")),
            vs_id=str(data["vs_id"]),
            tuple=FiveTuple.from_dict(data["tuple"]),
            flags=str(data.get("flags", "DATA")),
            seq=_int(data.get("seq")),
            ack=_int(data.get("ack")),
            payload_bytes=_int(data.get("payload_bytes")),
            director_id=data.get("director_id"),
            flow_id=data.get("flow_id"),
            proposed_backend_id=data.get("proposed_backend_id"),
            proposed_nat_mapping_id=data.get("proposed_nat_mapping_id"),
            proposed_nat_epoch=_int(data["proposed_nat_epoch"])
            if data.get("proposed_nat_epoch") is not None
            else None,
            proposed_tenant_id=data.get("proposed_tenant_id"),
        )


@dataclass
class Finding:
    at: int
    code: str
    severity: str
    vs_id: str
    subject: str
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "at": self.at,
            "code": self.code,
            "severity": self.severity,
            "vs_id": self.vs_id,
            "subject": self.subject,
            "detail": self.detail,
        }


@dataclass
class Decision:
    at: int
    allowed: bool
    code: str
    action: str
    vs_id: str
    subject: str
    detail: str = ""
    flow_id: Optional[str] = None
    backend_id: Optional[str] = None
    nat_mapping_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "at": self.at,
            "allowed": self.allowed,
            "code": self.code,
            "action": self.action,
            "vs_id": self.vs_id,
            "subject": self.subject,
            "detail": self.detail,
            "flow_id": self.flow_id,
            "backend_id": self.backend_id,
            "nat_mapping_id": self.nat_mapping_id,
        }


@dataclass
class BatchResult:
    batch_id: str
    accepted: bool
    code: str
    at: int
    applied_templates: List[str] = field(default_factory=list)
    applied_nat_mappings: List[str] = field(default_factory=list)
    duplicate: bool = False
    detail: str = ""
    decisions: List[Decision] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "accepted": self.accepted,
            "code": self.code,
            "at": self.at,
            "applied_templates": self.applied_templates,
            "applied_nat_mappings": self.applied_nat_mappings,
            "duplicate": self.duplicate,
            "detail": self.detail,
            "decisions": [item.to_dict() for item in self.decisions],
        }
