"""Authoritative in-memory state families and their generation guards."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .bounded import BoundedMap, CapacityExceeded, MemoryLimits
from .models import (
    BackendRecord,
    BackendState,
    DirectorRecord,
    DirectorState,
    FlowKey,
    FlowRecord,
    FlowState,
    FlowTombstone,
    NatMapping,
    NatState,
    Packet,
    SyncBatch,
    TemplateEntry,
    WaitingFlow,
)


@dataclass
class ElectionResult:
    vs_id: str
    director_id: str
    term: int
    fence_token: int
    promoted_at: int
    previous_leader: Optional[str]
    switch_latency_ms: Optional[int]


@dataclass
class BatchReceipt:
    batch_id: str
    checksum: str
    term: int
    sequence: int
    applied_at: int
    accepted: bool

    def estimated_bytes(self) -> int:
        return 96 + len(self.batch_id) + len(self.checksum)


@dataclass
class PortLease:
    nat_ip: str
    protocol: str
    nat_port: int
    epoch: int
    state: str
    mapping_id: Optional[str] = None
    tenant_id: Optional[str] = None
    flow_id: Optional[str] = None
    allocation_at: int = 0
    reclaim_at: int = 0

    @property
    def key(self) -> Tuple[str, str, int]:
        return (self.nat_ip, self.protocol.upper(), self.nat_port)

    def estimated_bytes(self) -> int:
        return 160 + len(self.nat_ip) + len(self.protocol) + len(
            self.mapping_id or ""
        ) + len(self.tenant_id or "") + len(self.flow_id or "")


class ControlPlane:
    """One monotonic leader generation per virtual service."""

    def __init__(self, limits: MemoryLimits) -> None:
        self.limits = limits
        self.directors = BoundedMap[Tuple[str, str], DirectorRecord](
            limits.directors, "directors", max_bytes=limits.max_store_bytes
        )
        self.terms: Dict[str, int] = {}
        self.leaders: Dict[str, str] = {}
        self.fence_tokens: Dict[str, int] = {}
        self.election_started_at: Dict[str, int] = {}
        self.promoted_at: Dict[str, int] = {}

    def register(self, at: int, vs_id: str, director_id: str) -> DirectorRecord:
        key = (vs_id, director_id)
        record = self.directors.get(key)
        if record is None:
            record = DirectorRecord(
                vs_id=vs_id,
                director_id=director_id,
                last_seen_at=at,
            )
            self.directors[key] = record
        else:
            record.last_seen_at = at
        return record

    def get(self, vs_id: str, director_id: str) -> Optional[DirectorRecord]:
        return self.directors.get((vs_id, director_id))

    def director_for_batch(self, batch: SyncBatch) -> Optional[DirectorRecord]:
        return self.get(batch.vs_id, batch.source_director)

    def begin_failover(self, at: int, vs_id: str, reason: str = "") -> None:
        self.election_started_at[vs_id] = at

    def elect(
        self,
        at: int,
        vs_id: str,
        director_id: str,
        lease_ms: int = 30_000,
    ) -> ElectionResult:
        record = self.register(at, vs_id, director_id)
        previous_leader = self.leaders.get(vs_id)
        current_term = self.terms.get(vs_id, 0)
        same_active_leader = (
            previous_leader == director_id
            and record.state == DirectorState.ACTIVE
            and record.term == current_term
        )

        if same_active_leader:
            record.lease_expires_at = at + lease_ms
            record.last_seen_at = at
            latency = None
        else:
            new_term = current_term + 1
            new_fence = self.fence_tokens.get(vs_id, 0) + 1
            for candidate in self.directors.values():
                if candidate.vs_id != vs_id:
                    continue
                if candidate.director_id == director_id:
                    continue
                candidate.state = DirectorState.FENCED
                candidate.sync_failures += 1 if candidate.state else 0
            record.term = new_term
            record.fence_token = new_fence
            record.state = DirectorState.ACTIVE
            record.active_since = at
            record.lease_expires_at = at + lease_ms
            record.last_seen_at = at
            self.terms[vs_id] = new_term
            self.fence_tokens[vs_id] = new_fence
            self.leaders[vs_id] = director_id
            self.promoted_at[vs_id] = at
            started = self.election_started_at.pop(vs_id, None)
            latency = None if started is None else max(0, at - started)

        return ElectionResult(
            vs_id=vs_id,
            director_id=director_id,
            term=record.term,
            fence_token=record.fence_token,
            promoted_at=at,
            previous_leader=previous_leader,
            switch_latency_ms=latency,
        )

    def partition(self, at: int, vs_id: str, director_id: str) -> DirectorRecord:
        record = self.get(vs_id, director_id)
        if record is None:
            raise KeyError("unknown director %s/%s" % (vs_id, director_id))
        record.state = DirectorState.PARTITIONED
        record.last_seen_at = at
        return record

    def recover(self, at: int, vs_id: str, director_id: str) -> Tuple[DirectorRecord, bool]:
        record = self.get(vs_id, director_id)
        if record is None:
            raise KeyError("unknown director %s/%s" % (vs_id, director_id))
        current_term = self.terms.get(vs_id, 0)
        leader = self.leaders.get(vs_id)
        if record.term < current_term or leader != director_id:
            record.state = DirectorState.FENCED
            record.last_seen_at = at
            return record, True
        record.state = DirectorState.ACTIVE
        record.last_seen_at = at
        record.lease_expires_at = at + max(1, record.lease_expires_at - at + 30_000)
        return record, False

    def heartbeat(self, at: int, vs_id: str, director_id: str, lease_ms: int = 30_000) -> bool:
        record = self.get(vs_id, director_id)
        if record is None or record.state != DirectorState.ACTIVE:
            return False
        if self.terms.get(vs_id, 0) != record.term or self.leaders.get(vs_id) != director_id:
            record.state = DirectorState.FENCED
            return False
        record.last_seen_at = at
        record.lease_expires_at = at + lease_ms
        return True

    def active_directors(self, vs_id: str) -> List[DirectorRecord]:
        return [
            record
            for record in self.directors.values()
            if record.vs_id == vs_id and record.state == DirectorState.ACTIVE
        ]

    def is_valid_batch_source(self, batch: SyncBatch) -> Tuple[bool, str]:
        record = self.director_for_batch(batch)
        if record is None:
            return False, "UNKNOWN_DIRECTOR"
        current_term = self.terms.get(batch.vs_id, 0)
        leader = self.leaders.get(batch.vs_id)
        if batch.term < current_term:
            return False, "STALE_DIRECTOR_TERM"
        if batch.term > current_term:
            return False, "FUTURE_DIRECTOR_TERM"
        if record.state != DirectorState.ACTIVE:
            return False, "DIRECTOR_NOT_ACTIVE"
        if leader != batch.source_director:
            return False, "DIRECTOR_NOT_LEADER"
        if record.fence_token <= 0 or record.term != batch.term:
            return False, "DIRECTOR_FENCE_INVALID"
        return True, "OK"

    def memory_usage(self) -> Dict[str, Any]:
        return {"directors": self.directors.usage()}


class BackendRegistry:
    def __init__(self, limits: MemoryLimits) -> None:
        self.limits = limits
        self.backends = BoundedMap[Tuple[str, str], BackendRecord](
            limits.backends, "backend_state", max_bytes=limits.max_store_bytes
        )

    def register(
        self,
        at: int,
        vs_id: str,
        backend_id: str,
        address: str,
    ) -> BackendRecord:
        key = (vs_id, backend_id)
        record = self.backends.get(key)
        if record is None:
            record = BackendRecord(
                vs_id=vs_id,
                backend_id=backend_id,
                address=address,
                updated_at=at,
                last_health_at=at,
            )
            self.backends[key] = record
        return record

    def get(self, vs_id: str, backend_id: str) -> Optional[BackendRecord]:
        return self.backends.get((vs_id, backend_id))

    def report_health(
        self,
        at: int,
        vs_id: str,
        backend_id: str,
        healthy: bool,
        observer: Optional[str] = None,
    ) -> BackendRecord:
        record = self.get(vs_id, backend_id)
        if record is None:
            raise KeyError("unknown backend %s/%s" % (vs_id, backend_id))
        record.health_epoch += 1
        record.last_health_at = at
        record.updated_at = at
        record.healthy = healthy
        if record.state != BackendState.DRAINING:
            record.state = BackendState.HEALTHY if healthy else BackendState.UNHEALTHY
        return record

    def begin_drain(
        self,
        at: int,
        vs_id: str,
        backend_id: str,
        reason: str = "manual_drain",
    ) -> Tuple[BackendRecord, bool]:
        record = self.get(vs_id, backend_id)
        if record is None:
            raise KeyError("unknown backend %s/%s" % (vs_id, backend_id))
        if record.state == BackendState.DRAINING and record.drain_epoch > 0:
            return record, False
        record.drain_epoch += 1
        record.state = BackendState.DRAINING
        record.drain_started_at = at
        record.drain_reason = reason
        record.updated_at = at
        return record, True

    def readmit(
        self,
        at: int,
        vs_id: str,
        backend_id: str,
        drain_epoch: Optional[int] = None,
    ) -> Tuple[Optional[BackendRecord], str]:
        record = self.get(vs_id, backend_id)
        if record is None:
            return None, "UNKNOWN_BACKEND"
        if drain_epoch is not None and drain_epoch != record.drain_epoch:
            return record, "STALE_DRAIN_EPOCH"
        if record.state != BackendState.DRAINING:
            return record, "ALREADY_ADMITTED"
        record.state = BackendState.HEALTHY
        record.healthy = True
        record.admission_epoch += 1
        record.drain_started_at = None
        record.drain_reason = None
        record.updated_at = at
        return record, "OK"

    def route_gate(self, vs_id: str, backend_id: str) -> Tuple[bool, str, Optional[BackendRecord]]:
        record = self.get(vs_id, backend_id)
        if record is None:
            return False, "UNKNOWN_BACKEND", None
        if record.state == BackendState.DRAINING:
            return False, "BACKEND_DRAINING", record
        if record.state == BackendState.REMOVED:
            return False, "BACKEND_REMOVED", record
        if not record.healthy or record.state == BackendState.UNHEALTHY:
            return False, "BACKEND_UNHEALTHY", record
        return True, "OK", record

    def existing_packet_gate(
        self,
        record: Optional[FlowRecord],
        backend_id: str,
    ) -> Tuple[bool, str, Optional[BackendRecord]]:
        """Gate packets for an already-pinned flow.

        A drain barrier forbids *new flow selection*.  Flows created before
        the drain epoch remain pinned to the same backend and may use the drain
        grace period; a flow created after the barrier can never be installed
        by the strict new-flow gate.
        """
        ok, code, backend = self.route_gate(record.vs_id if record else "", backend_id)
        if ok or backend is None:
            return ok, code, backend
        if code == "BACKEND_DRAINING" and record is not None and backend is not None:
            drain_at = backend.drain_started_at or 0
            if record.backend_id == backend_id and record.created_at < drain_at:
                return True, "DRAIN_GRACE_EXISTING_FLOW", backend
        return False, code, backend

    def memory_usage(self) -> Dict[str, Any]:
        return {"backend_state": self.backends.usage()}


class NatRegistry:
    def __init__(self, limits: MemoryLimits, start_port: int = 30_000, end_port: int = 30_100) -> None:
        self.limits = limits
        self.start_port = start_port
        self.end_port = end_port
        self.mappings = BoundedMap[str, NatMapping](
            limits.nat_mappings, "nat_mappings", max_bytes=limits.max_store_bytes
        )
        self.ports = BoundedMap[Tuple[str, str, int], PortLease](
            limits.nat_mappings, "nat_port_leases", max_bytes=limits.max_store_bytes
        )
        self.mapping_counter = 0
        self.port_cursor = start_port

    def _port_key(self, nat_ip: str, protocol: str, port: int) -> Tuple[str, str, int]:
        return (nat_ip, protocol.upper(), port)

    def get_mapping(self, mapping_id: str) -> Optional[NatMapping]:
        return self.mappings.get(mapping_id)

    def get_port(self, nat_ip: str, protocol: str, port: int) -> Optional[PortLease]:
        return self.ports.get(self._port_key(nat_ip, protocol, port))

    def allocate(
        self,
        at: int,
        nat_ip: str,
        protocol: str,
        tenant_id: str,
        flow_id: str,
        incarnation: int,
        backend_id: str,
        requested_port: Optional[int] = None,
        reclaim_delay_ms: int = 0,
    ) -> NatMapping:
        protocol = protocol.upper()
        if requested_port is not None:
            port = requested_port
            lease = self.get_port(nat_ip, protocol, port)
            if lease is not None and lease.state == NatState.ALLOCATED:
                raise CapacityExceeded("NAT port %d is already allocated" % port)
            if lease is not None and lease.state == NatState.RECLAIMING and at < lease.reclaim_at:
                raise CapacityExceeded("NAT port %d is in reclaim cooldown" % port)
        else:
            port = self._find_free_port(nat_ip, protocol, at)
            lease = self.get_port(nat_ip, protocol, port)

        previous_epoch = lease.epoch if lease is not None else 0
        epoch = previous_epoch + 1
        self.mapping_counter += 1
        mapping_id = "nat-map-%06d" % self.mapping_counter
        mapping = NatMapping(
            mapping_id=mapping_id,
            nat_ip=nat_ip,
            nat_port=port,
            protocol=protocol,
            tenant_id=tenant_id,
            flow_id=flow_id,
            incarnation=incarnation,
            backend_id=backend_id,
            allocation_epoch=epoch,
            version=1,
            state=NatState.ALLOCATED,
            created_at=at,
        )
        self.mappings[mapping_id] = mapping
        self.ports[self._port_key(nat_ip, protocol, port)] = PortLease(
            nat_ip=nat_ip,
            protocol=protocol,
            nat_port=port,
            epoch=epoch,
            state=NatState.ALLOCATED,
            mapping_id=mapping_id,
            tenant_id=tenant_id,
            flow_id=flow_id,
            allocation_at=at,
        )
        return mapping

    def _find_free_port(self, nat_ip: str, protocol: str, at: int) -> int:
        for offset in range(self.end_port - self.start_port + 1):
            port = self.start_port + ((self.port_cursor - self.start_port + offset) % (
                self.end_port - self.start_port + 1
            ))
            lease = self.get_port(nat_ip, protocol, port)
            if lease is None:
                self.port_cursor = port + 1
                return port
            if lease.state == NatState.RECLAIMING and at >= lease.reclaim_at:
                self.port_cursor = port + 1
                return port
        raise CapacityExceeded("no free NAT ports in configured range")

    def release(self, mapping_id: str, at: int, reclaim_delay_ms: int = 0) -> Optional[PortLease]:
        mapping = self.mappings.pop(mapping_id, None)
        if mapping is None:
            return None
        key = self._port_key(mapping.nat_ip, mapping.protocol, mapping.nat_port)
        lease = self.ports.get(key)
        if lease is not None:
            lease.state = NatState.RECLAIMING
            lease.reclaim_at = at + max(0, reclaim_delay_ms)
            lease.tenant_id = mapping.tenant_id
            lease.flow_id = mapping.flow_id
        return lease

    def validate_entry(self, entry: NatMapping) -> Optional[str]:
        lease = self.get_port(entry.nat_ip, entry.protocol, entry.nat_port)
        if lease is None:
            active = self.get_mapping(entry.mapping_id)
            if active is None and entry.allocation_epoch > 1:
                return "UNKNOWN_NAT_EPOCH"
            return None
        if entry.allocation_epoch < lease.epoch:
            return "STALE_NAT_ALLOCATION_EPOCH"
        if entry.allocation_epoch == lease.epoch and lease.state == NatState.ALLOCATED:
            if lease.flow_id != entry.flow_id or lease.tenant_id != entry.tenant_id:
                return "NAT_PORT_TENANT_REUSE_CONFLICT"
        if entry.allocation_epoch > lease.epoch and lease.state == NatState.ALLOCATED:
            return "NAT_PORT_ACTIVE_REUSE_CONFLICT"
        return None

    def apply_entry(self, entry: NatMapping) -> None:
        existing = self.mappings.get(entry.mapping_id)
        if existing is not None and entry.version < existing.version:
            raise ValueError("stale NAT mapping version")
        self.mappings[entry.mapping_id] = entry
        self.ports[self._port_key(entry.nat_ip, entry.protocol, entry.nat_port)] = PortLease(
            nat_ip=entry.nat_ip,
            protocol=entry.protocol.upper(),
            nat_port=entry.nat_port,
            epoch=entry.allocation_epoch,
            state=entry.state if entry.state in (NatState.ALLOCATED, NatState.RECLAIMING) else NatState.ALLOCATED,
            mapping_id=entry.mapping_id,
            tenant_id=entry.tenant_id,
            flow_id=entry.flow_id,
            allocation_at=entry.created_at,
            reclaim_at=entry.released_at or 0,
        )

    def memory_usage(self) -> Dict[str, Any]:
        return {
            "nat_mappings": self.mappings.usage(),
            "nat_port_leases": self.ports.usage(),
        }


class FlowTable:
    def __init__(self, limits: MemoryLimits) -> None:
        self.limits = limits
        self.active = BoundedMap[str, FlowRecord](
            limits.templates, "connection_templates", max_bytes=limits.max_store_bytes
        )
        self.key_index = BoundedMap[FlowKey, str](
            limits.templates, "flow_key_index", max_bytes=limits.max_store_bytes
        )
        self.waiting = BoundedMap[str, WaitingFlow](
            limits.waiting_flows, "waiting_flows", max_bytes=limits.max_store_bytes
        )
        self.tombstones = BoundedMap[str, FlowTombstone](
            limits.tombstones, "flow_tombstones", max_bytes=limits.max_store_bytes
        )
        self.incarnations = BoundedMap[FlowKey, int](
            limits.tombstones, "incarnation_counters", max_bytes=limits.max_store_bytes
        )
        self.flow_counter = 0

    def next_incarnation(self, key: FlowKey) -> int:
        current = self.incarnations.get(key, 0) or 0
        nxt = current + 1
        self.incarnations[key] = nxt
        return nxt

    def create_waiting(
        self,
        at: int,
        key: FlowKey,
        director_id: str,
        client_isn: int = 0,
        timeout_ms: int = 5_000,
        flow_id: Optional[str] = None,
    ) -> WaitingFlow:
        if key in self.key_index:
            current_id = self.key_index[key]
            current = self.active.get(current_id)
            if current is not None and current.state != FlowState.CLOSED:
                raise CapacityExceeded("FLOW_KEY_ACTIVE:%s" % key.canonical())
        self.flow_counter += 1
        incarnation = self.next_incarnation(key)
        resolved_id = flow_id or "flow-%06d-inc%d" % (self.flow_counter, incarnation)
        waiting = WaitingFlow(
            flow_id=resolved_id,
            key=key,
            created_at=at,
            director_id=director_id,
            timeout_at=at + timeout_ms,
            client_isn=client_isn,
        )
        self.waiting[resolved_id] = waiting
        return waiting

    def activate(
        self,
        at: int,
        waiting: WaitingFlow,
        director_term: int,
        backend_id: str,
        backend_generation: int,
        mapping: NatMapping,
        template_version: int = 1,
    ) -> FlowRecord:
        self.waiting.pop(waiting.flow_id, None)
        record = FlowRecord(
            flow_id=waiting.flow_id,
            vs_id=waiting.key.vs_id,
            key=waiting.key,
            incarnation=self.incarnations.get(waiting.key, 1) or 1,
            state=FlowState.ACTIVE,
            owner_director_id=waiting.director_id,
            director_term=director_term,
            backend_id=backend_id,
            backend_generation=backend_generation,
            nat_mapping_id=mapping.mapping_id,
            nat_allocation_epoch=mapping.allocation_epoch,
            nat_ip=mapping.nat_ip,
            nat_port=mapping.nat_port,
            tenant_id=mapping.tenant_id,
            template_version=template_version,
            created_at=waiting.created_at,
            updated_at=at,
            client_isn=waiting.client_isn,
            expected_client_seq=waiting.client_isn + 1,
            client_seq_high=waiting.client_isn,
        )
        self.active[record.flow_id] = record
        self.key_index[record.key] = record.flow_id
        return record

    def get(self, flow_id: str) -> Optional[FlowRecord]:
        return self.active.get(flow_id)

    def current_for_key(self, key: FlowKey) -> Optional[FlowRecord]:
        flow_id = self.key_index.get(key)
        if flow_id is None:
            return None
        return self.active.get(flow_id)

    def tombstone(self, key: FlowKey, incarnation: int) -> Optional[FlowTombstone]:
        return self.tombstones.get("%s#%d" % (key.canonical(), incarnation))

    def close(
        self,
        at: int,
        flow_id: str,
        reason: str,
        final_seq: Optional[int] = None,
    ) -> Optional[FlowTombstone]:
        record = self.active.get(flow_id)
        if record is None:
            return None
        final = record.client_seq_high if final_seq is None else final_seq
        tombstone = FlowTombstone(
            flow_id=record.flow_id,
            key=record.key,
            incarnation=record.incarnation,
            closed_at=at,
            reason=reason,
            client_isn=record.client_isn,
            final_client_seq=final,
            backend_id=record.backend_id,
            nat_allocation_epoch=record.nat_allocation_epoch,
        )
        self.tombstones["%s#%d" % (record.key.canonical(), record.incarnation)] = tombstone
        record.state = FlowState.CLOSED
        record.closed_at = at
        record.close_reason = reason
        record.updated_at = at
        self.active.pop(flow_id, None)
        self.key_index.pop(record.key, None)
        self.waiting.pop(flow_id, None)
        return tombstone

    def stale_control_packet(self, record: FlowRecord, packet: Packet) -> Optional[str]:
        flags = packet.flags.upper()
        if packet.flow_id is not None and packet.flow_id != record.flow_id:
            return "FLOW_IDENTITY_MISMATCH"
        if flags in ("FIN", "RST"):
            if packet.seq < record.expected_client_seq:
                return "STALE_CONTROL_SEQUENCE"
            if packet.seq > record.client_seq_high + 4096:
                return "UNEXPECTED_CONTROL_SEQUENCE"
        return None

    def validate_template(self, entry: TemplateEntry) -> Optional[str]:
        current = self.current_for_key(entry.key)
        tombstone = self.tombstone(entry.key, entry.incarnation)
        if current is not None:
            if entry.flow_id != current.flow_id or entry.incarnation != current.incarnation:
                if entry.incarnation < current.incarnation:
                    return "STALE_FLOW_INCARNATION"
                return "FLOW_IDENTITY_CONFLICT"
            if entry.version <= current.template_version:
                return "TEMPLATE_VERSION_ROLLBACK"
            if entry.director_id != current.owner_director_id and entry.term < current.director_term:
                return "STALE_TEMPLATE_DIRECTOR"
            return None
        if tombstone is not None:
            if entry.version >= 1 and entry.state == FlowState.ACTIVE:
                return "RESURRECTED_CLOSED_FLOW"
            return "TEMPLATE_AFTER_TOMBSTONE"
        if entry.incarnation > 1:
            return "UNKNOWN_FLOW_INCARNATION"
        return None

    def apply_template(self, entry: TemplateEntry, at: int) -> FlowRecord:
        current = self.current_for_key(entry.key)
        if current is None:
            waiting = WaitingFlow(
                flow_id=entry.flow_id,
                key=entry.key,
                created_at=entry.updated_at or at,
                director_id=entry.director_id,
                timeout_at=at + 5_000,
                client_isn=entry.client_isn,
            )
            record = FlowRecord(
                flow_id=entry.flow_id,
                vs_id=entry.vs_id,
                key=entry.key,
                incarnation=entry.incarnation,
                state=entry.state if entry.state in (FlowState.ACTIVE, FlowState.CLOSING) else FlowState.ACTIVE,
                owner_director_id=entry.director_id,
                director_term=entry.term,
                backend_id=entry.backend_id,
                backend_generation=entry.backend_generation,
                nat_mapping_id=entry.nat_mapping_id,
                nat_allocation_epoch=entry.nat_allocation_epoch,
                nat_ip=entry.nat_ip,
                nat_port=entry.nat_port,
                tenant_id=entry.tenant_id,
                template_version=entry.version,
                created_at=entry.updated_at or at,
                updated_at=at,
                client_isn=entry.client_isn,
                expected_client_seq=entry.client_isn + 1,
                client_seq_high=entry.client_seq_high,
            )
            self.active[record.flow_id] = record
            self.key_index[record.key] = record.flow_id
            self.incarnations[entry.key] = max(
                self.incarnations.get(entry.key, 0) or 0, entry.incarnation
            )
            return record
        current.state = entry.state
        current.owner_director_id = entry.director_id
        current.director_term = entry.term
        current.backend_id = entry.backend_id
        current.backend_generation = entry.backend_generation
        current.nat_mapping_id = entry.nat_mapping_id
        current.nat_allocation_epoch = entry.nat_allocation_epoch
        current.nat_ip = entry.nat_ip
        current.nat_port = entry.nat_port
        current.tenant_id = entry.tenant_id
        current.template_version = entry.version
        current.updated_at = at
        current.client_isn = entry.client_isn or current.client_isn
        current.client_seq_high = max(current.client_seq_high, entry.client_seq_high)
        current.expected_client_seq = max(
            current.expected_client_seq, current.client_seq_high + 1
        )
        return current

    def memory_usage(self) -> Dict[str, Any]:
        return {
            "connection_templates": self.active.usage(),
            "flow_key_index": self.key_index.usage(),
            "waiting_flows": self.waiting.usage(),
            "flow_tombstones": self.tombstones.usage(),
            "incarnation_counters": self.incarnations.usage(),
        }


class BatchStore:
    def __init__(self, limits: MemoryLimits) -> None:
        self.receipts = BoundedMap[str, BatchReceipt](
            limits.sync_batches, "sync_batch_receipts", evict_on_full=True
        )
        self.high_water = BoundedMap[Tuple[str, str, int], int](
            limits.sync_batches, "sync_sequence_high_water", evict_on_full=True
        )

    def receipt(self, batch_id: str) -> Optional[BatchReceipt]:
        return self.receipts.get(batch_id)

    def sequence_key(self, batch: SyncBatch) -> Tuple[str, str, int]:
        return (batch.vs_id, batch.source_director, batch.term)

    def check_sequence(self, batch: SyncBatch) -> Optional[str]:
        key = self.sequence_key(batch)
        last = self.high_water.get(key)
        if last is not None and batch.sequence <= last:
            receipt = self.receipts.get(batch.batch_id)
            if receipt is not None and receipt.sequence == batch.sequence:
                return "DUPLICATE_BATCH"
            return "STALE_BATCH_SEQUENCE"
        return None

    def record(self, batch: SyncBatch, checksum: str, accepted: bool, at: int) -> None:
        self.receipts[batch.batch_id] = BatchReceipt(
            batch_id=batch.batch_id,
            checksum=checksum,
            term=batch.term,
            sequence=batch.sequence,
            applied_at=at,
            accepted=accepted,
        )
        if accepted:
            key = self.sequence_key(batch)
            self.high_water[key] = max(self.high_water.get(key, 0) or 0, batch.sequence)

    def memory_usage(self) -> Dict[str, Any]:
        return {
            "sync_batch_receipts": self.receipts.usage(),
            "sync_sequence_high_water": self.high_water.usage(),
        }
