"""Top-level deterministic validator and safe forwarding state machine."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from .bounded import BoundedMap, CapacityExceeded, MemoryLimits
from .models import (
    BackendHealthEntry,
    BatchResult,
    Decision,
    Finding,
    FiveTuple,
    FlowKey,
    FlowState,
    NatMapping,
    Packet,
    Severity,
    SyncBatch,
    TemplateEntry,
    VirtualService,
)
from .state import BackendRegistry, BatchStore, ControlPlane, FlowTable, NatRegistry
from .sync import batch_checksum


class ValidatorError(ValueError):
    """A malformed or impossible command in the deterministic model."""


class IpvsSyncValidator:
    def __init__(self, limits: Optional[MemoryLimits] = None, now: int = 0) -> None:
        self.limits = limits or MemoryLimits()
        self.now = int(now)
        self.services = BoundedMap[str, VirtualService](
            self.limits.virtual_services,
            "virtual_services",
            max_bytes=self.limits.max_store_bytes,
        )
        self.control = ControlPlane(self.limits)
        self.backends = BackendRegistry(self.limits)
        self.flows = FlowTable(self.limits)
        self.nat = NatRegistry(self.limits)
        self.batches = BatchStore(self.limits)
        self.findings: Deque[Finding] = deque(maxlen=self.limits.findings)
        self.decisions: Deque[Decision] = deque(maxlen=self.limits.packet_decisions)
        self.batch_results: Deque[BatchResult] = deque(maxlen=self.limits.sync_batches)
        self.counters: Dict[str, int] = defaultdict(int)

    def advance(self, at: int) -> None:
        at = int(at)
        if at < self.now:
            raise ValidatorError(
                "logical time cannot move backwards: %d < %d" % (at, self.now)
            )
        self.now = at

    def _finding(
        self,
        at: int,
        code: str,
        severity: str,
        vs_id: str,
        subject: str,
        detail: str,
    ) -> Finding:
        finding = Finding(at, code, severity, vs_id, subject, detail)
        self.findings.append(finding)
        self.counters["findings:" + code] += 1
        return finding

    def _decision(
        self,
        at: int,
        allowed: bool,
        code: str,
        action: str,
        vs_id: str,
        subject: str,
        detail: str = "",
        flow_id: Optional[str] = None,
        backend_id: Optional[str] = None,
        nat_mapping_id: Optional[str] = None,
    ) -> Decision:
        decision = Decision(
            at=at,
            allowed=allowed,
            code=code,
            action=action,
            vs_id=vs_id,
            subject=subject,
            detail=detail,
            flow_id=flow_id,
            backend_id=backend_id,
            nat_mapping_id=nat_mapping_id,
        )
        self.decisions.append(decision)
        self.counters["decisions:" + code] += 1
        if allowed:
            self.counters["allowed_decisions"] += 1
        else:
            self.counters["blocked_decisions"] += 1
        return decision

    def add_virtual_service(
        self,
        at: int,
        vs_id: str,
        vip: str,
        port: int,
        protocol: str = "TCP",
    ) -> VirtualService:
        self.advance(at)
        service = VirtualService(vs_id=vs_id, vip=vip, port=port, protocol=protocol.upper())
        self.services[vs_id] = service
        self.counters["virtual_services"] += 1
        return service

    def register_director(self, at: int, vs_id: str, director_id: str):
        self.advance(at)
        if vs_id not in self.services:
            raise ValidatorError("unknown virtual service %s" % vs_id)
        return self.control.register(at, vs_id, director_id)

    def add_backend(self, at: int, vs_id: str, backend_id: str, address: str):
        self.advance(at)
        if vs_id not in self.services:
            raise ValidatorError("unknown virtual service %s" % vs_id)
        return self.backends.register(at, vs_id, backend_id, address)

    def begin_failover(self, at: int, vs_id: str, reason: str = "") -> None:
        self.advance(at)
        self.control.begin_failover(at, vs_id, reason)

    def elect_director(self, at: int, vs_id: str, director_id: str, lease_ms: int = 30_000):
        self.advance(at)
        if vs_id not in self.services:
            raise ValidatorError("unknown virtual service %s" % vs_id)
        result = self.control.elect(at, vs_id, director_id, lease_ms)
        active = self.control.active_directors(vs_id)
        if len(active) != 1 or active[0].director_id != director_id:
            raise ValidatorError(
                "election left %d active directors for %s" % (len(active), vs_id)
            )
        self.counters["elections"] += 1
        return result

    def partition_director(self, at: int, vs_id: str, director_id: str):
        self.advance(at)
        return self.control.partition(at, vs_id, director_id)

    def recover_director(self, at: int, vs_id: str, director_id: str):
        self.advance(at)
        record, fenced = self.control.recover(at, vs_id, director_id)
        if fenced:
            self._finding(
                at,
                "STALE_DIRECTOR_RECOVERY_FENCED",
                Severity.BLOCKED,
                vs_id,
                director_id,
                "director recovered with term %d < current term %d; it is read-only/fenced"
                % (record.term, self.control.terms.get(vs_id, 0)),
            )
        return record, fenced

    def report_backend_health(
        self,
        at: int,
        vs_id: str,
        backend_id: str,
        healthy: bool,
        observer: Optional[str] = None,
    ):
        self.advance(at)
        return self.backends.report_health(at, vs_id, backend_id, healthy, observer)

    def begin_backend_drain(
        self,
        at: int,
        vs_id: str,
        backend_id: str,
        reason: str = "health_flap_drain",
    ):
        self.advance(at)
        record, started = self.backends.begin_drain(at, vs_id, backend_id, reason)
        if started:
            self._finding(
                at,
                "BACKEND_DRAIN_BARRIER_COMMITTED",
                Severity.INFO,
                vs_id,
                backend_id,
                "drain epoch %d started at %d; all later new routes are gated"
                % (record.drain_epoch, at),
            )
        return record, started

    def readmit_backend(
        self,
        at: int,
        vs_id: str,
        backend_id: str,
        drain_epoch: Optional[int] = None,
    ):
        self.advance(at)
        record, code = self.backends.readmit(at, vs_id, backend_id, drain_epoch)
        if code != "OK":
            self._finding(
                at,
                "BACKEND_READMIT_REJECTED:" + code,
                Severity.REJECTED,
                vs_id,
                backend_id,
                "backend recovery/readmission cannot overwrite drain generation",
            )
        return record, code

    def open_flow(
        self,
        at: int,
        vs_id: str,
        five_tuple: FiveTuple,
        director_id: str,
        backend_id: str,
        tenant_id: str,
        nat_ip: str = "198.51.100.1",
        nat_port: Optional[int] = None,
        client_isn: int = 0,
        flow_id: Optional[str] = None,
        reclaim_delay_ms: int = 0,
    ):
        self.advance(at)
        if vs_id not in self.services:
            raise ValidatorError("unknown virtual service %s" % vs_id)
        director = self.control.get(vs_id, director_id)
        if director is None or director.state != "ACTIVE":
            raise ValidatorError("director %s is not active for %s" % (director_id, vs_id))
        if self.control.leaders.get(vs_id) != director_id:
            raise ValidatorError("director %s is not leader for %s" % (director_id, vs_id))
        ok, gate_code, backend = self.backends.route_gate(vs_id, backend_id)
        if not ok or backend is None:
            raise ValidatorError("backend %s cannot accept new flow: %s" % (backend_id, gate_code))

        key = FlowKey(vs_id=vs_id, tuple=five_tuple)
        waiting = self.flows.create_waiting(
            at,
            key,
            director_id,
            client_isn=client_isn,
            flow_id=flow_id,
        )
        mapping = self.nat.allocate(
            at=at,
            nat_ip=nat_ip,
            protocol=five_tuple.protocol,
            tenant_id=tenant_id,
            flow_id=waiting.flow_id,
            incarnation=self.flows.incarnations.get(key, 1) or 1,
            backend_id=backend_id,
            requested_port=nat_port,
            reclaim_delay_ms=reclaim_delay_ms,
        )
        record = self.flows.activate(
            at,
            waiting,
            director_term=director.term,
            backend_id=backend_id,
            backend_generation=backend.admission_epoch,
            mapping=mapping,
        )
        self.counters["flows_opened"] += 1
        return record

    def close_flow(
        self,
        at: int,
        flow_id: str,
        reason: str = "CLIENT_FIN",
        final_seq: Optional[int] = None,
        reclaim_delay_ms: int = 0,
    ):
        self.advance(at)
        record = self.flows.get(flow_id)
        if record is None:
            return None
        tombstone = self.flows.close(at, flow_id, reason, final_seq)
        if record.nat_mapping_id is not None:
            self.nat.release(record.nat_mapping_id, at, reclaim_delay_ms=reclaim_delay_ms)
        self.counters["flows_closed"] += 1
        return tombstone

    def handle_packet(self, packet: Packet) -> Decision:
        """Process a client-to-director packet against the current incarnation."""
        self.advance(packet.at)
        if packet.vs_id not in self.services:
            return self._decision(
                packet.at, False, "UNKNOWN_VIRTUAL_SERVICE", "receive_packet",
                packet.vs_id, packet.tuple.canonical(), "virtual service is not configured",
            )
        key = FlowKey(packet.vs_id, packet.tuple)
        record = self.flows.current_for_key(key)
        if record is None:
            return self._decision(
                packet.at, False, "NO_CURRENT_FLOW", "receive_packet",
                packet.vs_id, key.canonical(), "no active flow incarnation for tuple",
            )

        stale_code = self.flows.stale_control_packet(record, packet)
        if stale_code is not None:
            self._finding(
                packet.at,
                "LATE_PACKET_FENCED:" + stale_code,
                Severity.BLOCKED,
                packet.vs_id,
                record.flow_id,
                "late %s seq=%d belongs to an old sequence/identity window; "
                "new incarnation %d remains unchanged"
                % (packet.flags, packet.seq, record.incarnation),
            )
            return self._decision(
                packet.at, False, stale_code, "ignore_stale_packet",
                packet.vs_id, record.flow_id,
                "stale packet cannot clear or repair current flow",
                flow_id=record.flow_id,
                backend_id=record.backend_id,
                nat_mapping_id=record.nat_mapping_id,
            )

        flags = packet.flags.upper()
        if flags == "DATA":
            record.client_seq_high = max(
                record.client_seq_high, packet.seq + max(0, packet.payload_bytes - 1)
            )
            record.expected_client_seq = record.client_seq_high + 1
        elif flags == "FIN":
            record.client_seq_high = max(record.client_seq_high, packet.seq)
            tombstone = self.close_flow(
                packet.at, record.flow_id, "CLIENT_FIN", final_seq=packet.seq
            )
            return self._decision(
                packet.at, True, "FIN_CLOSED_CURRENT_INCARNATION", "close_flow",
                packet.vs_id, record.flow_id,
                "valid FIN closed incarnation %d; tombstone %s"
                % (record.incarnation, tombstone.flow_id if tombstone else "?"),
                flow_id=record.flow_id,
                backend_id=record.backend_id,
                nat_mapping_id=record.nat_mapping_id,
            )
        elif flags == "RST":
            self.close_flow(packet.at, record.flow_id, "CLIENT_RST", final_seq=packet.seq)
            return self._decision(
                packet.at, True, "RST_CLOSED_CURRENT_INCARNATION", "close_flow",
                packet.vs_id, record.flow_id,
                "valid RST closed the current incarnation",
                flow_id=record.flow_id,
                backend_id=record.backend_id,
                nat_mapping_id=record.nat_mapping_id,
            )

        record.packet_count += 1
        record.byte_count += max(0, packet.payload_bytes)
        record.updated_at = packet.at
        return self._decision(
            packet.at, True, "PACKET_ACCEPTED", "receive_packet",
            packet.vs_id, record.flow_id,
            "packet accepted by current incarnation %d" % record.incarnation,
            flow_id=record.flow_id,
            backend_id=record.backend_id,
            nat_mapping_id=record.nat_mapping_id,
        )

    def forward_attempt(self, packet: Packet) -> Decision:
        """Guard a director's proposed forwarding/template route."""
        self.advance(packet.at)
        subject = packet.flow_id or packet.tuple.canonical()
        if packet.vs_id not in self.services:
            return self._reject_route(packet, "UNKNOWN_VIRTUAL_SERVICE", subject,
                                       "virtual service is not configured")

        if not packet.director_id:
            return self._reject_route(packet, "MISSING_DIRECTOR", subject,
                                       "forward attempt has no director identity")
        director = self.control.get(packet.vs_id, packet.director_id)
        if director is None:
            return self._reject_route(packet, "UNKNOWN_DIRECTOR", subject,
                                       "director was never registered", packet)
        current_term = self.control.terms.get(packet.vs_id, 0)
        leader = self.control.leaders.get(packet.vs_id)
        if director.term < current_term or director.state != "ACTIVE" or leader != packet.director_id:
            return self._reject_route(
                packet,
                "DIRECTOR_GENERATION_FENCED",
                subject,
                "director %s term=%d state=%s is not the unique active leader term=%d"
                % (packet.director_id, director.term, director.state, current_term),
                packet,
            )

        key = FlowKey(packet.vs_id, packet.tuple)
        record = self.flows.get(packet.flow_id) if packet.flow_id else None
        if record is None:
            record = self.flows.current_for_key(key)
        if record is None:
            return self._reject_route(
                packet,
                "NO_CURRENT_FLOW_INCARNATION",
                subject,
                "no current flow identity may be resurrected by a historical template",
                packet,
            )
        if packet.flow_id is not None and packet.flow_id != record.flow_id:
            return self._reject_route(
                packet,
                "FLOW_INCARNATION_MISMATCH",
                subject,
                "proposed %s is not current %s (incarnation %d)"
                % (packet.flow_id, record.flow_id, record.incarnation),
                packet,
                flow_id=record.flow_id,
            )

        stale_code = self.flows.stale_control_packet(record, packet)
        if stale_code is not None and packet.flags.upper() in ("FIN", "RST"):
            return self._reject_route(
                packet,
                stale_code,
                record.flow_id,
                "late control packet cannot affect current flow incarnation",
                packet,
                flow_id=record.flow_id,
            )

        backend_id = packet.proposed_backend_id or record.backend_id
        if packet.proposed_backend_id is not None and record.backend_id is not None:
            if packet.proposed_backend_id != record.backend_id:
                return self._reject_route(
                    packet,
                    "BACKEND_IDENTITY_MISMATCH",
                    record.flow_id,
                    "old route proposes %s but current generation pins %s"
                    % (packet.proposed_backend_id, record.backend_id),
                    packet,
                    flow_id=record.flow_id,
                    backend_id=packet.proposed_backend_id,
                )
        ok, gate_code, backend = self.backends.existing_packet_gate(record, backend_id or "")
        if not ok or backend is None:
            return self._reject_route(
                packet, gate_code, record.flow_id,
                "backend admission gate rejected route",
                packet, flow_id=record.flow_id, backend_id=backend_id,
            )

        if packet.proposed_nat_epoch is not None and record.nat_allocation_epoch:
            if packet.proposed_nat_epoch != record.nat_allocation_epoch:
                return self._reject_route(
                    packet,
                    "NAT_ALLOCATION_EPOCH_MISMATCH",
                    record.flow_id,
                    "proposed NAT epoch %d != current %d"
                    % (packet.proposed_nat_epoch, record.nat_allocation_epoch),
                    packet,
                    flow_id=record.flow_id,
                    backend_id=backend_id,
                    nat_mapping_id=record.nat_mapping_id,
                )
        if packet.proposed_nat_mapping_id is not None and record.nat_mapping_id:
            if packet.proposed_nat_mapping_id != record.nat_mapping_id:
                return self._reject_route(
                    packet,
                    "NAT_MAPPING_IDENTITY_MISMATCH",
                    record.flow_id,
                    "proposed mapping %s != current %s"
                    % (packet.proposed_nat_mapping_id, record.nat_mapping_id),
                    packet,
                    flow_id=record.flow_id,
                    backend_id=backend_id,
                    nat_mapping_id=packet.proposed_nat_mapping_id,
                )
        if packet.proposed_tenant_id is not None and record.tenant_id:
            if packet.proposed_tenant_id != record.tenant_id:
                return self._reject_route(
                    packet,
                    "NAT_TENANT_MISMATCH",
                    record.flow_id,
                    "proposed tenant %s != current tenant %s"
                    % (packet.proposed_tenant_id, record.tenant_id),
                    packet,
                    flow_id=record.flow_id,
                    backend_id=backend_id,
                    nat_mapping_id=record.nat_mapping_id,
                )
        if record.nat_ip and record.nat_port is not None:
            lease = self.nat.get_port(record.nat_ip, packet.tuple.protocol, record.nat_port)
            if lease is not None and lease.epoch > record.nat_allocation_epoch:
                return self._reject_route(
                    packet,
                    "NAT_PORT_RECYCLED_TO_NEW_ALLOCATION",
                    record.flow_id,
                    "port %s:%d now has epoch %d; flow owns epoch %d"
                    % (record.nat_ip, record.nat_port, lease.epoch,
                       record.nat_allocation_epoch),
                    packet,
                    flow_id=record.flow_id,
                    backend_id=backend_id,
                    nat_mapping_id=record.nat_mapping_id,
                )

        record.packet_count += 1
        record.byte_count += max(0, packet.payload_bytes)
        record.updated_at = packet.at
        route_code = gate_code if gate_code != "OK" else "FORWARD_ACCEPTED"
        decision = self._decision(
            packet.at, True, route_code, "forward_attempt",
            packet.vs_id, record.flow_id,
            "forwarded by unique active director %s to %s (%s)"
            % (packet.director_id, backend_id, gate_code),
            flow_id=record.flow_id,
            backend_id=backend_id,
            nat_mapping_id=record.nat_mapping_id,
        )
        self.counters["packets_forwarded"] += 1
        return decision

    def _reject_route(
        self,
        packet: Packet,
        code: str,
        subject: str,
        detail: str,
        finding_packet: Optional[Packet] = None,
        flow_id: Optional[str] = None,
        backend_id: Optional[str] = None,
        nat_mapping_id: Optional[str] = None,
    ) -> Decision:
        self._finding(
            packet.at, code, Severity.BLOCKED, packet.vs_id, subject, detail
        )
        return self._decision(
            packet.at, False, code, "forward_attempt", packet.vs_id, subject,
            detail, flow_id=flow_id, backend_id=backend_id,
            nat_mapping_id=nat_mapping_id,
        )

    def apply_sync_batch(self, batch: SyncBatch, at: Optional[int] = None) -> BatchResult:
        applied_at = self.now if at is None else int(at)
        self.advance(applied_at)
        expected_checksum = batch_checksum(batch)
        if batch.checksum and batch.checksum != expected_checksum:
            return self._reject_batch(
                batch, applied_at, "BATCH_CHECKSUM_MISMATCH",
                "batch checksum %s != computed %s" % (batch.checksum, expected_checksum),
            )

        receipt = self.batches.receipt(batch.batch_id)
        if receipt is not None:
            if receipt.checksum != batch.checksum or receipt.term != batch.term or receipt.sequence != batch.sequence:
                self.batches.record(batch, batch.checksum or expected_checksum, False, applied_at)
                return self._reject_batch(
                    batch, applied_at, "BATCH_ID_REUSE_CONFLICT",
                    "batch ID %s was already used with different term/sequence/payload"
                    % batch.batch_id,
                )
            result = BatchResult(
                batch_id=batch.batch_id,
                accepted=True,
                code="IDEMPOTENT_BATCH_REPLAY",
                at=applied_at,
                duplicate=True,
                detail="identical batch replay applied exactly once",
            )
            self.batch_results.append(result)
            self.counters["idempotent_batch_replays"] += 1
            return result

        sequence_code = self.batches.check_sequence(batch)
        if sequence_code == "DUPLICATE_BATCH":
            return self._reject_batch(batch, applied_at, "DUPLICATE_BATCH", "duplicate sequence")
        if sequence_code == "STALE_BATCH_SEQUENCE":
            return self._reject_batch(
                batch, applied_at, "STALE_BATCH_SEQUENCE",
                "batch sequence is not newer than the applied high-water mark",
            )

        source_ok, source_code = self.control.is_valid_batch_source(batch)
        if not source_ok:
            return self._reject_batch(
                batch, applied_at, source_code,
                "source director generation cannot commit synchronized state",
            )

        for entry in batch.templates:
            code = self.flows.validate_template(entry)
            if code is not None:
                return self._reject_batch(
                    batch, applied_at, code,
                    "template %s/incarnation %d failed generation CAS"
                    % (entry.template_id, entry.incarnation),
                )
            current = self.flows.get(entry.flow_id)
            if current is None:
                current = self.flows.current_for_key(entry.key)
            if current is None:
                backend_ok, backend_code, _ = self.backends.route_gate(
                    entry.vs_id, entry.backend_id
                )
                if not backend_ok:
                    return self._reject_batch(
                        batch, applied_at, backend_code,
                        "new synced template %s cannot select backend %s after admission barrier"
                        % (entry.template_id, entry.backend_id),
                    )
            elif (
                current.flow_id == entry.flow_id
                and current.incarnation == entry.incarnation
                and current.backend_id is not None
                and entry.backend_id != current.backend_id
            ):
                return self._reject_batch(
                    batch, applied_at, "TEMPLATE_BACKEND_REBIND",
                    "same flow generation %s is pinned to %s; batch proposes %s"
                    % (entry.flow_id, current.backend_id, entry.backend_id),
                )
        for mapping in batch.nat_mappings:
            code = self.nat.validate_entry(mapping)
            if code is not None:
                return self._reject_batch(
                    batch, applied_at, code,
                    "NAT mapping %s failed allocation epoch validation" % mapping.mapping_id,
                )
        for update in batch.backend_updates:
            if self.backends.get(update.vs_id, update.backend_id) is None:
                return self._reject_batch(
                    batch, applied_at, "UNKNOWN_BACKEND_IN_BATCH",
                    "backend %s is not registered" % update.backend_id,
                )

        new_templates = {entry.flow_id for entry in batch.templates if self.flows.get(entry.flow_id) is None}
        if len(self.flows.active) + len(new_templates) > self.limits.templates:
            return self._reject_batch(
                batch, applied_at, "TEMPLATE_MEMORY_LIMIT",
                "batch would exceed connection template capacity %d" % self.limits.templates,
            )
        new_mappings = {mapping.mapping_id for mapping in batch.nat_mappings if self.nat.get_mapping(mapping.mapping_id) is None}
        if len(self.nat.mappings) + len(new_mappings) > self.limits.nat_mappings:
            return self._reject_batch(
                batch, applied_at, "NAT_MEMORY_LIMIT",
                "batch would exceed NAT mapping capacity %d" % self.limits.nat_mappings,
            )

        applied_templates: List[str] = []
        applied_mappings: List[str] = []
        try:
            for mapping in batch.nat_mappings:
                self.nat.apply_entry(mapping)
                applied_mappings.append(mapping.mapping_id)
            for update in batch.backend_updates:
                self.backends.report_health(
                    update.at or applied_at,
                    update.vs_id,
                    update.backend_id,
                    update.healthy,
                    update.observer_director_id,
                )
            for entry in batch.templates:
                self.flows.apply_template(entry, applied_at)
                applied_templates.append(entry.template_id)
        except CapacityExceeded as exc:
            return self._reject_batch(
                batch, applied_at, "MEMORY_CAPACITY_EXCEEDED", str(exc)
            )

        checksum = batch.checksum or expected_checksum
        self.batches.record(batch, checksum, True, applied_at)
        result = BatchResult(
            batch_id=batch.batch_id,
            accepted=True,
            code="BATCH_APPLIED",
            at=applied_at,
            applied_templates=applied_templates,
            applied_nat_mappings=applied_mappings,
            detail="batch committed atomically after all generation checks",
        )
        self.batch_results.append(result)
        self.counters["batches_applied"] += 1
        return result

    def _reject_batch(
        self,
        batch: SyncBatch,
        at: int,
        code: str,
        detail: str,
    ) -> BatchResult:
        self.batches.record(batch, batch.checksum or batch_checksum(batch), False, at)
        self._finding(
            at, code, Severity.REJECTED, batch.vs_id, batch.batch_id,
            "sync batch from %s term=%d seq=%d rejected atomically: %s"
            % (batch.source_director, batch.term, batch.sequence, detail),
        )
        result = BatchResult(
            batch_id=batch.batch_id,
            accepted=False,
            code=code,
            at=at,
            detail=detail,
        )
        self.batch_results.append(result)
        self.counters["batches_rejected"] += 1
        return result

    def check_invariants(self) -> List[Dict[str, Any]]:
        violations: List[Dict[str, Any]] = []
        for vs_id in self.services:
            active = self.control.active_directors(vs_id)
            if len(active) > 1:
                violations.append({
                    "code": "MULTIPLE_ACTIVE_DIRECTORS",
                    "vs_id": vs_id,
                    "directors": [item.director_id for item in active],
                })
            leader = self.control.leaders.get(vs_id)
            if leader is not None and not any(item.director_id == leader for item in active):
                violations.append({
                    "code": "LEADER_NOT_ACTIVE",
                    "vs_id": vs_id,
                    "leader": leader,
                })
        for flow in self.flows.active.values():
            if flow.owner_director_id is not None:
                director = self.control.get(flow.vs_id, flow.owner_director_id)
                if director is not None and director.state == "ACTIVE":
                    if self.control.leaders.get(flow.vs_id) != flow.owner_director_id:
                        violations.append({
                            "code": "FLOW_OWNER_NOT_LEADER",
                            "vs_id": flow.vs_id,
                            "flow_id": flow.flow_id,
                        })
            if flow.nat_ip is not None and flow.nat_port is not None:
                lease = self.nat.get_port(flow.nat_ip, flow.key.tuple.protocol, flow.nat_port)
                if lease is not None and lease.epoch < flow.nat_allocation_epoch:
                    violations.append({
                        "code": "NAT_EPOCH_ROLLBACK",
                        "vs_id": flow.vs_id,
                        "flow_id": flow.flow_id,
                    })
        return violations

    def memory_report(self) -> Dict[str, Any]:
        stores: Dict[str, Any] = {}
        stores["virtual_services"] = self.services.usage()
        stores.update(self.control.memory_usage())
        stores.update(self.backends.memory_usage())
        stores.update(self.flows.memory_usage())
        stores.update(self.nat.memory_usage())
        stores.update(self.batches.memory_usage())
        return {
            "limits": self.limits.as_dict(),
            "stores": stores,
            "finding_ring_entries": len(self.findings),
            "decision_ring_entries": len(self.decisions),
            "batch_result_ring_entries": len(self.batch_results),
        }

    def findings_dicts(self) -> List[Dict[str, Any]]:
        return [item.to_dict() for item in self.findings]

    def decisions_dicts(self) -> List[Dict[str, Any]]:
        return [item.to_dict() for item in self.decisions]

    def batch_results_dicts(self) -> List[Dict[str, Any]]:
        return [item.to_dict() for item in self.batch_results]
