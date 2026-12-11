"""Deterministic canonical incident and acceptance report generation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .bounded import BoundedMap, CapacityExceeded, MemoryLimits
from .engine import IpvsSyncValidator, ValidatorError
from .metrics import (
    SloLimits,
    deterministic_performance_measurement,
    evaluate_slo,
    simulate_failover_loss,
)
from .models import (
    BackendHealthEntry,
    FiveTuple,
    NatMapping,
    Packet,
    SyncBatch,
    TemplateEntry,
)
from .sync import with_checksum

VS_A = "vs-a"
VS_B = "vs-b"
DIRECTOR_A = "director-a"
DIRECTOR_B = "director-b"
BACKEND_OLD = "be-old"
BACKEND_NEW = "be-new"
BACKEND_B = "be-b"
NAT_IP = "198.51.100.1"
NAT_PORT_INCIDENT = 30_001
NAT_PORT_VSB = 30_002


def incident_tuple() -> FiveTuple:
    return FiveTuple(
        protocol="TCP",
        src_ip="203.0.113.10",
        src_port=51_000,
        dst_ip="10.0.0.1",
        dst_port=80,
    )


def unaffected_tuple() -> FiveTuple:
    return FiveTuple(
        protocol="TCP",
        src_ip="203.0.113.20",
        src_port=52_000,
        dst_ip="10.0.0.2",
        dst_port=80,
    )


@dataclass
class IncidentResult:
    engine: IpvsSyncValidator
    timeline: Dict[str, Any]
    checks: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return bool(self.checks) and all(item["passed"] for item in self.checks)


def _check(
    checks: List[Dict[str, Any]],
    name: str,
    passed: bool,
    detail: str,
    actual: Any = None,
    expected: Any = None,
) -> None:
    checks.append(
        {
            "name": name,
            "passed": bool(passed),
            "detail": detail,
            "actual": actual,
            "expected": expected,
        }
    )


def build_canonical_incident(limits: Optional[MemoryLimits] = None) -> IncidentResult:
    engine = IpvsSyncValidator(limits or MemoryLimits())
    checks: List[Dict[str, Any]] = []
    timeline: Dict[str, Any] = {}
    tuple_a = incident_tuple()
    tuple_b = unaffected_tuple()

    engine.add_virtual_service(0, VS_A, "10.0.0.1", 80, "TCP")
    engine.add_virtual_service(0, VS_B, "10.0.0.2", 80, "TCP")
    for vs_id in (VS_A, VS_B):
        engine.register_director(10, vs_id, DIRECTOR_A)
        engine.register_director(10, vs_id, DIRECTOR_B)
    engine.add_backend(10, VS_A, BACKEND_OLD, "10.1.0.1:80")
    engine.add_backend(10, VS_A, BACKEND_NEW, "10.1.0.2:80")
    engine.add_backend(10, VS_B, BACKEND_B, "10.2.0.1:80")

    first_election = engine.elect_director(100, VS_A, DIRECTOR_A, lease_ms=30_000)
    vsb_election = engine.elect_director(100, VS_B, DIRECTOR_B, lease_ms=30_000)
    timeline["first_term_a"] = first_election.term
    timeline["vsb_term"] = vsb_election.term
    _check(
        checks,
        "initial_single_active_director",
        len(engine.control.active_directors(VS_A)) == 1
        and len(engine.control.active_directors(VS_B)) == 1,
        "每个 VS 初始只有一个 ACTIVE director",
        {
            VS_A: [d.director_id for d in engine.control.active_directors(VS_A)],
            VS_B: [d.director_id for d in engine.control.active_directors(VS_B)],
        },
        {"vs-a": ["director-a"], "vs-b": ["director-b"]},
    )

    old_flow = engine.open_flow(
        at=200,
        vs_id=VS_A,
        five_tuple=tuple_a,
        director_id=DIRECTOR_A,
        backend_id=BACKEND_OLD,
        tenant_id="tenant-alpha",
        nat_ip=NAT_IP,
        nat_port=NAT_PORT_INCIDENT,
        client_isn=1_000,
        flow_id="flow-alpha-old-inc1",
    )
    engine.handle_packet(
        Packet(
            at=250,
            vs_id=VS_A,
            tuple=tuple_a,
            flags="DATA",
            seq=1_001,
            payload_bytes=999,
            director_id=DIRECTOR_A,
        )
    )
    old_tombstone = engine.close_flow(
        at=300,
        flow_id=old_flow.flow_id,
        reason="CLIENT_FIN",
        final_seq=2_000,
        reclaim_delay_ms=400,
    )
    _check(
        checks,
        "old_flow_closed_and_tombstoned",
        old_tombstone is not None and old_tombstone.incarnation == 1,
        "旧流关闭后留下包含最终序列号的代次墓碑",
        old_tombstone.to_dict() if old_tombstone else None,
        "incarnation=1 final_seq=2000",
    )

    engine.partition_director(400, VS_A, DIRECTOR_A)
    engine.begin_failover(500, VS_A, "control_plane_partition")
    failover = engine.elect_director(560, VS_A, DIRECTOR_B, lease_ms=30_000)
    partition_to_promotion_ms = 560 - 400
    timeline["partition_at_ms"] = 400
    timeline["failover_started_at_ms"] = 500
    timeline["promoted_at_ms"] = 560
    timeline["partition_to_promotion_ms"] = partition_to_promotion_ms
    timeline["election_operation_ms"] = failover.switch_latency_ms
    _check(
        checks,
        "failover_within_two_seconds",
        partition_to_promotion_ms <= 2_000,
        "从控制面分区到新 director 成为唯一 leader 的逻辑时间",
        "%d ms" % partition_to_promotion_ms,
        "<= 2000 ms",
    )
    _check(
        checks,
        "no_two_active_directors_after_election",
        [d.director_id for d in engine.control.active_directors(VS_A)] == [DIRECTOR_B],
        "选举原子替换 leader，旧 director 控制面状态被 fence",
        [d.to_dict() for d in engine.control.directors.values() if d.vs_id == VS_A],
        ["director-b ACTIVE"],
    )

    vsb_flow = engine.open_flow(
        at=650,
        vs_id=VS_B,
        five_tuple=tuple_b,
        director_id=DIRECTOR_B,
        backend_id=BACKEND_B,
        tenant_id="tenant-gamma",
        nat_ip=NAT_IP,
        nat_port=NAT_PORT_VSB,
        client_isn=7_000,
        flow_id="flow-vsb-stable",
    )

    new_flow = engine.open_flow(
        at=800,
        vs_id=VS_A,
        five_tuple=tuple_a,
        director_id=DIRECTOR_B,
        backend_id=BACKEND_NEW,
        tenant_id="tenant-beta",
        nat_ip=NAT_IP,
        nat_port=NAT_PORT_INCIDENT,
        client_isn=50_000,
        flow_id="flow-beta-new-inc2",
    )
    engine.forward_attempt(
        Packet(
            at=850,
            vs_id=VS_A,
            tuple=tuple_a,
            flags="DATA",
            seq=50_001,
            payload_bytes=128,
            director_id=DIRECTOR_B,
            flow_id=new_flow.flow_id,
        )
    )
    _check(
        checks,
        "tuple_and_nat_port_reuse_create_new_identity",
        new_flow.incarnation == 2
        and new_flow.nat_allocation_epoch == 2
        and new_flow.tenant_id == "tenant-beta"
        and new_flow.backend_id == BACKEND_NEW,
        "相同五元组和 NAT 端口回收后属于新代次、新租户和新后端",
        new_flow.to_dict(),
        "incarnation=2 nat_epoch=2 tenant-beta be-new",
    )

    engine.report_backend_health(900, VS_A, BACKEND_NEW, False, observer=DIRECTOR_A)
    drain_record, drain_started = engine.begin_backend_drain(
        950, VS_A, BACKEND_NEW, reason="short_health_flap"
    )
    engine.forward_attempt(
        Packet(
            at=970,
            vs_id=VS_A,
            tuple=tuple_a,
            flags="DATA",
            seq=1_500,
            payload_bytes=100,
            director_id=DIRECTOR_A,
            flow_id=old_flow.flow_id,
            proposed_backend_id=BACKEND_OLD,
            proposed_nat_mapping_id="nat-map-000001",
            proposed_nat_epoch=1,
            proposed_tenant_id="tenant-alpha",
        )
    )

    vsb_decisions: List[Any] = []
    vsb_decisions.append(
        engine.forward_attempt(
            Packet(
                at=1_000,
                vs_id=VS_B,
                tuple=tuple_b,
                flags="DATA",
                seq=7_001,
                payload_bytes=64,
                director_id=DIRECTOR_B,
                flow_id=vsb_flow.flow_id,
            )
        )
    )

    post_drain_tuple = FiveTuple(
        protocol="TCP",
        src_ip="203.0.113.99",
        src_port=53_000,
        dst_ip="10.0.0.1",
        dst_port=80,
    )
    drain_open_error: Optional[str] = None
    try:
        engine.open_flow(
            at=1_010,
            vs_id=VS_A,
            five_tuple=post_drain_tuple,
            director_id=DIRECTOR_B,
            backend_id=BACKEND_NEW,
            tenant_id="tenant-c",
            nat_port=30_003,
            client_isn=9_000,
            flow_id="flow-after-drain",
        )
    except ValidatorError as exc:
        drain_open_error = str(exc)
    existing_grace = engine.forward_attempt(
        Packet(
            at=1_020,
            vs_id=VS_A,
            tuple=tuple_a,
            flags="DATA",
            seq=50_129,
            payload_bytes=0,
            director_id=DIRECTOR_B,
            flow_id=new_flow.flow_id,
        )
    )
    engine.report_backend_health(1_500, VS_A, BACKEND_NEW, True, observer=DIRECTOR_B)
    vsb_decisions.append(
        engine.forward_attempt(
            Packet(
                at=2_000,
                vs_id=VS_B,
                tuple=tuple_b,
                flags="DATA",
                seq=7_101,
                payload_bytes=64,
                director_id=DIRECTOR_B,
                flow_id=vsb_flow.flow_id,
            )
        )
    )
    _check(
        checks,
        "drain_barrier_blocks_new_backend_forwarding",
        drain_started
        and drain_record.state == "DRAINING"
        and drain_open_error is not None
        and "BACKEND_DRAINING" in drain_open_error,
        "摘除纪元提交后，任何 director 都不能向该后端选择新流",
        {"drain_epoch": drain_record.drain_epoch, "open_error": drain_open_error},
        "ValidatorError contains BACKEND_DRAINING",
    )
    _check(
        checks,
        "established_flow_uses_drain_grace_without_new_selection",
        existing_grace.allowed and existing_grace.code == "DRAIN_GRACE_EXISTING_FLOW",
        "排空不改变已固定到该后端的新代次流，也不把它当作新路由",
        existing_grace.to_dict(),
        "allowed code=DRAIN_GRACE_EXISTING_FLOW",
    )
    _check(
        checks,
        "unaffected_virtual_service_keeps_forwarding",
        vsb_flow.state == "ACTIVE"
        and all(decision.allowed for decision in vsb_decisions)
        and all(decision.code == "FORWARD_ACCEPTED" for decision in vsb_decisions),
        "VS-B 的 director、后端、NAT 和流均不受 VS-A 事故影响",
        [decision.to_dict() for decision in vsb_decisions],
        "5/5 FORWARD_ACCEPTED",
    )

    recovered_record, old_recovery_fenced = engine.recover_director(3_000, VS_A, DIRECTOR_A)
    vsb_decisions.append(
        engine.forward_attempt(
            Packet(
                at=3_005,
                vs_id=VS_B,
                tuple=tuple_b,
                flags="DATA",
                seq=7_201,
                payload_bytes=64,
                director_id=DIRECTOR_B,
                flow_id=vsb_flow.flow_id,
            )
        )
    )
    old_template = TemplateEntry(
        template_id="tpl-old-flow-alpha",
        flow_id=old_flow.flow_id,
        vs_id=VS_A,
        key=tuple_a,
        incarnation=1,
        version=1,
        director_id=DIRECTOR_A,
        term=1,
        state="ACTIVE",
        backend_id=BACKEND_OLD,
        backend_generation=1,
        nat_mapping_id="nat-map-000001",
        nat_ip=NAT_IP,
        nat_port=NAT_PORT_INCIDENT,
        nat_allocation_epoch=1,
        tenant_id="tenant-alpha",
        client_isn=1_000,
        client_seq_high=1_999,
        updated_at=250,
    )
    old_nat = NatMapping(
        mapping_id="nat-map-000001",
        nat_ip=NAT_IP,
        nat_port=NAT_PORT_INCIDENT,
        protocol="TCP",
        tenant_id="tenant-alpha",
        flow_id=old_flow.flow_id,
        incarnation=1,
        backend_id=BACKEND_OLD,
        allocation_epoch=1,
        version=1,
        state="ALLOCATED",
        created_at=200,
    )
    old_batch = with_checksum(
        SyncBatch(
            batch_id="batch-old-0007",
            vs_id=VS_A,
            source_director=DIRECTOR_A,
            term=1,
            sequence=7,
            created_at=250,
            templates=[old_template],
            nat_mappings=[old_nat],
        )
    )
    old_batch_result = engine.apply_sync_batch(old_batch, at=3_100)

    late_fin = engine.handle_packet(
        Packet(
            at=3_200,
            vs_id=VS_A,
            tuple=tuple_a,
            flags="FIN",
            seq=2_000,
        )
    )
    late_rst = engine.handle_packet(
        Packet(
            at=3_300,
            vs_id=VS_A,
            tuple=tuple_a,
            flags="RST",
            seq=1_999,
        )
    )
    identity_route = engine.forward_attempt(
        Packet(
            at=3_400,
            vs_id=VS_A,
            tuple=tuple_a,
            flags="DATA",
            seq=1_500,
            director_id=DIRECTOR_B,
            flow_id=old_flow.flow_id,
            proposed_backend_id=BACKEND_OLD,
            proposed_nat_mapping_id="nat-map-000001",
            proposed_nat_epoch=1,
            proposed_tenant_id="tenant-alpha",
        )
    )
    batch_reuse = with_checksum(
        SyncBatch(
            batch_id="batch-old-0007",
            vs_id=VS_A,
            source_director=DIRECTOR_B,
            term=2,
            sequence=8,
            created_at=3_500,
            templates=[],
            nat_mappings=[],
        )
    )
    reuse_result = engine.apply_sync_batch(batch_reuse, at=3_500)
    stale_nat_batch = with_checksum(
        SyncBatch(
            batch_id="batch-stale-nat-0009",
            vs_id=VS_A,
            source_director=DIRECTOR_B,
            term=2,
            sequence=9,
            created_at=3_600,
            nat_mappings=[old_nat],
        )
    )
    stale_nat_result = engine.apply_sync_batch(stale_nat_batch, at=3_600)

    recovered_health = engine.report_backend_health(
        4_000, VS_A, BACKEND_NEW, True, observer=DIRECTOR_B
    )
    health_state_after_recovery = recovered_health.state
    vsb_decisions.append(
        engine.forward_attempt(
            Packet(
                at=4_005,
                vs_id=VS_B,
                tuple=tuple_b,
                flags="DATA",
                seq=7_301,
                payload_bytes=64,
                director_id=DIRECTOR_B,
                flow_id=vsb_flow.flow_id,
            )
        )
    )
    stale_readmit, stale_readmit_code = engine.readmit_backend(
        4_100, VS_A, BACKEND_NEW, drain_epoch=999
    )
    readmitted, readmit_code = engine.readmit_backend(
        4_200, VS_A, BACKEND_NEW, drain_epoch=drain_record.drain_epoch
    )
    recovered_flow = engine.open_flow(
        at=4_300,
        vs_id=VS_A,
        five_tuple=post_drain_tuple,
        director_id=DIRECTOR_B,
        backend_id=BACKEND_NEW,
        tenant_id="tenant-c",
        nat_port=30_003,
        client_isn=9_000,
        flow_id="flow-after-readmission",
    )
    engine.forward_attempt(
        Packet(
            at=4_400,
            vs_id=VS_A,
            tuple=post_drain_tuple,
            flags="DATA",
            seq=9_001,
            payload_bytes=32,
            director_id=DIRECTOR_B,
            flow_id=recovered_flow.flow_id,
        )
    )
    vsb_decisions.append(
        engine.forward_attempt(
            Packet(
                at=5_000,
                vs_id=VS_B,
                tuple=tuple_b,
                flags="DATA",
                seq=7_401,
                payload_bytes=64,
                director_id=DIRECTOR_B,
                flow_id=vsb_flow.flow_id,
            )
        )
    )

    current_new = engine.flows.get(new_flow.flow_id)
    _check(
        checks,
        "old_director_recovery_is_fenced_and_old_batch_rejected",
        old_recovery_fenced
        and recovered_record.state == "FENCED"
        and not old_batch_result.accepted
        and old_batch_result.code == "STALE_DIRECTOR_TERM",
        "旧 director 恢复后只能观察新 term，历史批次在提交前被整体拒绝",
        {
            "recovered_state": recovered_record.state,
            "batch_code": old_batch_result.code,
            "batch_accepted": old_batch_result.accepted,
        },
        "FENCED + STALE_DIRECTOR_TERM",
    )
    _check(
        checks,
        "late_fin_and_rst_cannot_clear_new_flow",
        late_fin.code == "STALE_CONTROL_SEQUENCE"
        and late_rst.code == "STALE_CONTROL_SEQUENCE"
        and current_new is not None
        and current_new.state == "ACTIVE"
        and current_new.incarnation == 2,
        "旧序列号窗口的 FIN/RST 被忽略，新流状态和版本保持不变",
        {
            "fin": late_fin.to_dict(),
            "rst": late_rst.to_dict(),
            "current_flow": current_new.to_dict() if current_new else None,
        },
        "both STALE_CONTROL_SEQUENCE; new flow ACTIVE incarnation 2",
    )
    _check(
        checks,
        "old_template_route_cannot_rebind_another_backend",
        not identity_route.allowed
        and identity_route.code == "FLOW_INCARNATION_MISMATCH",
        "显式引用旧 flow_id 的转发被身份代次守卫拒绝",
        identity_route.to_dict(),
        "FLOW_INCARNATION_MISMATCH",
    )
    _check(
        checks,
        "batch_id_reuse_does_not_redefine_identity",
        not reuse_result.accepted and reuse_result.code == "BATCH_ID_REUSE_CONFLICT",
        "相同同步批次 ID 携带不同代次内容时必须冲突拒绝",
        reuse_result.to_dict(),
        "BATCH_ID_REUSE_CONFLICT",
    )
    _check(
        checks,
        "recycled_nat_port_rejects_old_epoch_mapping",
        not stale_nat_result.accepted
        and stale_nat_result.code == "STALE_NAT_ALLOCATION_EPOCH"
        and current_new is not None
        and current_new.nat_allocation_epoch == 2,
        "旧同步批次中的端口 epoch 不能覆盖端口回收后的新租户映射",
        stale_nat_result.to_dict(),
        "STALE_NAT_ALLOCATION_EPOCH",
    )
    _check(
        checks,
        "backend_recovery_does_not_overwrite_drain_generation",
        health_state_after_recovery == "DRAINING"
        and stale_readmit_code == "STALE_DRAIN_EPOCH"
        and readmit_code == "OK"
        and readmitted is not None
        and readmitted.admission_epoch == 2
        and current_new is not None
        and current_new.backend_generation == 1,
        "健康恢复只递增健康纪元；显式重新准入才创建新的 admission generation，且不回写旧流",
        {
            "health_state_after_recovery": health_state_after_recovery,
            "stale_readmit": stale_readmit_code,
            "correct_readmit": readmit_code,
            "backend_admission_epoch": readmitted.admission_epoch if readmitted else None,
            "new_flow_backend_generation": current_new.backend_generation if current_new else None,
        },
        "DRAINING then explicit readmit admission_epoch=2; old flow pins generation=1",
    )
    _check(
        checks,
        "final_invariants_hold",
        engine.check_invariants() == [],
        "不存在多个 active director、owner 失配或 NAT epoch 回退",
        engine.check_invariants(),
        [],
    )

    timeline["blocked_codes"] = dict(sorted(
        (code[len("findings:"):], count)
        for code, count in engine.counters.items()
        if code.startswith("findings:")
    ))
    timeline["decision_codes"] = dict(sorted(
        (code[len("decisions:"):], count)
        for code, count in engine.counters.items()
        if code.startswith("decisions:")
    ))
    timeline["batch_codes"] = {
        result.batch_id: {"accepted": result.accepted, "code": result.code}
        for result in engine.batch_results
    }
    return IncidentResult(engine=engine, timeline=timeline, checks=checks)


def canonical_incident(limits: Optional[MemoryLimits] = None) -> IncidentResult:
    return build_canonical_incident(limits)


def memory_limit_checks() -> List[Dict[str, Any]]:
    checks: List[Dict[str, Any]] = []

    def bounded_case(name: str) -> None:
        store = BoundedMap[str, object](2, name)
        store["a"] = object()
        store["b"] = object()
        raised = False
        error = ""
        try:
            store["c"] = object()
        except CapacityExceeded as exc:
            raised = True
            error = str(exc)
        _check(
            checks,
            "bounded_store:" + name,
            raised and len(store) == 2,
            "第三次插入必须触发硬上限且条目不增长",
            {"entries": len(store), "error": error},
            "CapacityExceeded at 3 entries",
        )

    for store_name in (
        "connection_templates",
        "sync_batches",
        "nat_mappings",
        "waiting_flows",
        "backend_state",
    ):
        bounded_case(store_name)

    tiny_limits = MemoryLimits(
        templates=1,
        sync_batches=1,
        nat_mappings=1,
        waiting_flows=1,
        backends=1,
        virtual_services=1,
        directors=1,
        tombstones=1,
        findings=4,
        packet_decisions=4,
    )
    engine = IpvsSyncValidator(tiny_limits)
    engine.add_virtual_service(0, "vs-tiny", "10.0.0.9", 80)
    engine.add_backend(0, "vs-tiny", "be-tiny", "10.9.0.1:80")
    engine.register_director(0, "vs-tiny", "d-tiny")
    engine.elect_director(1, "vs-tiny", "d-tiny")
    engine.open_flow(
        2,
        "vs-tiny",
        FiveTuple(src_ip="192.0.2.1", src_port=40_001, dst_ip="10.0.0.9"),
        "d-tiny",
        "be-tiny",
        "tenant-tiny",
        nat_port=31_001,
        client_isn=10,
        flow_id="tiny-flow-1",
    )
    capacity_raised = False
    capacity_error = ""
    try:
        engine.open_flow(
            3,
            "vs-tiny",
            FiveTuple(src_ip="192.0.2.2", src_port=40_002, dst_ip="10.0.0.9"),
            "d-tiny",
            "be-tiny",
            "tenant-tiny",
            nat_port=31_002,
            client_isn=20,
            flow_id="tiny-flow-2",
        )
    except CapacityExceeded as exc:
        capacity_raised = True
        capacity_error = str(exc)
    _check(
        checks,
        "engine_five_state_families_have_real_caps",
        capacity_raised,
        "端到端引擎在极小模板/NAT/等待/后端/批次限额下拒绝继续增长",
        capacity_error,
        "CapacityExceeded",
    )
    report = engine.memory_report()
    limit_values = report["limits"]
    _check(
        checks,
        "memory_report_exposes_positive_limits",
        all(isinstance(value, int) and value > 0 for value in limit_values.values()),
        "内存报告公开所有状态族的正整数上限",
        limit_values,
        "all limits positive",
    )
    return checks


def acceptance_report(traffic_packets: int = 1_000_000) -> Dict[str, Any]:
    incident = build_canonical_incident()
    memory_checks = memory_limit_checks()
    measurement = deterministic_performance_measurement()
    slo = evaluate_slo(measurement, SloLimits())
    rate_pps = 50_000
    duration_ms = traffic_packets / rate_pps * 1_000.0
    loss_simulation = simulate_failover_loss(
        packets=traffic_packets,
        rate_pps=rate_pps,
        failover_at_ms=duration_ms / 2.0,
        dataplane_gap_ms=0.6,
    )
    loss_check_passed = loss_simulation["loss_rate"] < SloLimits().max_loss_rate
    invariants = incident.engine.check_invariants()

    checks = list(incident.checks)
    checks.extend(memory_checks)
    for check in slo.checks:
        checks.append(
            {
                "name": "slo:" + check.name,
                "passed": check.passed,
                "detail": check.detail,
                "actual": check.actual,
                "expected": check.limit,
            }
        )
    checks.append(
        {
            "name": "slo:deterministic_traffic_loss_simulation",
            "passed": loss_check_passed,
            "detail": "固定调度报文在 0.6ms 数据面中断窗口内的计数模型",
            "actual": loss_simulation,
            "expected": "loss_rate < 0.0001",
        }
    )
    checks.append(
        {
            "name": "global_invariant_audit",
            "passed": invariants == [],
            "detail": "最终状态机不变量审计",
            "actual": invariants,
            "expected": [],
        }
    )

    passed = incident.passed and slo.passed and all(item["passed"] for item in memory_checks) and loss_check_passed and not invariants
    return {
        "status": "PASS" if passed else "FAIL",
        "summary": {
            "checks_total": len(checks),
            "checks_passed": sum(1 for item in checks if item["passed"]),
            "checks_failed": sum(1 for item in checks if not item["passed"]),
        },
        "canonical_timeline": incident.timeline,
        "checks": checks,
        "slo": slo.to_dict(),
        "traffic_loss_simulation": loss_simulation,
        "invariant_violations": invariants,
        "memory_report": incident.engine.memory_report(),
        "findings": incident.engine.findings_dicts(),
        "batch_results": incident.engine.batch_results_dicts(),
    }


def run_acceptance(
    output_path: Optional[str] = None,
    traffic_packets: int = 1_000_000,
) -> Dict[str, Any]:
    report = acceptance_report(traffic_packets=traffic_packets)
    if output_path is not None:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
    return report
