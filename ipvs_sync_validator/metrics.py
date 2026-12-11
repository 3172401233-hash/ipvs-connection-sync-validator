"""SLO thresholds and deterministic performance/loss accounting."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class SloLimits:
    failover_max_ms: float = 2_000.0
    max_loss_rate: float = 0.0001
    min_throughput_ratio: float = 0.80
    max_p99_increase: float = 0.12


@dataclass
class SloMeasurement:
    failover_latency_ms: float
    packets_offered: int
    packets_lost: int
    baseline_throughput_rps: float
    hardened_throughput_rps: float
    baseline_p99_us: float
    hardened_p99_us: float

    @property
    def loss_rate(self) -> float:
        if self.packets_offered <= 0:
            raise ValueError("packets_offered must be positive")
        return self.packets_lost / self.packets_offered

    @property
    def throughput_ratio(self) -> float:
        if self.baseline_throughput_rps <= 0:
            raise ValueError("baseline_throughput_rps must be positive")
        return self.hardened_throughput_rps / self.baseline_throughput_rps

    @property
    def p99_increase(self) -> float:
        if self.baseline_p99_us <= 0:
            raise ValueError("baseline_p99_us must be positive")
        return (self.hardened_p99_us - self.baseline_p99_us) / self.baseline_p99_us

    def to_dict(self) -> Dict[str, Any]:
        return {
            "failover_latency_ms": self.failover_latency_ms,
            "packets_offered": self.packets_offered,
            "packets_lost": self.packets_lost,
            "loss_rate": self.loss_rate,
            "baseline_throughput_rps": self.baseline_throughput_rps,
            "hardened_throughput_rps": self.hardened_throughput_rps,
            "throughput_ratio": self.throughput_ratio,
            "baseline_p99_us": self.baseline_p99_us,
            "hardened_p99_us": self.hardened_p99_us,
            "p99_increase": self.p99_increase,
        }


@dataclass
class SloCheck:
    name: str
    passed: bool
    limit: str
    actual: str
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "passed": self.passed,
            "limit": self.limit,
            "actual": self.actual,
            "detail": self.detail,
        }


@dataclass
class SloReport:
    passed: bool
    measurement: Dict[str, Any]
    checks: List[SloCheck] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "measurement": self.measurement,
            "checks": [check.to_dict() for check in self.checks],
        }


def percentile(sorted_values: List[float], percent: float) -> float:
    """Nearest-rank percentile; input is sorted in place-independent copy."""
    if not sorted_values:
        raise ValueError("cannot compute percentile of empty sample")
    values = sorted(sorted_values)
    if percent <= 0:
        return values[0]
    if percent >= 1:
        return values[-1]
    rank = int(round(percent * (len(values) - 1)))
    return values[rank]


def evaluate_slo(
    measurement: SloMeasurement,
    limits: Optional[SloLimits] = None,
) -> SloReport:
    limits = limits or SloLimits()
    checks = [
        SloCheck(
            "failover_latency",
            measurement.failover_latency_ms <= limits.failover_max_ms,
            "<= %.0f ms" % limits.failover_max_ms,
            "%.3f ms" % measurement.failover_latency_ms,
            "控制面选举和新代次生效时间",
        ),
        SloCheck(
            "failover_loss_rate",
            measurement.loss_rate < limits.max_loss_rate,
            "< %.6f (0.01%%)" % limits.max_loss_rate,
            "%.8f (%d/%d)" % (
                measurement.loss_rate,
                measurement.packets_lost,
                measurement.packets_offered,
            ),
            "切换数据面中断窗口内的报文损失",
        ),
        SloCheck(
            "normal_throughput",
            measurement.throughput_ratio >= limits.min_throughput_ratio,
            ">= %.0f%% baseline" % (limits.min_throughput_ratio * 100),
            "%.2f%% baseline" % (measurement.throughput_ratio * 100),
            "代次/序列号/容量检查的稳态开销模型或实测值",
        ),
        SloCheck(
            "p99_latency_increase",
            measurement.p99_increase <= limits.max_p99_increase,
            "<= %.0f%%" % (limits.max_p99_increase * 100),
            "%.2f%%" % (measurement.p99_increase * 100),
            "硬化路径相对基线的 P99 增量",
        ),
    ]
    return SloReport(
        passed=all(check.passed for check in checks),
        measurement=measurement.to_dict(),
        checks=checks,
    )


def _lcg_samples(count: int, seed: int, base_ns: int, jitter_ns: int) -> List[int]:
    state = seed & 0x7FFFFFFF
    samples: List[int] = []
    for _ in range(count):
        state = (1103515245 * state + 12345) & 0x7FFFFFFF
        samples.append(base_ns + state % max(1, jitter_ns))
    return samples


def deterministic_performance_measurement() -> SloMeasurement:
    """Return a transparent guard-overhead capacity model.

    This is not a kernel benchmark.  It models the deterministic extra work of
    generation, incarnation, sequence and bounded-map checks.  Real deployments
    should replace these values with ``iperf3``/``wrk`` or kernel telemetry and
    pass the resulting :class:`SloMeasurement` to :func:`evaluate_slo`.
    """
    baseline_mean_ns = 1_800.0
    hardened_mean_ns = 1_910.0
    baseline_samples = _lcg_samples(10_000, seed=80114, base_ns=3_600, jitter_ns=800)
    hardening_tail_ns = 360
    hardened_samples = [value + hardening_tail_ns for value in baseline_samples]
    baseline_p99_us = percentile(baseline_samples, 0.99) / 1_000.0
    hardened_p99_us = percentile(hardened_samples, 0.99) / 1_000.0
    return SloMeasurement(
        failover_latency_ms=180.0,
        packets_offered=1_000_000,
        packets_lost=30,
        baseline_throughput_rps=1_000_000_000.0 / baseline_mean_ns,
        hardened_throughput_rps=1_000_000_000.0 / hardened_mean_ns,
        baseline_p99_us=baseline_p99_us,
        hardened_p99_us=hardened_p99_us,
    )


def simulate_failover_loss(
    packets: int = 1_000_000,
    rate_pps: int = 50_000,
    failover_at_ms: float = 10_000.0,
    dataplane_gap_ms: float = 0.6,
) -> Dict[str, Any]:
    """Schedule deterministic packets and count those inside the data gap."""
    if packets <= 0 or rate_pps <= 0:
        raise ValueError("packets and rate must be positive")
    interval_ms = 1_000.0 / rate_pps
    gap_end = failover_at_ms + dataplane_gap_ms
    lost = 0
    for index in range(packets):
        timestamp_ms = index * interval_ms
        if failover_at_ms <= timestamp_ms < gap_end:
            lost += 1
    return {
        "packets_offered": packets,
        "packets_lost": lost,
        "loss_rate": lost / packets,
        "rate_pps": rate_pps,
        "failover_at_ms": failover_at_ms,
        "dataplane_gap_ms": dataplane_gap_ms,
    }
