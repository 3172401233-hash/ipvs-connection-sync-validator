"""Command-line entry points for the IPVS sync validator."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence

from .metrics import SloMeasurement, evaluate_slo
from .scenario import canonical_incident, run_acceptance


def _print_demo(_args: argparse.Namespace) -> int:
    result = canonical_incident()
    print("IPVS connection-sync generation validator")
    print("canonical incident checks: %d/%d passed" % (
        sum(1 for check in result.checks if check["passed"]),
        len(result.checks),
    ))
    for check in result.checks:
        marker = "PASS" if check["passed"] else "FAIL"
        print("[%s] %s - %s" % (marker, check["name"], check["detail"]))
    timeline = result.timeline
    print(
        "failover partition->promotion: %s ms (limit 2000 ms)"
        % timeline.get("partition_to_promotion_ms")
    )
    print("invariant violations: %d" % len(result.engine.check_invariants()))
    return 0 if result.passed and not result.engine.check_invariants() else 1


def _print_acceptance(args: argparse.Namespace) -> int:
    report = run_acceptance(
        output_path=args.output,
        traffic_packets=args.packets,
    )
    print(json.dumps({
        "status": report["status"],
        "summary": report["summary"],
        "output": args.output,
        "slo": report["slo"]["passed"],
        "loss_simulation": report["traffic_loss_simulation"],
    }, ensure_ascii=False, indent=2))
    if args.output:
        print("wrote %s" % args.output)
    return 0 if report["status"] == "PASS" else 1


def _print_check_slo(args: argparse.Namespace) -> int:
    with open(args.input, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    measurement = SloMeasurement(
        failover_latency_ms=float(data["failover_latency_ms"]),
        packets_offered=int(data["packets_offered"]),
        packets_lost=int(data["packets_lost"]),
        baseline_throughput_rps=float(data["baseline_throughput_rps"]),
        hardened_throughput_rps=float(data["hardened_throughput_rps"]),
        baseline_p99_us=float(data["baseline_p99_us"]),
        hardened_p99_us=float(data["hardened_p99_us"]),
    )
    report = evaluate_slo(measurement)
    print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    return 0 if report.passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m ipvs_sync_validator",
        description="Deterministic IPVS director generation and sync safety validator",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("demo", help="run the canonical partition/reuse incident")
    demo.set_defaults(handler=_print_demo)

    acceptance = subparsers.add_parser("acceptance", help="run all invariant, memory and SLO checks")
    acceptance.add_argument(
        "--output",
        default="artifacts/acceptance-report.json",
        help="JSON report path (default: artifacts/acceptance-report.json)",
    )
    acceptance.add_argument(
        "--packets",
        type=int,
        default=1_000_000,
        help="deterministic traffic-loss simulation packet count",
    )
    acceptance.set_defaults(handler=_print_acceptance)

    check_slo = subparsers.add_parser(
        "check-slo",
        help="evaluate a real or modeled SLO measurement JSON file",
    )
    check_slo.add_argument("--input", required=True, help="SLO measurement JSON")
    check_slo.set_defaults(handler=_print_check_slo)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    sys.exit(main())
