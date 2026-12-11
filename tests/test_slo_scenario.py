import json
import tempfile
import unittest
from pathlib import Path

from ipvs_sync_validator.cli import main
from ipvs_sync_validator.metrics import (
    SloLimits,
    SloMeasurement,
    deterministic_performance_measurement,
    evaluate_slo,
)
from ipvs_sync_validator.scenario import canonical_incident, run_acceptance


class SloEvaluationTest(unittest.TestCase):
    def test_built_in_model_meets_all_thresholds(self):
        measurement = deterministic_performance_measurement()
        report = evaluate_slo(measurement)
        self.assertTrue(report.passed, report.to_dict())
        self.assertLessEqual(measurement.failover_latency_ms, 2_000)
        self.assertLess(measurement.loss_rate, 0.0001)
        self.assertGreaterEqual(measurement.throughput_ratio, 0.80)
        self.assertLessEqual(measurement.p99_increase, 0.12)

    def test_threshold_failures_are_reported_individually(self):
        measurement = SloMeasurement(
            failover_latency_ms=2_500,
            packets_offered=10_000,
            packets_lost=20,
            baseline_throughput_rps=1_000_000,
            hardened_throughput_rps=700_000,
            baseline_p99_us=1_000,
            hardened_p99_us=1_200,
        )
        report = evaluate_slo(measurement, SloLimits())
        self.assertFalse(report.passed)
        codes = {check.name: check.passed for check in report.checks}
        self.assertFalse(codes["failover_latency"])
        self.assertFalse(codes["failover_loss_rate"])
        self.assertFalse(codes["normal_throughput"])
        self.assertFalse(codes["p99_latency_increase"])

    def test_boundary_values_use_required_operators(self):
        measurement = SloMeasurement(
            failover_latency_ms=2_000,
            packets_offered=10_001,
            packets_lost=1,
            baseline_throughput_rps=1_000,
            hardened_throughput_rps=800,
            baseline_p99_us=1_000,
            hardened_p99_us=1_120,
        )
        report = evaluate_slo(measurement)
        self.assertTrue(report.passed, report.to_dict())


class CanonicalScenarioTest(unittest.TestCase):
    def test_canonical_incident_passes_all_required_invariants(self):
        result = canonical_incident()
        failed = [check for check in result.checks if not check["passed"]]
        self.assertEqual(failed, [], [item["name"] for item in failed])
        self.assertTrue(result.passed)
        self.assertEqual(result.engine.check_invariants(), [])
        timeline = result.timeline
        self.assertLessEqual(timeline["partition_to_promotion_ms"], 2_000)
        self.assertIn("STALE_DIRECTOR_TERM", timeline["blocked_codes"])
        self.assertIn("STALE_CONTROL_SEQUENCE", timeline["decision_codes"])
        self.assertIn("BATCH_ID_REUSE_CONFLICT", timeline["blocked_codes"])
        self.assertIn("STALE_NAT_ALLOCATION_EPOCH", timeline["blocked_codes"])

    def test_acceptance_report_writes_json_and_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "nested" / "report.json"
            report = run_acceptance(str(output), traffic_packets=1_000_000)
            self.assertEqual(report["status"], "PASS")
            self.assertTrue(output.exists())
            loaded = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(loaded["status"], "PASS")
            self.assertEqual(loaded["summary"]["checks_failed"], 0)
            self.assertTrue(loaded["slo"]["passed"])
            self.assertEqual(loaded["invariant_violations"], [])
            memory = loaded["memory_report"]["stores"]
            for family in (
                "connection_templates",
                "sync_batch_receipts",
                "nat_mappings",
                "waiting_flows",
                "backend_state",
            ):
                self.assertIn(family, memory)
                self.assertLessEqual(memory[family]["entries"], memory[family]["max_entries"])

    def test_cli_demo_and_acceptance(self):
        demo_code = main(["demo"])
        self.assertEqual(demo_code, 0)
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "cli-report.json"
            code = main([
                "acceptance",
                "--output", str(output),
                "--packets", "1000000",
            ])
            self.assertEqual(code, 0)
            self.assertTrue(output.exists())

    def test_cli_check_slo_example(self):
        example = Path(__file__).resolve().parents[1] / "examples" / "slo-measurement.json"
        code = main(["check-slo", "--input", str(example)])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
