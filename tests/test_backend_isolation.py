import unittest

from ipvs_sync_validator.engine import IpvsSyncValidator, ValidatorError
from ipvs_sync_validator.models import FiveTuple, Packet


class BackendDrainTest(unittest.TestCase):
    def setUp(self):
        self.engine = IpvsSyncValidator()
        self.engine.add_virtual_service(0, "vs", "10.0.0.1", 80)
        self.engine.add_backend(0, "vs", "be", "10.1.0.1:80")
        self.engine.add_backend(0, "vs", "other", "10.1.0.2:80")
        self.engine.register_director(0, "vs", "d")
        self.engine.elect_director(10, "vs", "d")
        self.flow = self.engine.open_flow(
            100, "vs", FiveTuple(src_port=51000), "d", "be", "tenant",
            nat_port=30001, client_isn=1000, flow_id="flow",
        )

    def test_drain_blocks_new_flow_but_health_recovery_keeps_drain(self):
        self.engine.report_backend_health(900, "vs", "be", False)
        record, started = self.engine.begin_backend_drain(950, "vs", "be")
        self.assertTrue(started)
        self.assertEqual(record.drain_epoch, 1)
        with self.assertRaises(ValidatorError) as ctx:
            self.engine.open_flow(
                1000, "vs", FiveTuple(src_port=51001), "d", "be", "tenant2",
                nat_port=30002, client_isn=2000, flow_id="new",
            )
        self.assertIn("BACKEND_DRAINING", str(ctx.exception))
        recovered = self.engine.report_backend_health(1500, "vs", "be", True)
        self.assertEqual(recovered.state, "DRAINING")

    def test_stale_readmit_epoch_cannot_override_drain(self):
        record, _ = self.engine.begin_backend_drain(950, "vs", "be")
        _, code = self.engine.readmit_backend(1000, "vs", "be", drain_epoch=99)
        self.assertEqual(code, "STALE_DRAIN_EPOCH")
        still_draining = self.engine.backends.get("vs", "be")
        self.assertEqual(still_draining.state, "DRAINING")
        readmitted, code = self.engine.readmit_backend(1100, "vs", "be", drain_epoch=record.drain_epoch)
        self.assertEqual(code, "OK")
        self.assertEqual(readmitted.admission_epoch, 2)

    def test_existing_flow_gets_drain_grace_and_other_backend_still_accepts(self):
        self.engine.begin_backend_drain(950, "vs", "be")
        decision = self.engine.forward_attempt(Packet(
            at=1000, vs_id="vs", tuple=FiveTuple(src_port=51000),
            flags="DATA", seq=1001, director_id="d", flow_id="flow",
        ))
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.code, "DRAIN_GRACE_EXISTING_FLOW")
        other = self.engine.open_flow(
            1010, "vs", FiveTuple(src_port=51002), "d", "other", "tenant",
            nat_port=30003, client_isn=3000, flow_id="other-flow",
        )
        self.assertEqual(other.backend_id, "other")

    def test_unaffected_virtual_service_continues_during_drain(self):
        self.engine.add_virtual_service(100, "vs2", "10.0.0.2", 80)
        self.engine.add_backend(100, "vs2", "be2", "10.2.0.1:80")
        self.engine.register_director(100, "vs2", "d2")
        self.engine.elect_director(101, "vs2", "d2")
        flow2 = self.engine.open_flow(
            102, "vs2", FiveTuple(dst_ip="10.0.0.2", src_port=52000),
            "d2", "be2", "other-tenant", nat_port=30004, client_isn=4000,
            flow_id="vs2-flow",
        )
        self.engine.begin_backend_drain(950, "vs", "be")
        decision = self.engine.forward_attempt(Packet(
            at=1000, vs_id="vs2", tuple=FiveTuple(dst_ip="10.0.0.2", src_port=52000),
            flags="DATA", seq=4001, director_id="d2", flow_id=flow2.flow_id,
        ))
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.code, "FORWARD_ACCEPTED")
        self.assertEqual(flow2.state, "ACTIVE")


if __name__ == "__main__":
    unittest.main()
