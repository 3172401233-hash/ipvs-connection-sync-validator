import unittest

from ipvs_sync_validator.engine import IpvsSyncValidator
from ipvs_sync_validator.models import FiveTuple, Packet


def make_engine():
    engine = IpvsSyncValidator()
    engine.add_virtual_service(0, "vs", "10.0.0.1", 80)
    engine.add_backend(0, "vs", "be1", "10.1.0.1:80")
    engine.add_backend(0, "vs", "be2", "10.1.0.2:80")
    engine.register_director(0, "vs", "d1")
    engine.register_director(0, "vs", "d2")
    engine.elect_director(10, "vs", "d1")
    return engine


def tuple_a():
    return FiveTuple(
        src_ip="203.0.113.10",
        src_port=51000,
        dst_ip="10.0.0.1",
        dst_port=80,
    )


class FlowIncarnationTest(unittest.TestCase):
    def test_tuple_and_nat_port_reuse_get_new_incarnation(self):
        engine = make_engine()
        old = engine.open_flow(
            100, "vs", tuple_a(), "d1", "be1", "tenant-a",
            nat_port=30001, client_isn=1000, flow_id="old",
        )
        engine.close_flow(200, old.flow_id, "FIN", final_seq=2000, reclaim_delay_ms=0)
        engine.elect_director(250, "vs", "d2")
        new = engine.open_flow(
            300, "vs", tuple_a(), "d2", "be2", "tenant-b",
            nat_port=30001, client_isn=50000, flow_id="new",
        )
        self.assertEqual(old.incarnation, 1)
        self.assertEqual(new.incarnation, 2)
        self.assertEqual(new.nat_allocation_epoch, 2)
        self.assertEqual(new.tenant_id, "tenant-b")
        self.assertEqual(new.backend_id, "be2")
        self.assertIsNotNone(engine.flows.tombstone(old.key, 1))

    def test_late_fin_and_rst_from_old_sequence_do_not_clear_new_flow(self):
        engine = make_engine()
        old = engine.open_flow(
            100, "vs", tuple_a(), "d1", "be1", "tenant-a",
            nat_port=30001, client_isn=1000, flow_id="old",
        )
        engine.close_flow(200, old.flow_id, "FIN", final_seq=2000)
        engine.elect_director(250, "vs", "d2")
        new = engine.open_flow(
            300, "vs", tuple_a(), "d2", "be2", "tenant-b",
            nat_port=30001, client_isn=50000, flow_id="new",
        )
        fin = engine.handle_packet(Packet(
            at=400, vs_id="vs", tuple=tuple_a(), flags="FIN", seq=2000,
        ))
        rst = engine.handle_packet(Packet(
            at=401, vs_id="vs", tuple=tuple_a(), flags="RST", seq=1999,
        ))
        self.assertFalse(fin.allowed)
        self.assertEqual(fin.code, "STALE_CONTROL_SEQUENCE")
        self.assertFalse(rst.allowed)
        self.assertEqual(rst.code, "STALE_CONTROL_SEQUENCE")
        current = engine.flows.get(new.flow_id)
        self.assertIsNotNone(current)
        self.assertEqual(current.state, "ACTIVE")
        self.assertEqual(current.incarnation, 2)

    def test_valid_current_rst_closes_only_current_incarnation(self):
        engine = make_engine()
        flow = engine.open_flow(
            100, "vs", tuple_a(), "d1", "be1", "tenant-a",
            nat_port=30001, client_isn=1000, flow_id="current",
        )
        decision = engine.handle_packet(Packet(
            at=200, vs_id="vs", tuple=tuple_a(), flags="RST", seq=1001,
        ))
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.code, "RST_CLOSED_CURRENT_INCARNATION")
        self.assertIsNone(engine.flows.get(flow.flow_id))
        self.assertIsNotNone(engine.flows.tombstone(flow.key, 1))

    def test_explicit_old_flow_id_route_is_identity_mismatch(self):
        engine = make_engine()
        old = engine.open_flow(
            100, "vs", tuple_a(), "d1", "be1", "tenant-a",
            nat_port=30001, client_isn=1000, flow_id="old",
        )
        engine.close_flow(200, old.flow_id)
        engine.elect_director(250, "vs", "d2")
        engine.open_flow(
            300, "vs", tuple_a(), "d2", "be2", "tenant-b",
            nat_port=30001, client_isn=50000, flow_id="new",
        )
        decision = engine.forward_attempt(Packet(
            at=400, vs_id="vs", tuple=tuple_a(), flags="DATA", seq=1500,
            director_id="d2", flow_id="old", proposed_backend_id="be1",
            proposed_nat_epoch=1, proposed_tenant_id="tenant-a",
        ))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "FLOW_INCARNATION_MISMATCH")
        self.assertEqual(engine.flows.get("new").state, "ACTIVE")


if __name__ == "__main__":
    unittest.main()
