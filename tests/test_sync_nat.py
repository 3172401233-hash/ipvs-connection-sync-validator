import unittest

from ipvs_sync_validator.bounded import MemoryLimits
from ipvs_sync_validator.engine import IpvsSyncValidator
from ipvs_sync_validator.models import (
    FiveTuple,
    FlowKey,
    NatMapping,
    SyncBatch,
    TemplateEntry,
)
from ipvs_sync_validator.sync import with_checksum


def setup_engine(limits=None):
    engine = IpvsSyncValidator(limits)
    engine.add_virtual_service(0, "vs", "10.0.0.1", 80)
    engine.add_backend(0, "vs", "be1", "10.1.0.1:80")
    engine.register_director(0, "vs", "d1")
    engine.elect_director(10, "vs", "d1")
    return engine


def template(flow_id="flow-1", key=None, incarnation=1, version=1, term=1,
             director="d1", state="ACTIVE", backend="be1", nat_epoch=1):
    key = key or FlowKeyStub()
    return TemplateEntry(
        template_id="tpl-" + flow_id,
        flow_id=flow_id,
        vs_id="vs",
        key=key,
        incarnation=incarnation,
        version=version,
        director_id=director,
        term=term,
        state=state,
        backend_id=backend,
        backend_generation=1,
        nat_mapping_id="map-" + flow_id,
        nat_ip="198.51.100.1",
        nat_port=30001,
        nat_allocation_epoch=nat_epoch,
        tenant_id="tenant",
        client_isn=1000,
        client_seq_high=1001,
        updated_at=100,
    )


def FlowKeyStub():
    return FlowKey("vs", FiveTuple(src_port=51000))


class SyncBatchTest(unittest.TestCase):
    def test_identical_batch_is_idempotent(self):
        engine = setup_engine()
        batch = with_checksum(SyncBatch(
            batch_id="batch-1", vs_id="vs", source_director="d1",
            term=1, sequence=1, created_at=100, templates=[template()],
        ))
        first = engine.apply_sync_batch(batch, at=100)
        second = engine.apply_sync_batch(batch, at=101)
        self.assertTrue(first.accepted)
        self.assertEqual(first.code, "BATCH_APPLIED")
        self.assertTrue(second.accepted)
        self.assertTrue(second.duplicate)
        self.assertEqual(second.code, "IDEMPOTENT_BATCH_REPLAY")
        self.assertIsNotNone(engine.flows.get("flow-1"))
        self.assertEqual(len(engine.flows.active), 1)

    def test_reused_batch_id_with_different_payload_is_rejected(self):
        engine = setup_engine()
        first = with_checksum(SyncBatch(
            batch_id="batch-reuse", vs_id="vs", source_director="d1",
            term=1, sequence=1, created_at=100, templates=[template("flow-a")],
        ))
        engine.apply_sync_batch(first, at=100)
        reused = with_checksum(SyncBatch(
            batch_id="batch-reuse", vs_id="vs", source_director="d1",
            term=1, sequence=2, created_at=101, templates=[template("flow-b")],
        ))
        result = engine.apply_sync_batch(reused, at=101)
        self.assertFalse(result.accepted)
        self.assertEqual(result.code, "BATCH_ID_REUSE_CONFLICT")
        self.assertIsNotNone(engine.flows.get("flow-a"))
        self.assertIsNone(engine.flows.get("flow-b"))

    def test_stale_sequence_rejected(self):
        engine = setup_engine()
        first = with_checksum(SyncBatch(
            batch_id="b1", vs_id="vs", source_director="d1", term=1,
            sequence=10, created_at=100,
        ))
        engine.apply_sync_batch(first, at=100)
        stale = with_checksum(SyncBatch(
            batch_id="b2", vs_id="vs", source_director="d1", term=1,
            sequence=9, created_at=101,
        ))
        result = engine.apply_sync_batch(stale, at=101)
        self.assertFalse(result.accepted)
        self.assertEqual(result.code, "STALE_BATCH_SEQUENCE")

    def test_invalid_entry_rejects_entire_batch_atomically(self):
        engine = setup_engine()
        old_key = FlowKeyStub()
        old_flow = engine.open_flow(
            100, "vs", old_key.tuple, "d1", "be1", "tenant",
            nat_port=30001, client_isn=1000, flow_id="closed-flow",
        )
        engine.close_flow(200, old_flow.flow_id, final_seq=2000)
        valid_key = FlowKey("vs", FiveTuple(src_port=51002))
        valid_entry = TemplateEntry(
            template_id="tpl-valid", flow_id="valid-flow", vs_id="vs",
            key=valid_key, incarnation=1, version=1, director_id="d1", term=1,
            state="ACTIVE", backend_id="be1", backend_generation=1,
            nat_mapping_id="map-valid", nat_ip="198.51.100.1", nat_port=30003,
            nat_allocation_epoch=1, tenant_id="tenant", client_isn=1,
        )
        resurrect_entry = TemplateEntry(
            template_id="tpl-resurrect", flow_id="closed-flow", vs_id="vs",
            key=old_key, incarnation=1, version=1, director_id="d1", term=1,
            state="ACTIVE", backend_id="be1", backend_generation=1,
            nat_mapping_id="map-closed", nat_ip="198.51.100.1", nat_port=30001,
            nat_allocation_epoch=1, tenant_id="tenant", client_isn=1000,
        )
        batch = with_checksum(SyncBatch(
            batch_id="atomic", vs_id="vs", source_director="d1", term=1,
            sequence=2, created_at=300,
            templates=[valid_entry, resurrect_entry],
        ))
        result = engine.apply_sync_batch(batch, at=300)
        self.assertFalse(result.accepted)
        self.assertEqual(result.code, "RESURRECTED_CLOSED_FLOW")
        self.assertIsNone(engine.flows.get("valid-flow"))

    def test_checksum_mismatch_rejects_batch(self):
        engine = setup_engine()
        batch = SyncBatch(
            batch_id="bad-checksum", vs_id="vs", source_director="d1",
            term=1, sequence=1, created_at=100, checksum="00000000",
        )
        result = engine.apply_sync_batch(batch, at=100)
        self.assertFalse(result.accepted)
        self.assertEqual(result.code, "BATCH_CHECKSUM_MISMATCH")


    def test_batch_cannot_install_new_template_to_draining_backend(self):
        engine = setup_engine()
        engine.begin_backend_drain(100, "vs", "be1", reason="test")
        entry = template(
            flow_id="draining-flow",
            key=FlowKey("vs", FiveTuple(src_port=51003)),
            backend="be1",
        )
        batch = with_checksum(SyncBatch(
            batch_id="drain-batch", vs_id="vs", source_director="d1",
            term=1, sequence=1, created_at=101, templates=[entry],
        ))
        result = engine.apply_sync_batch(batch, at=101)
        self.assertFalse(result.accepted)
        self.assertEqual(result.code, "BACKEND_DRAINING")
        self.assertIsNone(engine.flows.get("draining-flow"))

    def test_same_generation_template_cannot_rebind_another_backend(self):
        engine = setup_engine()
        engine.add_backend(10, "vs", "be2", "10.1.0.2:80")
        key = FlowKey("vs", FiveTuple(src_port=51000))
        flow = engine.open_flow(
            100, "vs", key.tuple, "d1", "be1", "tenant",
            nat_port=30001, client_isn=1000, flow_id="rebind-flow",
        )
        entry = template(
            flow_id="rebind-flow",
            key=key,
            version=2,
            backend="be2",
        )
        batch = with_checksum(SyncBatch(
            batch_id="rebind-batch", vs_id="vs", source_director="d1",
            term=1, sequence=1, created_at=200, templates=[entry],
        ))
        result = engine.apply_sync_batch(batch, at=200)
        self.assertFalse(result.accepted)
        self.assertEqual(result.code, "TEMPLATE_BACKEND_REBIND")
        current = engine.flows.get(flow.flow_id)
        self.assertEqual(current.backend_id, "be1")
        self.assertEqual(current.template_version, 1)


class NatReuseTest(unittest.TestCase):
    def test_recycled_port_old_epoch_batch_rejected(self):
        engine = setup_engine()
        old = engine.open_flow(
            100, "vs", FiveTuple(src_port=51000), "d1", "be1", "tenant-a",
            nat_port=30001, client_isn=1000, flow_id="old",
        )
        engine.close_flow(200, old.flow_id, reclaim_delay_ms=0)
        engine.elect_director(250, "vs", "d1")  # same leader, term remains 1
        new = engine.open_flow(
            300, "vs", FiveTuple(src_port=51000), "d1", "be1", "tenant-b",
            nat_port=30001, client_isn=50000, flow_id="new",
        )
        self.assertEqual(new.nat_allocation_epoch, 2)
        old_mapping = NatMapping(
            mapping_id="nat-map-000001", nat_ip="198.51.100.1", nat_port=30001,
            protocol="TCP", tenant_id="tenant-a", flow_id="old", incarnation=1,
            backend_id="be1", allocation_epoch=1, created_at=100,
        )
        batch = with_checksum(SyncBatch(
            batch_id="nat-stale", vs_id="vs", source_director="d1", term=1,
            sequence=2, created_at=400, nat_mappings=[old_mapping],
        ))
        result = engine.apply_sync_batch(batch, at=400)
        self.assertFalse(result.accepted)
        self.assertEqual(result.code, "STALE_NAT_ALLOCATION_EPOCH")
        self.assertEqual(engine.flows.get("new").tenant_id, "tenant-b")

    def test_nat_capacity_is_enforced(self):
        limits = MemoryLimits(nat_mappings=1, templates=10, waiting_flows=10, backends=1)
        engine = setup_engine(limits)
        engine.open_flow(
            100, "vs", FiveTuple(src_port=51000), "d1", "be1", "a",
            nat_port=30001, flow_id="f1",
        )
        with self.assertRaises(Exception):
            engine.open_flow(
                200, "vs", FiveTuple(src_port=51001), "d1", "be1", "b",
                nat_port=30002, flow_id="f2",
            )


if __name__ == "__main__":
    unittest.main()
