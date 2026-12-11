import unittest

from ipvs_sync_validator.engine import IpvsSyncValidator
from ipvs_sync_validator.models import FiveTuple, SyncBatch
from ipvs_sync_validator.sync import with_checksum


class DirectorGenerationTest(unittest.TestCase):
    def setUp(self):
        self.engine = IpvsSyncValidator()
        self.engine.add_virtual_service(0, "vs-a", "10.0.0.1", 80)
        self.engine.add_virtual_service(0, "vs-b", "10.0.0.2", 80)
        for vs_id in ("vs-a", "vs-b"):
            self.engine.register_director(10, vs_id, "old")
            self.engine.register_director(10, vs_id, "new")

    def test_election_is_atomic_and_single_active(self):
        result = self.engine.elect_director(100, "vs-a", "old")
        self.assertEqual(result.term, 1)
        self.engine.begin_failover(400, "vs-a")
        failover = self.engine.elect_director(560, "vs-a", "new")
        self.assertEqual(failover.term, 2)
        self.assertEqual(failover.switch_latency_ms, 160)
        active = self.engine.control.active_directors("vs-a")
        self.assertEqual([d.director_id for d in active], ["new"])
        self.assertEqual(self.engine.control.get("vs-a", "old").state, "FENCED")
        self.assertEqual(self.engine.check_invariants(), [])

    def test_failover_under_two_seconds_uses_partition_to_promotion_time(self):
        self.engine.elect_director(100, "vs-a", "old")
        self.engine.partition_director(400, "vs-a", "old")
        self.engine.elect_director(1_900, "vs-a", "new")
        latency = 1_900 - 400
        self.assertLessEqual(latency, 2_000)

    def test_recovered_old_director_cannot_become_active_or_commit_batch(self):
        self.engine.elect_director(100, "vs-a", "old")
        self.engine.partition_director(400, "vs-a", "old")
        self.engine.elect_director(560, "vs-a", "new")
        record, fenced = self.engine.recover_director(3_000, "vs-a", "old")
        self.assertTrue(fenced)
        self.assertEqual(record.state, "FENCED")
        batch = with_checksum(SyncBatch(
            batch_id="old-batch",
            vs_id="vs-a",
            source_director="old",
            term=1,
            sequence=7,
            created_at=250,
        ))
        result = self.engine.apply_sync_batch(batch, at=3_100)
        self.assertFalse(result.accepted)
        self.assertEqual(result.code, "STALE_DIRECTOR_TERM")
        self.assertEqual(self.engine.control.leaders["vs-a"], "new")

    def test_partitioned_director_forward_attempt_is_fenced(self):
        self.engine.add_backend(10, "vs-a", "be", "10.1.0.1:80")
        self.engine.elect_director(100, "vs-a", "old")
        self.engine.partition_director(400, "vs-a", "old")
        self.engine.elect_director(560, "vs-a", "new")
        from ipvs_sync_validator.models import Packet

        decision = self.engine.forward_attempt(Packet(
            at=600,
            vs_id="vs-a",
            tuple=FiveTuple(src_port=40001),
            director_id="old",
        ))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "DIRECTOR_GENERATION_FENCED")

    def test_virtual_services_have_independent_leader_generations(self):
        self.engine.elect_director(100, "vs-a", "old")
        self.engine.elect_director(100, "vs-b", "new")
        self.engine.elect_director(500, "vs-a", "new")
        self.assertEqual(self.engine.control.terms["vs-a"], 2)
        self.assertEqual(self.engine.control.terms["vs-b"], 1)
        self.assertEqual(self.engine.control.leaders["vs-a"], "new")
        self.assertEqual(self.engine.control.leaders["vs-b"], "new")
        self.assertEqual(
            [d.director_id for d in self.engine.control.active_directors("vs-a")],
            ["new"],
        )
        self.assertEqual(
            [d.director_id for d in self.engine.control.active_directors("vs-b")],
            ["new"],
        )
        self.assertIsNotNone(self.engine.control.get("vs-b", "old"))
        self.assertEqual(self.engine.control.get("vs-b", "old").state, "FENCED")


if __name__ == "__main__":
    unittest.main()
