import unittest

from ipvs_sync_validator.bounded import BoundedMap, CapacityExceeded, MemoryLimits


class BoundedMapTest(unittest.TestCase):
    def test_entry_limit_is_hard_and_does_not_grow(self):
        store = BoundedMap[str, int](2, "templates")
        store["a"] = 1
        store["b"] = 2
        with self.assertRaises(CapacityExceeded):
            store["c"] = 3
        self.assertEqual(len(store), 2)
        self.assertEqual(set(store), {"a", "b"})
        self.assertEqual(store.insert_rejections, 1)

    def test_byte_limit_is_hard(self):
        store = BoundedMap[str, str](10, "mappings", max_bytes=150)
        store["a"] = "abcdef"
        with self.assertRaises(CapacityExceeded):
            store["b"] = "ghijklmnop"
        self.assertEqual(len(store), 1)
        self.assertGreater(store.memory_bytes(), 0)

    def test_lru_eviction_is_bounded(self):
        store = BoundedMap[str, int](2, "receipts", evict_on_full=True)
        store["a"] = 1
        store["b"] = 2
        store["a"]
        store["c"] = 3
        self.assertEqual(len(store), 2)
        self.assertNotIn("b", store)
        self.assertIn("a", store)
        self.assertIn("c", store)
        self.assertGreaterEqual(store.evictions, 1)

    def test_update_existing_key_does_not_consume_entry_slot(self):
        store = BoundedMap[str, int](1, "state")
        store["a"] = 1
        store["a"] = 2
        self.assertEqual(len(store), 1)
        self.assertEqual(store["a"], 2)

    def test_memory_limits_reject_non_positive(self):
        with self.assertRaises(ValueError):
            MemoryLimits(templates=0)
        limits = MemoryLimits()
        self.assertEqual(limits.templates, 100_000)
        self.assertTrue(all(value > 0 for value in limits.as_dict().values()))


if __name__ == "__main__":
    unittest.main()
