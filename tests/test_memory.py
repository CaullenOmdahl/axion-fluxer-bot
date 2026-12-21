"""Unit tests for persistent memory, conversation continuity, and repo doc indexing."""

import os
import tempfile
import unittest

from bot.memory import MemoryStore


class TestMemoryStore(unittest.TestCase):
    def test_memory_crud_and_deterministic_cache_prefix(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "mem.db")
            store = MemoryStore(db)
            try:
                store.remember("community", "license", "Axion is source-available", "u1")
                store.remember("community", "asset-policy", "Never post game titles", "u1")
                store.remember("user:42", "gpu", "RX 7900 XTX", "42")

                # Deterministic sorted order by key for DeepSeek prefix caching
                block = store.format_community_memory_block()
                self.assertLess(block.index("asset-policy"), block.index("license"))

                found = store.recall("RX 7900")
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0].key, "gpu")

                self.assertTrue(store.forget("user:42", "gpu"))
                self.assertEqual(store.recall("RX 7900"), [])
            finally:
                store.close()

    def test_conversation_continuity_order_and_pruning(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "mem.db")
            store = MemoryStore(db)
            try:
                for i in range(45):
                    store.append_turn("ch1", "user", "alice", f"msg-{i}")
                recent = store.get_recent_turns("ch1", limit=5)
                self.assertEqual(len(recent), 5)
                self.assertIn("msg-40", recent[0]["content"])
                self.assertIn("msg-44", recent[-1]["content"])
            finally:
                store.close()

    def test_contributor_linking_and_rotation(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "mem.db")
            store = MemoryStore(db)
            try:
                link1, code1 = store.create_or_rotate_link("1001", "caullen", "CaullenOmdahl")
                self.assertTrue(code1.startswith("AXION-"))
                self.assertEqual(link1.github_username, "CaullenOmdahl")

                by_gh = store.get_link_by_github("caullenomdahl")
                self.assertIsNotNone(by_gh)
                self.assertEqual(by_gh.fluxer_user_id, "1001")

                link2, code2 = store.create_or_rotate_link("1001", "caullen", "CaullenOmdahl")
                self.assertNotEqual(code1, code2)
                self.assertEqual(len(store.list_contributor_links()), 1)
            finally:
                store.close()

    def test_validator_anchor_crud(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = MemoryStore(os.path.join(tmp, "mem.db"))
            try:
                self.assertEqual(store.list_anchors(), [])
                store.upsert_anchor("MiniXS", "KevRojo/MiniXS", "caullen")
                self.assertEqual(store.list_anchors(), [("MiniXS", "KevRojo/MiniXS")])
                # Case-insensitive upsert updates existing entry
                store.upsert_anchor("minixs", "KevRojo/MiniXS-v2", "caullen")
                self.assertEqual(len(store.list_anchors()), 1)
                self.assertEqual(store.list_anchors()[0][1], "KevRojo/MiniXS-v2")
                self.assertTrue(store.remove_anchor("MINIXS"))
                self.assertFalse(store.remove_anchor("MINIXS"))
                self.assertEqual(store.list_anchors(), [])
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
