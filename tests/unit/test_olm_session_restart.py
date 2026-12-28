"""Olm sessions must keep working after the process restarts.

Every test talks to a real ``CryptoStore`` on disk. "Restart" means closing the
store and building a new ``CryptoStore`` + ``OlmMachine`` from the same folder.
"""

import asyncio
import base64
import json
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module

BOT = ("@bot:example.org", "BOTDEVICE")
PEER = ("@alice:example.org", "ALICEDEVICE")


class OlmSessionRestartTests(unittest.TestCase):
    def setUp(self):
        self._stores = []
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(lambda: [s.close() for s in self._stores])
        self.root = Path(tmp.name)
        self.bot = self.start(*BOT)
        self.peer = self.start(*PEER)

    def start(self, user, device):
        store = load_module("e2ee.store").CryptoStore(self.root / device, user, device)
        self._stores.append(store)
        return load_module("e2ee.olm.core").OlmMachine(store, user, device)

    def restart_bot(self):
        self.assertTrue(self.bot.store.flush())
        self.bot.store.close()
        self._stores.remove(self.bot.store)
        self.bot = self.start(*BOT)

    @staticmethod
    def one_time_key(machine):
        key = next(iter(machine.generate_one_time_keys(1).values()))
        machine.mark_keys_as_published()
        return key["key"]

    def new_session(self, source, target):
        return source.create_outbound_session(
            target.curve25519_key, self.one_time_key(target)
        )

    @staticmethod
    def send(source, target, session=None):
        """Encrypt one event, returning what the receiver gets from /sync."""
        event = source.encrypt_olm(
            target.curve25519_key,
            {"n": 1},
            session=session,
            recipient_user_id=target.user_id,
            recipient_ed25519_key=target.ed25519_key,
        )
        part = event["ciphertext"][target.curve25519_key]
        return source.curve25519_key, part["type"], part["body"]

    def establish(self):
        """Peer -> bot -> peer, so both sides send normal (type 1) messages."""
        session = self.new_session(self.peer, self.bot)
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))
        return session

    def stored(self):
        return self.bot.store.get_olm_sessions(self.peer.curve25519_key)

    def stored_ids(self, records=None):
        session_type = load_module("e2ee.olm.types").Session
        return [
            session_type.from_pickle(p, self.bot._pickle_key).session_id
            for p in (self.stored() if records is None else records)
        ]

    def test_normal_message_after_restart(self):
        self.establish()
        self.restart_bot()
        self.assertEqual(len(self.stored()), 1)  # it is on disk
        message = self.send(self.peer, self.bot)
        self.assertEqual(message[1], 1)
        self.assertIn(b'"n": 1', self.bot.decrypt_olm_message(*message))

    def test_prekey_message_of_known_session_after_restart(self):
        self.new_session(self.peer, self.bot)
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))
        self.restart_bot()
        message = self.send(self.peer, self.bot)
        self.assertEqual(message[1], 0)  # the bot never replied on this session
        self.assertIn(b'"n": 1', self.bot.decrypt_olm_message(*message))

    def test_new_session_after_restart_keeps_the_stored_one(self):
        old = self.establish()
        self.restart_bot()
        new = self.new_session(self.peer, self.bot)
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot, new))
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot, new))
        self.assertCountEqual(self.stored_ids(), [old.session_id, new.session_id])

    def test_sending_after_restart_updates_the_right_stored_session(self):
        old = self.establish()
        self.restart_bot()
        new = self.new_session(self.bot, self.peer)
        self.send(self.bot, self.peer, new)
        self.assertCountEqual(self.stored_ids(), [old.session_id, new.session_id])

    def test_one_broken_pickle_does_not_hide_the_others(self):
        self.establish()
        self.bot.store.replace_olm_sessions(
            self.peer.curve25519_key, ["broken", *self.stored()]
        )
        self.restart_bot()
        self.assertIsNotNone(self.bot.get_olm_session(self.peer.curve25519_key))

    def test_store_and_memory_stay_aligned_past_the_cap(self):
        cap = load_module("e2ee.olm.olm.sessions").MAX_OLM_SESSIONS_PER_PEER
        for _ in range(cap + 1):
            newest = self.new_session(self.bot, self.peer)
        self.send(self.bot, self.peer, newest)
        self.assertEqual(self.stored_ids().count(newest.session_id), 1)
        self.assertEqual(len(self.stored()), cap)

    def test_old_session_promoted_and_reused_across_two_restarts(self):
        old = self.establish()
        new = self.establish()
        self.restart_bot()
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot, old))
        self.assertEqual(self.stored_ids(), [new.session_id, old.session_id])
        self.restart_bot()
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))
        self.assertEqual(
            self.peer.get_olm_session(self.bot.curve25519_key).session_id,
            old.session_id,
        )
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot, new))

    def test_legacy_overflow_keeps_latest_valid_sessions(self):
        cap = load_module("e2ee.olm.olm.sessions").MAX_OLM_SESSIONS_PER_PEER
        sessions = [self.new_session(self.bot, self.peer) for _ in range(cap + 1)]
        records = [s.pickle(self.bot._pickle_key) for s in sessions]
        key = self.peer.curve25519_key
        self.bot.store.replace_olm_sessions(key, [*records, "broken"])
        self.restart_bot()
        self.send(self.bot, self.peer)
        self.restart_bot()
        self.assertEqual(self.stored()[0], "broken")
        self.assertEqual(
            self.stored_ids(self.stored()[1:]), [s.session_id for s in sessions[-cap:]]
        )

    def test_cold_send_survives_another_restart(self):
        self.establish()
        self.restart_bot()
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))
        self.restart_bot()
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))

    def test_room_key_after_restart_unlocks_first_message(self):
        self.establish()
        self.restart_bot()
        room = "!test:example.org"
        sid, key = self.peer.create_megolm_outbound_session(room)
        event = self.peer.encrypt_megolm(room, "m.room.message", {"body": "first"})
        self.assertIsNone(self.bot.decrypt_megolm(sid, event["ciphertext"]))
        wrapper = self.peer.encrypt_olm(
            self.bot.curve25519_key,
            {
                "algorithm": event["algorithm"],
                "room_id": room,
                "session_id": sid,
                "session_key": key,
            },
            recipient_user_id=self.bot.user_id,
            recipient_ed25519_key=self.bot.ed25519_key,
        )
        part = wrapper["ciphertext"][self.bot.curve25519_key]
        payload = json.loads(
            self.bot.decrypt_olm_message(
                wrapper["sender_key"], part["type"], part["body"]
            )
        )
        self.assertEqual(payload["type"], "m.room_key")
        content = payload["content"]
        self.assertTrue(
            self.bot.add_megolm_inbound_session(
                content["room_id"],
                content["session_id"],
                content["session_key"],
                wrapper["sender_key"],
            )
        )
        self.assertEqual(
            self.bot.decrypt_megolm(sid, event["ciphertext"])["content"]["body"],
            "first",
        )

    def test_stale_explicit_session_cannot_overwrite_live_state(self):
        self.establish()
        stale = self.bot.get_olm_session(self.peer.curve25519_key)
        self.restart_bot()
        with self.assertRaises(RuntimeError):
            self.send(self.bot, self.peer, stale)
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))

    def test_outgoing_lookup_before_receive_masks_cold_cache(self):
        self.establish()
        identity = self.bot.curve25519_key
        self.restart_bot()
        self.assertEqual(self.bot.curve25519_key, identity)
        self.assertNotIn(self.peer.curve25519_key, self.bot._olm_sessions)
        self.assertIsNotNone(self.bot.get_olm_session(self.peer.curve25519_key))
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))

    def test_duplicate_records_do_not_restore_consumed_messages(self):
        self.establish()
        key = self.peer.curve25519_key
        self.bot.store.replace_olm_sessions(key, self.stored() * 2)
        self.restart_bot()
        message = self.send(self.peer, self.bot)
        self.bot.decrypt_olm_message(*message)
        with self.assertRaises(RuntimeError):
            self.bot.decrypt_olm_message(*message)
        self.restart_bot()
        self.assertEqual(len(self.stored()), 1)
        with self.assertRaises(RuntimeError):
            self.bot.decrypt_olm_message(*message)

    def test_unreadable_records_survive_writeback(self):
        self.establish()
        key = self.peer.curve25519_key
        self.bot.store.replace_olm_sessions(key, ["broken", *self.stored()])
        self.restart_bot()
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))
        self.restart_bot()
        self.assertIn("broken", self.stored())
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))

    def test_other_peer_cannot_use_cached_session(self):
        self.establish()
        other = self.start(PEER[0], "OTHER")
        self.restart_bot()
        session = self.bot.get_olm_session(self.peer.curve25519_key)
        self.assertIsNone(self.bot.get_olm_session(other.curve25519_key))
        with self.assertRaises(RuntimeError):
            self.send(self.bot, other, session)
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))

    def test_concurrent_first_lookup_returns_one_live_session(self):
        self.establish()
        self.restart_bot()
        with ThreadPoolExecutor(max_workers=4) as pool:
            sessions = list(
                pool.map(self.bot.get_olm_session, [self.peer.curve25519_key] * 16)
            )
        self.assertEqual(len({id(session) for session in sessions}), 1)

    def test_invalid_peer_list_cannot_be_replaced(self):
        self.establish()
        key = self.peer.curve25519_key
        self.bot.store._olm_sessions[key] = "invalid"
        self.bot._olm_sessions.clear()
        with self.assertRaises(RuntimeError):
            self.new_session(self.bot, self.peer)
        self.assertEqual(self.stored(), "invalid")

    def test_unreadable_store_cannot_be_replaced(self):
        self.establish()
        store = self.bot.store
        store.close()
        store._data_store.upsert(store._RECORD_SESSIONS, ["invalid"])
        with self.assertRaises(ValueError):
            self.start(*BOT)
        self.assertEqual(store._data_store.get(store._RECORD_SESSIONS), ["invalid"])

    def test_damaged_account_does_not_inherit_old_sessions(self):
        self.establish()
        store = self.bot.store
        store.save_account_pickle("broken")
        store.close()
        with self.assertRaises(RuntimeError):
            self.start(*BOT)
        self.assertEqual(
            store._data_store.get(store._RECORD_ACCOUNT)["pickle"], "broken"
        )
        self.assertEqual(
            store._data_store.get(store._RECORD_SESSIONS), store._olm_sessions
        )

    def test_user_switch_does_not_overwrite_account(self):
        self.establish()
        identity = self.bot.curve25519_key
        self.bot.store.close()
        with self.assertRaises(RuntimeError):
            self.start("@other:example.org", BOT[1])
        self.restart_bot()
        self.assertEqual(self.bot.curve25519_key, identity)
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))

    def test_failed_store_read_is_retryable(self):
        self.establish()
        self.restart_bot()
        with (
            patch.object(self.bot.store, "get_olm_sessions", side_effect=OSError),
            self.assertRaises(OSError),
        ):
            self.send(self.bot, self.peer)
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))

    def test_invalid_device_record_does_not_trigger_device_reset(self):
        self.establish()
        store = self.bot.store
        store.close()
        store._data_store.upsert(store._RECORD_STORED_DEVICE_ID, {})
        with self.assertRaises(ValueError):
            self.start(*BOT)
        self.assertEqual(
            store._data_store.get(store._RECORD_SESSIONS), store._olm_sessions
        )

    def test_backend_failure_cannot_be_treated_as_missing_sessions(self):
        self.establish()
        store = self.bot.store
        store.close()
        backend = type(store._data_store._backend_impl)
        read = backend.get

        def fail_sessions(instance, key, **kwargs):
            if key == store._RECORD_SESSIONS:
                raise OSError("unavailable")
            return read(instance, key, **kwargs)

        with patch.object(backend, "get", fail_sessions), self.assertRaises(OSError):
            self.start(*BOT)
        self.restart_bot()
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))

    def test_legacy_store_keeps_session_order_without_clearing(self):
        old = self.establish()
        self.restart_bot()
        with patch.object(self.bot.store, "replace_olm_sessions", None):
            new = self.new_session(self.bot, self.peer)
            self.peer.decrypt_olm_message(*self.send(self.bot, self.peer, new))
            self.bot.decrypt_olm_message(*self.send(self.peer, self.bot, old))
        self.restart_bot()
        self.assertEqual(self.stored_ids(), [new.session_id, old.session_id])
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))

    def test_legacy_store_refuses_lossy_truncation(self):
        self.establish()
        records = self.stored() * 2
        self.bot.store.replace_olm_sessions(self.peer.curve25519_key, records)
        self.restart_bot()
        with (
            patch.object(self.bot.store, "replace_olm_sessions", None),
            self.assertRaises(RuntimeError),
        ):
            self.send(self.bot, self.peer)
        self.assertEqual(self.stored(), records)

    def test_parallel_receive_persists_all_session_updates(self):
        self.establish()
        self.restart_bot()
        messages = [self.send(self.peer, self.bot) for _ in range(24)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(
                pool.map(lambda msg: self.bot.decrypt_olm_message(*msg), messages)
            )
        self.assertTrue(all(b'"n": 1' in result for result in results))
        self.restart_bot()
        for message in messages:
            with self.assertRaises(RuntimeError):
                self.bot.decrypt_olm_message(*message)
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))

    def test_unreadable_record_survives_second_writeback_at_cap(self):
        cap = load_module("e2ee.olm.olm.sessions").MAX_OLM_SESSIONS_PER_PEER
        sessions = [self.new_session(self.bot, self.peer) for _ in range(cap)]
        records = [s.pickle(self.bot._pickle_key) for s in sessions]
        key = self.peer.curve25519_key
        self.bot.store.replace_olm_sessions(key, ["broken", *records])
        self.restart_bot()
        self.send(self.bot, self.peer)
        self.restart_bot()
        self.assertEqual(self.stored()[0], "broken")
        self.assertEqual(
            self.stored_ids(self.stored()[1:]), [s.session_id for s in sessions]
        )

    def test_missing_device_record_wrong_device_does_not_poison_original(self):
        self.establish()
        identity = self.bot.curve25519_key
        store = self.bot.store
        store.close()
        self._stores.remove(store)
        store._data_store.delete(store._RECORD_STORED_DEVICE_ID)
        store_cls = load_module("e2ee.store").CryptoStore
        olm_cls = load_module("e2ee.olm.core").OlmMachine
        wrong_store = store_cls(self.root / BOT[1], BOT[0], "WRONGDEV")
        self._stores.append(wrong_store)
        with self.assertRaises(RuntimeError):
            olm_cls(wrong_store, BOT[0], "WRONGDEV")
        wrong_store.close()
        self._stores.remove(wrong_store)
        self.bot = self.start(*BOT)
        self.assertEqual(self.bot.curve25519_key, identity)
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))

    def test_user_switch_with_different_device_does_not_wipe_original_store(self):
        self.establish()
        identity = self.bot.curve25519_key
        self.bot.store.close()
        self._stores.remove(self.bot.store)
        store_cls = load_module("e2ee.store").CryptoStore
        with self.assertRaises((RuntimeError, ValueError)):
            store = store_cls(self.root / BOT[1], "@other:example.org", "OTHERDEV")
            self._stores.append(store)
        self.bot = self.start(*BOT)
        self.assertEqual(self.bot.curve25519_key, identity)
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))

    def test_same_user_new_device_does_not_delete_or_overwrite_store(self):
        self.establish()
        store = self.bot.store
        store.close()
        self._stores.remove(store)
        data_store_cls = type(store._data_store)
        with (
            patch.object(data_store_cls, "delete") as delete,
            self.assertRaisesRegex(RuntimeError, "设备不匹配"),
        ):
            load_module("e2ee.store").CryptoStore(self.root / BOT[1], BOT[0], "NEWDEV")
        delete.assert_not_called()
        stored_device = store._data_store.get(store._RECORD_STORED_DEVICE_ID)
        self.assertEqual(stored_device["device_id"], BOT[1])
        self.bot = self.start(*BOT)
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))

    def test_failed_add_session_does_not_mutate_memory_cache(self):
        old = self.establish()
        records = self.stored() * 3
        self.bot.store.replace_olm_sessions(self.peer.curve25519_key, records)
        self.restart_bot()
        with (
            patch.object(self.bot.store, "replace_olm_sessions", None),
            self.assertRaises(RuntimeError),
        ):
            self.new_session(self.bot, self.peer)
        self.assertEqual(
            self.bot.get_olm_session(self.peer.curve25519_key).session_id,
            old.session_id,
        )

    def test_store_init_failure_closes_persist_executor(self):
        self.establish()
        store = self.bot.store
        store.close()
        self._stores.remove(store)
        store._data_store.upsert(store._RECORD_SESSIONS, ["invalid"])
        created = []
        real_executor = load_module("e2ee.store.core.persist").ThreadPoolExecutor

        def capture_executor(*args, **kwargs):
            ex = real_executor(*args, **kwargs)
            created.append(ex)
            return ex

        with (
            patch.object(
                load_module("e2ee.store.core.persist"),
                "ThreadPoolExecutor",
                side_effect=capture_executor,
            ),
            self.assertRaises(ValueError),
        ):
            self.start(*BOT)
        self.assertEqual(len(created), 1)
        self.assertTrue(created[0]._shutdown)

    def test_concurrent_otk_publish_and_prekey_receive_preserves_account_state(self):
        otk_for_prekey = self.one_time_key(self.bot)
        self.peer.create_outbound_session(self.bot.curve25519_key, otk_for_prekey)
        prekey_msg = self.send(self.peer, self.bot)

        first_save_entered = threading.Event()
        release_first_save = threading.Event()
        real_save = self.bot.store.save_account_pickle
        call_count = 0

        def delayed_first_save(pickle_str):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                first_save_entered.set()
                release_first_save.wait(timeout=2.0)
            return real_save(pickle_str)

        new_otk_holder = []

        def publish_new_otk():
            first_save_entered.wait(timeout=2.0)
            key = next(iter(self.bot.generate_one_time_keys(1).values()))["key"]
            self.bot.mark_keys_as_published()
            new_otk_holder.append(key)

        with patch.object(
            self.bot.store, "save_account_pickle", side_effect=delayed_first_save
        ):
            t_publish = threading.Thread(target=publish_new_otk)
            t_publish.start()
            t_release = threading.Timer(0.15, release_first_save.set)
            t_release.start()
            try:
                self.bot.decrypt_olm_message(*prekey_msg)
            finally:
                release_first_save.set()
                t_release.cancel()
                t_publish.join(timeout=3.0)

        self.assertEqual(len(new_otk_holder), 1)
        self.restart_bot()
        self.peer.create_outbound_session(self.bot.curve25519_key, new_otk_holder[0])
        msg_with_new_otk = self.send(self.peer, self.bot)
        self.assertIn(b'"n": 1', self.bot.decrypt_olm_message(*msg_with_new_otk))

    def test_sqlite_backend_restart_and_corrupt_db_does_not_fallback_to_json(self):
        storage_cfg = SimpleNamespace(
            backend="sqlite",
            pgsql_dsn="",
            pgsql_schema="public",
            pgsql_table_prefix="matrix_store",
        )
        plugin_cfg = SimpleNamespace(
            storage_backend_config=storage_cfg,
            e2ee_store_max_pending_writes=256,
        )
        backend_mod = load_module("e2ee.store.core.backend")
        persist_mod = load_module("e2ee.store.core.persist")
        sqlite_dir = self.root / "SQLITE_BOT"

        with (
            patch.object(backend_mod, "get_plugin_config", return_value=plugin_cfg),
            patch.object(persist_mod, "get_plugin_config", return_value=plugin_cfg),
        ):
            store1 = load_module("e2ee.store").CryptoStore(sqlite_dir, *BOT)
            self._stores.append(store1)
            bot1 = load_module("e2ee.olm.core").OlmMachine(store1, *BOT)
            self.peer.create_outbound_session(
                bot1.curve25519_key, self.one_time_key(bot1)
            )
            bot1.decrypt_olm_message(*self.send(self.peer, bot1))
            self.peer.decrypt_olm_message(*self.send(bot1, self.peer))
            self.assertTrue(store1.flush())
            store1.close()
            self._stores.remove(store1)

            store2 = load_module("e2ee.store").CryptoStore(sqlite_dir, *BOT)
            self._stores.append(store2)
            bot2 = load_module("e2ee.olm.core").OlmMachine(store2, *BOT)
            self.assertEqual(bot2.curve25519_key, bot1.curve25519_key)
            self.assertIn(
                b'"n": 1', bot2.decrypt_olm_message(*self.send(self.peer, bot2))
            )
            self.assertTrue(store2.flush())
            store2.close()
            self._stores.remove(store2)

            # Corrupt SQLite payload to test strict read rejects null/bad JSON
            db_path = sqlite_dir / f"{sqlite_dir.name}.db"
            sqlite_backend = load_module(
                "storage.backends.sqlite_backend"
            ).SQLiteBackend(db_path)
            with sqlite3.connect(db_path) as conn:
                conn.execute(
                    "UPDATE records SET payload = 'null' WHERE record_key = 'olm_sessions'"
                )
                conn.commit()
            with self.assertRaises(ValueError):
                sqlite_backend.get("olm_sessions", strict=True)

            # Corrupt the SQLite database file header itself: must NOT fall back to JSON
            db_path.write_bytes(b"not a valid sqlite database")
            with self.assertRaises(sqlite3.DatabaseError):
                load_module("e2ee.store").CryptoStore(sqlite_dir, *BOT)
            self.assertFalse((sqlite_dir / "olm_account.json").exists())

    def test_replayed_fallback_prekey_does_not_replay_or_duplicate_session(self):
        fb_key = next(iter(self.bot.generate_fallback_key().values()))["key"]
        self.bot.mark_keys_as_published()
        s1 = self.peer.create_outbound_session(self.bot.curve25519_key, fb_key)
        msg0 = self.send(self.peer, self.bot, s1)
        msg1 = self.send(self.peer, self.bot, s1)
        self.assertEqual(msg0[1], 0)
        self.assertEqual(msg1[1], 0)
        self.assertIn(b'"n": 1', self.bot.decrypt_olm_message(*msg0))
        self.restart_bot()

        # Re-delivered PreKey using fallback key must NOT replay or duplicate session
        with self.assertRaises(RuntimeError):
            self.bot.decrypt_olm_message(*msg0)
        self.assertEqual(self.stored_ids(), [s1.session_id])

        # Second PreKey in the same session still decrypts normally
        self.assertIn(b'"n": 1', self.bot.decrypt_olm_message(*msg1))

        # A genuinely new session using the same fallback key still establishes cleanly
        s2 = self.peer.create_outbound_session(self.bot.curve25519_key, fb_key)
        msg_new = self.send(self.peer, self.bot, s2)
        self.assertIn(b'"n": 1', self.bot.decrypt_olm_message(*msg_new))
        self.assertEqual(self.stored_ids(), [s1.session_id, s2.session_id])

    def test_unpublished_otk_survives_restart_before_mark_published(self):
        otk = next(iter(self.bot.generate_one_time_keys(1).values()))["key"]
        # Simulate restart right after /keys/upload reached server, before mark_keys_as_published
        self.restart_bot()
        self.peer.create_outbound_session(self.bot.curve25519_key, otk)
        msg = self.send(self.peer, self.bot)
        self.assertIn(b'"n": 1', self.bot.decrypt_olm_message(*msg))

    def test_failed_peer_record_validation_stops_startup(self):
        store = self.bot.store
        store.close()
        store._data_store.upsert(store._RECORD_SESSIONS, {"peer": "not a list"})
        with self.assertRaises(ValueError):
            self.start(*BOT)

    def test_missing_account_for_bound_device_stops_startup(self):
        store = self.bot.store
        store.close()
        store._data_store.delete(store._RECORD_ACCOUNT)
        with self.assertRaises(ValueError):
            self.start(*BOT)
        self.assertIsNone(store._data_store.get(store._RECORD_ACCOUNT))

    def test_legacy_device_only_record_cannot_be_reset_by_another_user(self):
        store = self.bot.store
        store.close()
        original = store.get_account_pickle()
        store._data_store.upsert(store._RECORD_STORED_DEVICE_ID, {"device_id": BOT[1]})
        with self.assertRaises(RuntimeError):
            type(store)(self.root / BOT[1], PEER[0], PEER[1])
        self.assertEqual(
            store._data_store.get(store._RECORD_ACCOUNT)["pickle"], original
        )
        self.restart_bot()
        self.assertEqual(
            store._data_store.get(store._RECORD_STORED_DEVICE_ID)["user_id"], BOT[0]
        )

    def test_different_legacy_snapshots_are_quarantined_in_both_orders(self):
        key = self.peer.curve25519_key
        session = self.new_session(self.bot, self.peer)
        before = self.stored()[0]
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer, session))
        after = self.stored()[0]
        self.assertNotEqual(before, after)
        for records in ([before, after], [after, before]):
            self.bot.store.replace_olm_sessions(key, records)
            self.restart_bot()
            self.assertIsNone(self.bot.get_olm_session(key))
            fresh = self.new_session(self.bot, self.peer)
            self.restart_bot()
            self.assertEqual(self.bot.get_olm_session(key).session_id, fresh.session_id)
            self.assertCountEqual(self.stored()[:-1], records)
            self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))

    def test_conflicting_inbound_snapshots_do_not_recreate_fallback_session(self):
        key = next(iter(self.bot.generate_fallback_key().values()))["key"]
        self.peer.create_outbound_session(self.bot.curve25519_key, key)
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))
        first = self.stored()[0]
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))
        records = [self.stored()[0], first]
        self.bot.store.replace_olm_sessions(self.peer.curve25519_key, records)
        self.restart_bot()
        with self.assertRaisesRegex(RuntimeError, "快照冲突"):
            self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))
        self.assertEqual(self.stored(), records)

    def test_new_outbound_then_last_successful_receive_controls_preference(self):
        old = self.establish()
        new = self.new_session(self.bot, self.peer)
        self.restart_bot()
        self.assertEqual(
            self.bot.get_olm_session(self.peer.curve25519_key).session_id,
            new.session_id,
        )
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot, old))
        self.restart_bot()
        self.assertEqual(
            self.bot.get_olm_session(self.peer.curve25519_key).session_id,
            old.session_id,
        )

    def test_known_replay_does_not_unwedge_but_unknown_failure_does(self):
        key = next(iter(self.bot.generate_fallback_key().values()))["key"]
        self.peer.create_outbound_session(self.bot.curve25519_key, key)
        sender, kind, body = self.send(self.peer, self.bot)
        self.bot.decrypt_olm_message(sender, kind, body)
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))
        self.restart_bot()
        manager = load_module(
            "e2ee.decrypt.events.decrypt.olm"
        ).E2EEManagerDecryptOlmMixin()
        manager._olm = self.bot
        manager._request_new_session = AsyncMock()
        part = {"body": body.rstrip("="), "type": kind}
        event = {"sender_key": sender, "ciphertext": {self.bot.curve25519_key: part}}
        self.assertIsNone(
            asyncio.run(manager._decrypt_olm_event(event, sender=PEER[0]))
        )
        manager._request_new_session.assert_not_awaited()
        # A different, unauthentic PreKey for that session is not a known replay.
        raw = bytearray(base64.b64decode(body))
        raw[-1] ^= 1
        part["body"] = base64.b64encode(raw).decode()
        self.assertIsNone(
            asyncio.run(manager._decrypt_olm_event(event, sender=PEER[0]))
        )
        manager._request_new_session.assert_awaited_once_with(sender, PEER[0])
        self.assertEqual(len(self.stored()), 1)
        self.peer.decrypt_olm_message(*self.send(self.bot, self.peer))

    def test_fallback_previous_generation_survives_restart_but_not_two_rotations(self):
        def rotate():
            key = next(iter(self.bot.generate_fallback_key().values()))["key"]
            self.bot.mark_keys_as_published()
            return key

        first = rotate()
        second = rotate()
        self.restart_bot()
        self.peer.create_outbound_session(self.bot.curve25519_key, first)
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))
        rotate()
        self.restart_bot()
        self.peer.create_outbound_session(self.bot.curve25519_key, first)
        with self.assertRaises(load_module("e2ee.olm.types").OlmSessionWedged):
            self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))
        self.peer.create_outbound_session(self.bot.curve25519_key, second)
        self.bot.decrypt_olm_message(*self.send(self.peer, self.bot))

    def test_interrupted_upload_reuses_both_pending_key_sets_without_flush(self):
        batch = self.bot.generate_one_time_keys(2), self.bot.generate_fallback_key()
        with patch.object(self.bot.store, "flush", side_effect=AssertionError):
            restored = self.start(*BOT)
        manager = load_module("e2ee.manager.keys").E2EEManagerKeysMixin()
        manager._olm = restored
        self.assertEqual(manager._prepare_one_time_and_fallback_keys(50), batch)
        restored.mark_keys_as_published()
        self.assertEqual(restored.unpublished_key_types(), (False, False))

    def test_sync_write_failure_does_not_return_keys_or_commit_session(self):
        store = self.bot.store
        old = self.establish()
        records = self.stored().copy()
        with patch.object(
            store._data_store, "upsert", side_effect=OSError("disk full")
        ):
            with self.assertRaises(OSError):
                self.bot.generate_one_time_keys(1)
            with self.assertRaises(OSError):
                self.bot.generate_fallback_key()
            with self.assertRaises(OSError):
                self.new_session(self.bot, self.peer)
        self.assertEqual(self.stored(), records)
        self.assertEqual(
            self.bot.get_olm_session(self.peer.curve25519_key).session_id,
            old.session_id,
        )

    def test_missing_sync_fallback_field_does_not_rotate(self):
        manager = load_module("e2ee.manager.keys").E2EEManagerKeysMixin()
        manager._olm = self.bot
        manager._initialized = True
        manager.client = SimpleNamespace(upload_keys=AsyncMock())
        asyncio.run(manager.ensure_sufficient_one_time_keys({"signed_curve25519": 50}))
        manager.client.upload_keys.assert_not_awaited()

    def test_generation_failure_prevents_upload_and_retry_includes_pending_keys(self):
        manager = load_module("e2ee.manager.keys").E2EEManagerKeysMixin()
        manager._olm = self.bot
        manager._initialized = True
        manager.key_maintenance_interval = 0
        manager.client = SimpleNamespace(upload_keys=AsyncMock(return_value={}))
        with patch.object(self.bot.store._data_store, "upsert", side_effect=OSError):
            asyncio.run(
                manager.ensure_sufficient_one_time_keys({"signed_curve25519": 0}, [])
            )
        manager.client.upload_keys.assert_not_awaited()
        self.assertEqual(self.bot.unpublished_key_types(), (True, False))
        asyncio.run(
            manager.ensure_sufficient_one_time_keys({"signed_curve25519": 50}, [])
        )
        args = manager.client.upload_keys.await_args.kwargs
        self.assertTrue(args["one_time_keys"])
        self.assertTrue(args["fallback_keys"])
        self.assertEqual(self.bot.unpublished_key_types(), (False, False))

    def test_evicted_fallback_session_cannot_replay_known_prekey(self):
        key = next(iter(self.bot.generate_fallback_key().values()))["key"]
        self.peer.create_outbound_session(self.bot.curve25519_key, key)
        message = self.send(self.peer, self.bot)
        self.bot.decrypt_olm_message(*message)
        self.bot.store.clear_olm_sessions(self.peer.curve25519_key)
        self.restart_bot()
        with self.assertRaises(load_module("e2ee.olm.types").OlmMessageReplay):
            self.bot.decrypt_olm_message(*message)
        self.assertEqual(self.stored(), [])
