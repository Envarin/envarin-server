"""Management state machine and catalog tests independent of Docker."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import managed
import recover


def empty():
    return {t: [] for t in recover.TABLES}


class Catalog(unittest.TestCase):
    def test_writer_metadata_supports_deltas_without_retaining_rows(self):
        before = empty()
        before["member_device"] = [json.dumps({"id": "person", "sensitive": "test_marker"})]
        catalog = managed.catalog(before, {})
        self.assertNotIn("test_marker", json.dumps(catalog))
        after = empty()
        after["member_device"] = [json.dumps({"id": "person", "revoked_at": "t"})]
        managed.continuity(catalog, managed.catalog(after, {}))
        self.assertEqual(recover.replay(before, managed.patch(catalog, after)), after)
        with self.assertRaises(recover.Rejected):
            managed.continuity(managed.catalog(after, {}), catalog)

    def test_exercise_never_commits(self):
        captured = []
        recover.restore(captured.append, empty(), {}, exercise=True)
        self.assertTrue(captured[0].endswith("ROLLBACK;"))
        self.assertNotIn("COMMIT;", captured[0])


class Schedule(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        store, register = home/"store", home/"register"
        store.mkdir()
        register.mkdir()
        device = dict(signing={"ed25519": "fixture", "ml_dsa_65": "fixture"}, encryption="fixture")
        self.config = dict(deployment=str(uuid4()), store=str(store), register=str(register),
                           policy=dict(writer=device, restore=device, exercise=device, admins=[], threshold=2),
                           witnesses=[dict(project=str(uuid4()), pin="observer", archive="fixture")],
                           backup_seconds=60, exercise_seconds=120, full_every=7, max_age=300)
        self.manager = managed.Manager(self.config, "device")
        self.key = "a"*64
        self.point = dict(binding=self.manager.binding, chain=[self.key], time=100)
        (register/self.key).mkdir()
        for path in [register/self.key/"point.json", self.manager.head]:
            recover.persist(path, recover.encode(self.point))

    def test_schedule_boundaries_and_clock_rollback(self):
        for stamp, expected in [(159, False), (160, True)]:
            self.assertEqual(self.manager.dispatch("status", now=stamp)["backup_due"], expected)
        self.assertEqual(self.manager.dispatch("capture", now=159)["status"], "not-due")
        with self.assertRaises(recover.Rejected):
            self.manager.dispatch("capture", now=99)
        with self.assertRaises(recover.Rejected):
            self.manager.dispatch("verify", latest="b"*64, now=101)

    def test_pending_exercise_survives_restart_and_expires(self):
        with patch.object(managed.Manager, "finish", return_value={"status": "awaiting-approval"}):
            self.manager.dispatch("exercise", now=100)
            pending = self.manager.dispatch("status", now=100)["pending"]
            restarted = managed.Manager(self.config, "device")
            restarted.dispatch("exercise", now=101)
            self.assertEqual(restarted.dispatch("status", now=101)["pending"], pending)
            restarted.dispatch("exercise", now=pending["expires"])
            self.assertNotEqual(restarted.dispatch("status", now=pending["expires"])["pending"], pending)

    def test_expiration_disabled_by_default_and_active_chain_protected(self):
        for retention, hold in [(None, False), (1, True), (1, False)]:
            self.config.update(retention_seconds=retention, hold_backups=hold)
            manager = managed.Manager(self.config, "device")
            with self.assertRaises(recover.Rejected):
                manager.dispatch("expire-request", latest=self.key, retire=self.key, now=500)

    def test_cannot_silently_change_threshold(self):
        self.config["policy"]["threshold"] = 3
        manager = managed.Manager(self.config, "device")
        with self.assertRaises(recover.Rejected):
            manager.dispatch("status", now=110)
