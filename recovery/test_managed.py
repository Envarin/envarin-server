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
        def contact(name):
            return dict(signing=dict(ed25519=name+"-ed", ml_dsa_65=name+"-ml"), encryption=name)
        admins = [dict(person=str(uuid4()), device=contact(name)) for name in ("alice", "bob", "carol")]
        self.config = dict(deployment=str(uuid4()), store=str(store), register=str(register),
                           policy=dict(writer=contact("writer"), restore=contact("restore"),
                                       exercise=contact("exercise"), admins=admins, threshold=2),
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

    def test_schedule_survives_restart_and_requires_independent_successor(self):
        self.config["rotation_seconds"] = 20
        manager = managed.Manager(self.config, "device")
        self.assertFalse(manager.dispatch("status", now=119)["rotation_due"])
        self.assertTrue(manager.dispatch("status", now=120)["rotation_due"])
        with self.assertRaises(recover.Rejected):
            manager.dispatch("capture", now=120)
        self.config["successor"] = dict(manager.policy, epoch=1, suite="aes256",
                                        writer=dict(signing=dict(ed25519="next-ed", ml_dsa_65="next-ml"),
                                                    encryption="next"))
        with patch.object(managed.Manager, "crypt", return_value=b""):
            pending = manager.dispatch("capture", now=120)
            restarted = managed.Manager(self.config, "device")
            self.assertEqual(pending["request"], restarted.dispatch("capture", now=121)["request"])
            self.config["successor"]["suite"] = "chacha20"
            with self.assertRaises(recover.Rejected):
                restarted.dispatch("capture", now=122)
            replacement = restarted.dispatch("capture", now=120 + 86400)
            self.assertNotEqual(pending["request"], replacement["request"])

    def test_incident_is_durable_and_excludes_reused_components(self):
        writer = self.manager.policy["writer"]
        for key, device in [(self.key, "unknown"), ("b"*64, managed.pin(writer))]:
            with self.assertRaises(recover.Rejected):
                self.manager.dispatch("compromise", latest=key, compromised=device, now=101)
        self.manager.dispatch("compromise", latest=self.key, compromised=managed.pin(writer), now=101)
        restarted = managed.Manager(self.config, "device")
        self.assertTrue(restarted.dispatch("status", now=102)["compromised"])
        for action in ["capture", "request", "exercise", "restore", "expire-request", "approve"]:
            with self.assertRaisesRegex(recover.Rejected, "Compromise hold"):
                restarted.dispatch(action, latest=self.key, now=102)
        self.config["successor"] = dict(restarted.policy, writer=dict(writer, encryption="replacement"))
        with self.assertRaisesRegex(recover.Rejected, "compromised key"):
            restarted.dispatch("rotate", latest=self.key, now=102)

    def test_report_quorum_deficit_without_lowering_threshold(self):
        admins = self.manager.policy["admins"]
        for index in (0, 1):
            self.manager.dispatch("compromise", latest=self.key, compromised=managed.pin(admins[index]["device"]),
                                  now=105+index)
            status = self.manager.dispatch("status", now=110)
            self.assertEqual(status["threshold"], 2)
            self.assertEqual(status["eligible_custodians"], 2-index)
            self.assertEqual(status["quorum_deficit"], index)

    def test_invalid_key_intervals(self):
        for value in [False, 0, -1, 0.5, 2**31]:
            with self.assertRaises(recover.Rejected):
                managed.Manager(dict(self.config, rotation_seconds=value), "device")

    def test_interrupted_activation_keeps_old_head_and_can_resume(self):
        manager = self.manager
        successor = dict(manager.policy, epoch=1, suite="chacha20",
                         writer=dict(signing=dict(ed25519="new-ed", ml_dsa_65="new-ml"), encryption="new"))
        self.config["successor"] = successor
        candidate = managed.Manager(dict(self.config, policy=successor), "device")
        target = "b"*64
        folder = candidate.register/target
        folder.mkdir()
        point = dict(binding=candidate.binding, time=100, chain=[target], retain_until=200)
        recover.persist(folder/"point.json", recover.encode(point))
        with patch.object(manager, "crypt", return_value=b""):
            ticket = manager.dispatch("rotate", latest=self.key, now=101)
        with patch.object(manager, "ballots", return_value=[[dict(slot=0)], [dict(slot=1)]]), \
                patch.object(manager, "stage", return_value=point):
            staged = manager.dispatch("stage", latest=self.key, request=ticket["request"], now=102)
        trial = manager.register/staged["proof"]
        result = dict(status="exercised", checkpoint=target, request=staged["proof"], time=103)
        recover.persist(trial/"result.json", recover.encode(result))
        recover.persist(trial/"receipt.enc", b"signed-catalog")
        args = dict(latest=self.key, request=ticket["request"], candidate=target, now=104)
        publish = managed.replace

        def interrupted(path, value):
            if path == manager.head:
                raise OSError("Power loss")
            publish(path, value)

        with patch.object(managed.Manager, "crypt", return_value=b"catalog"), \
                patch.object(managed.Manager, "packages", return_value=[]):
            with patch("lifecycle.replace", side_effect=interrupted), self.assertRaises(OSError):
                manager.dispatch("activate", **args)
            self.assertEqual(manager.dispatch("status", now=104)["checkpoint"], self.key)
            restarted = managed.Manager(self.config, "device")
            self.assertEqual(restarted.dispatch("activate", **args)["checkpoint"], target)
            with self.assertRaises(recover.Rejected):
                restarted.dispatch("activate", **args)
            self.assertEqual(candidate.dispatch("status", now=104)["key_start"], 104)
            self.assertEqual(candidate.point(target)["retain_until"], 200)
            candidate.cfg["successor"] = dict(self.config["policy"], epoch=2, suite="chacha20")
            with self.assertRaisesRegex(recover.Rejected, "Retired"):
                candidate.dispatch("rotate", latest=target, now=105)

    def test_health_is_read_only_and_reports_deadlines(self):
        manager = managed.Manager(dict(self.config, rotation_seconds=100,
                                  health=dict(warning_seconds=50)), "device")
        self.point.update(key_start=100, observed=managed.observed(manager.policy, 100))
        managed.replace(manager.head, self.point)
        managed.replace(manager.register/self.key/"point.json", self.point)
        managed.replace(manager.register/"exercise.json", dict(binding=manager.binding,
                        time=101, checkpoint=self.key, status="exercised"))
        before = {p: p.read_bytes() for p in manager.register.rglob("*") if p.is_file()}
        with patch.object(manager, "packages", return_value=[(None, None)]):
            report = manager.dispatch("health", latest=self.key, now=149)
            self.assertEqual(report["status"], "ok")
            self.assertEqual(report["keys"][0]["observed_age_seconds"], 49)
            self.assertEqual(manager.dispatch("health", now=149)["status"], "unknown")
            self.assertIn("rotation-upcoming", manager.dispatch("health", latest=self.key, now=150)["warnings"])
            self.assertIn("rotation-overdue", manager.dispatch("health", latest=self.key, now=200)["critical"])
            self.assertIn("checkpoint-mismatch", manager.dispatch("health", latest="b"*64, now=149)["critical"])
            manager.cfg["health"]["deprecated_suites"] = ["aes256"]
            self.assertIn("deprecated-recipient-suite", manager.dispatch("health", now=149)["warnings"])
        self.assertEqual(before, {p: p.read_bytes() for p in before})
        self.assertFalse((manager.register/self.key/"rotation.json").exists())
        self.assertNotIn("writer-ed", json.dumps(report))

    def test_health_rejects_damaged_chain_and_marks_legacy_ages_unknown(self):
        recover.persist(self.manager.store/(self.key+".enc"), b"damaged")
        report = self.manager.dispatch("health", latest=self.key, now=150)
        self.assertEqual(report["status"], "critical")
        self.assertIn("active-chain-unverified", report["critical"])
        self.assertEqual(report["migration"]["verified_packages"], 0)
        self.assertIsNone(report["epoch_age_seconds"])
        self.assertIn("first-observation-unavailable", report["unknown"])
        self.assertTrue(all(k["observed_age_seconds"] is None for k in report["keys"]))

    def test_health_survives_hold_and_counts_only_remaining_people(self):
        for i, admin in enumerate(self.manager.policy["admins"][:2]):
            self.manager.dispatch("compromise", latest=self.key, compromised=managed.pin(admin["device"]), now=120+i)
        with patch.object(self.manager, "packages", return_value=[(None, None)]):
            report = self.manager.dispatch("health", latest=self.key, now=150)
        self.assertEqual(report["quorum"]["deficit"], 1)
        self.assertIn("quorum-unavailable", report["critical"])
        self.assertIn("compromise-hold", report["critical"])
        self.assertEqual(sum(d["compromised"] for d in report["keys"]), 2)

    def test_health_fails_closed_for_invalid_monitor_policy(self):
        for bad in [{"deprecated_suites":["unsupported"]}, {"warning_seconds":-1}, {"warn":1}]:
            self.config["health"] = bad
            with self.assertRaises(recover.Rejected):
                self.manager.dispatch("health", latest=self.key, now=120)

    def test_incident_feed_contains_only_scoped_codes_and_prevents_replay(self):
        import health
        feed = self.manager.register/"observer.json"
        with patch.object(self.manager, "packages", return_value=[(None, None)]):
            report = self.manager.dispatch("health", latest=self.key, now=105)
            health.publish(feed, report)
            scoped = json.loads(feed.read_bytes())
            self.assertEqual(set(scoped), {"profile", "deployment", "observed_at", "status",
                                           "critical", "warnings", "unknown"})
            self.assertNotIn(self.key, feed.read_text())
            self.assertEqual(feed.stat().st_mode & 0o077, 0)
            with self.assertRaises(recover.Rejected):
                health.publish(feed, report)
            with self.assertRaises(recover.Rejected):
                health.publish(feed, dict(report, deployment=str(uuid4()), observed_at=106))
            self.assertEqual(json.loads(feed.read_bytes()), scoped)
