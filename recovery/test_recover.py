"""Small deterministic tests for the reconciliation rules. No database needed."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

import recover


def empty():
    return {table: [] for table in recover.TABLES}


def row(**fields):
    return json.dumps(fields, sort_keys=True)


class Recovery(unittest.TestCase):
    def test_agent_check_ins_are_never_carried_across_a_restore(self):
        def capture(query):
            self.assertNotIn("trust_monitor", query)
            self.assertNotIn("agent_heartbeat", query)
            self.assertNotIn("rotation_exchange", query)
            return json.dumps(dict(empty(), schema=recover.TABLES + recover.TRANSIENT, streams=[]))

        state, streams = recover.capture(capture)
        self.assertNotIn("agent_heartbeat", state)
        self.assertNotIn("rotation_exchange", state)
        self.assertIn("agent_job", state)
        queries = []
        recover.restore(queries.append, state, streams)
        self.assertIn("EXISTS (SELECT FROM trust_monitor)", queries[0])
        self.assertNotIn("INSERT INTO trust_monitor", queries[0])
        self.assertIn("EXISTS (SELECT FROM agent_heartbeat)", queries[0])
        self.assertIn("EXISTS (SELECT FROM rotation_exchange)", queries[0])
        self.assertNotIn("INSERT INTO agent_heartbeat", queries[0])
        self.assertNotIn("INSERT INTO rotation_exchange", queries[0])

    def test_expiration_requires_a_matching_position(self):
        old = empty()
        old["administration_event"] = [row(sequence=6)]
        old["audit_index"] = [row(project_id="p", ordinal=1, source_id=6, environment_id="e")]
        after = copy.deepcopy(old)
        after["administration_event"] = []
        with self.assertRaises(recover.Rejected):
            recover.replay(old, recover.changes(old, after))
        after["audit_index"] = [row(project_id="p", ordinal=1, source_id=None,
                                    expired_by="signed", environment_id="e")]
        result = recover.replay(old, recover.changes(old, after))
        self.assertEqual(after, result)
        with self.assertRaises(recover.Rejected):
            recover.continuity(after, old)
        after["audit_index"] = [row(project_id="p", ordinal=1, source_id=None,
                                    expired_by="signed", environment_id="other")]
        with self.assertRaises(recover.Rejected):
            recover.continuity(old, after)

    def test_terminal_denials_cannot_be_undone(self):
        for table, field in (("organization", "suspended_at"), ("membership", "suspended_at"),
                             ("member_device", "revoked_at"), ("organization_invite", "revoked_at"),
                             ("change_reviewer", "removed_at"), ("config_grant", "revoked_at"),
                             ("schema_pipeline", "revoked_at"), ("config_release", "revoked_at"),
                             ("project", "archived_at"), ("audit_reader", "revoked_at"),
                             ("project_invite", "state"), ("delivery_slot", "enabled")):
            with self.subTest(table=table):
                grant, denied = empty(), empty()
                grant[table] = [row(id="a", **{field: None})]
                denied[table] = [row(id="a", **{field: False if field == "enabled" else "revoked"})]
                self.assertEqual(denied, recover.replay(grant, recover.changes(grant, denied)))
                with self.assertRaises(recover.Rejected):
                    recover.replay(denied, recover.changes(denied, grant))

    def test_witnessed_head_and_revocation_must_agree(self):
        state = empty()
        state["project"] = [row(id="p")]
        state["audit_cursor"] = [row(project_id="p")]
        state["audit_reader"] = [row(id="r", revoked_at="now")]
        state["config_set"] = [row(id="s", project_id="p", head=2, digest="latest")]
        frames = {"p": [["p"] * 5 + ["witness-revoked", "r"] + ["-"] * 7,
                        ["p"] * 5 + ["config-revision", "s", "-", "s", "2", "-", "latest", "-", "-"]]}
        recover.validate_streams(state, frames)
        with self.assertRaises(recover.Rejected):
            recover.validate_streams(state, {})
        stale = copy.deepcopy(state)
        stale["config_set"] = [row(id="s", project_id="p", head=1, digest="old")]
        with self.assertRaises(recover.Rejected):
            recover.validate_streams(stale, frames)
        state["audit_reader"] = [row(id="r", revoked_at=None)]
        with self.assertRaises(recover.Rejected):
            recover.validate_streams(state, frames)

    def test_rotation_checkpoint_cannot_be_replaced_or_dropped(self):
        state = empty()
        state["project"] = [row(id="p")]
        state["audit_cursor"] = [row(project_id="p")]
        event = row(project_id="p", id="r", receipt="signed")
        state["secret_rotation"] = [event]
        frames = {"p": [["p"] * 5 + ["secret-rotation", "r"] + ["-"] * 5 +
                        [recover.digest(event.encode()), "-"]]}
        recover.validate_streams(state, frames)
        for replacement in ([], [event.replace("signed", "altered")]):
            changed = copy.deepcopy(state)
            changed["secret_rotation"] = replacement
            with self.assertRaises(recover.Rejected):
                recover.validate_streams(changed, frames)
            with self.assertRaises(recover.Rejected):
                recover.continuity(state, changed)

    def test_suspension_cannot_be_replaced_or_dropped(self):
        state = empty()
        state["project"] = [row(id="p")]
        state["audit_cursor"] = [row(project_id="p")]
        event = row(project_id="p", id="r", state="suspended")
        state["workload_trust"] = [event]
        frames = {"p": [["p"] * 5 + ["workload-trust", "r"] + ["-"] * 5 +
                        [recover.digest(event.encode()), "-"]]}
        recover.validate_streams(state, frames)
        for replacement in ([], [event.replace("suspended", "active")]):
            changed = copy.deepcopy(state)
            changed["workload_trust"] = replacement
            with self.assertRaises(recover.Rejected):
                recover.validate_streams(changed, frames)
            with self.assertRaises(recover.Rejected):
                recover.continuity(state, changed)

    def test_fleet_pause_cannot_be_replaced_or_dropped(self):
        state = empty()
        state["project"] = [row(id="p")]
        state["audit_cursor"] = [row(project_id="p")]
        event = row(project_id="p", id="r", state="pause")
        state["fleet_event"] = [event]
        frames = {"p": [["p"] * 5 + ["fleet-trust", "r"] + ["-"] * 5 +
                        [recover.digest(event.encode()), "-"]]}
        recover.validate_streams(state, frames)
        for replacement in ([], [event.replace("pause", "resume")]):
            changed = copy.deepcopy(state)
            changed["fleet_event"] = replacement
            with self.assertRaises(recover.Rejected):
                recover.validate_streams(changed, frames)
            with self.assertRaises(recover.Rejected):
                recover.continuity(state, changed)

    def test_distribution_receipt_cannot_be_replaced_or_dropped(self):
        state = empty()
        state["project"] = [row(id="p")]
        state["audit_cursor"] = [row(project_id="p")]
        event = row(project_id="p", id="r", packet="sealed")
        state["distribution_event"] = [event]
        frames = {"p": [["p"] * 5 + ["distribution", "r"] + ["-"] * 5 +
                        [recover.digest(event.encode()), "-"]]}
        recover.validate_streams(state, frames)
        for replacement in ([], [event.replace("sealed", "altered")]):
            changed = copy.deepcopy(state)
            changed["distribution_event"] = replacement
            with self.assertRaises(recover.Rejected):
                recover.validate_streams(changed, frames)
            with self.assertRaises(recover.Rejected):
                recover.continuity(state, changed)

    def test_witnessed_review_prevents_grant_resurrection(self):
        state = empty()
        bindings = [dict(kind="agent", id="a", set_id="s", revision=2),
                    dict(kind="invite", id="i"), dict(kind="grant", id="g"),
                    dict(kind="delegated-pipeline", id="ci")]
        record = row(id="r", project_id="p", action="automatic", snapshot=dict(bindings=bindings))
        state["access_review"] = [record]
        frames = {"p": [["p"] * 5 + ["access-review", "r"] + ["-"] * 5 +
                        [recover.digest(record.encode()), "-"]]}
        state["project_invite"] = [row(id="i", state="revoked", provision=None)]
        state["config_grant"] = [row(id="g", revoked_at="now")]
        state["agent_job"] = [row(id="a", set_id="s", revision=2, retired_at="now")]
        state["schema_pipeline"] = [row(id="ci", revoked_at="now")]
        recover.validate_reviews(state, frames)
        for table in ("project_invite", "config_grant", "schema_pipeline", "agent_job", "access_review"):
            with self.subTest(table=table):
                changed = copy.deepcopy(state)
                changed[table] = []
                with self.assertRaises(recover.Rejected):
                    recover.validate_reviews(changed, frames)
                with self.assertRaises(recover.Rejected):
                    recover.continuity(state, changed)
        state["project_invite"] = [row(id="i", state="revoked", provision="old")]
        with self.assertRaises(recover.Rejected):
            recover.validate_reviews(state, frames)
        state["access_review"] = [record.replace("automatic", "confirm")]
        with self.assertRaises(recover.Rejected):
            recover.validate_reviews(state, frames)

    def test_publish_never_overwrites_or_follows_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"artifact"
            recover.persist(path, b"sealed")
            with self.assertRaises(FileExistsError):
                recover.persist(path, b"replacement")
            self.assertEqual(recover.read(path), b"sealed")
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            link = Path(tmp)/"link"
            link.symlink_to(path)
            with self.assertRaises(recover.Rejected):
                recover.read(link)

    def test_data_never_becomes_a_psql_command(self):
        payload = b"';\\echo unsafe\n$$"
        self.assertNotIn("unsafe", recover.literal(payload))
        self.assertIn(payload.hex(), recover.literal(payload))


if __name__ == "__main__":
    unittest.main()
