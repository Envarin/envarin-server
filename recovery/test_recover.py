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
