"""Synthetic independent custodian vaults. No administrator secret goes to the writer."""
import json
import secrets
import subprocess as sp
import time
from uuid import uuid4

import membership
import managed
import recover


def check(ok):
    if not ok:
        raise RuntimeError("Managed recovery drill failed")


class ManagedDrill:
    def __init__(self, binary, home, sql, project, witness_pin, archive):
        self.binary = binary
        self.sql = sql
        self.devices = {}
        contacts = {}
        for role in ("writer", "restore", "exercise", "alice", "bob", "carol"):
            vault = home/role
            password = secrets.token_urlsafe(24)
            membership.vault(binary, str(vault), secrets.token_urlsafe(24), password)
            result = sp.run([binary, "vault", "member", "check", vault, "laptop"],
                            input=password+'\n{"op":"info"}\n', text=True, stdout=sp.PIPE, check=True)
            fingerprint = json.loads(result.stdout)["ok"]["devices"][0]["fingerprint"]
            self.devices[role] = (vault, password)
            contacts[role] = managed.contact(binary, vault, "laptop", fingerprint, password)
        self.people = {name: str(uuid4()) for name in ("alice", "bob", "carol")}
        admins = [dict(person=value, device=contacts[name]) for name, value in self.people.items()]
        policy = dict(threshold=2, admins=admins, writer=contacts["writer"],
                      restore=contacts["restore"], exercise=contacts["exercise"])
        for name in ("register", "store"):
            (home/name).mkdir(mode=0o700)
        self.config = dict(policy=policy, deployment=str(uuid4()), store=str(home/"store"),
                           register=str(home/"register"), full_every=2, max_age=300, backup_seconds=1,
                           retention_seconds=1, hold_backups=False,
                           exercise_seconds=3600, witnesses=[dict(project=project, pin=witness_pin, archive=str(archive))])
        start = int(time.time()) - 10
        writer = self.manager("writer")
        point = writer.dispatch("init", now=start)
        check(point["status"] == "full")
        self.base = point["checkpoint"]
        check(writer.dispatch("capture", now=start)["status"] == "not-due")

    def manager(self, actor, execute=None):
        vault, password = self.devices[actor]
        return managed.Manager(self.config, self.binary, vault, "laptop", password, execute or self.sql)

    def complete(self, target):
        writer = self.manager("writer")
        now = int(time.time()) - 5
        point = writer.dispatch("capture", now=now)
        check(point["status"] == "incremental")
        latest = point["checkpoint"]
        check(writer.dispatch("verify", latest=latest)["status"] == "verified")
        try:
            writer.dispatch("verify", latest=self.base)
        except recover.Rejected:
            pass
        else:
            raise RuntimeError("Stale external checkpoint accepted")
        exercise = self.manager("exercise", target)
        pending = exercise.dispatch("exercise", now=now)
        check(pending["status"] == "awaiting-approval")
        self.approve("alice", pending["request"], latest, "exercise")
        check(exercise.dispatch("exercise", now=now)["received"] == 1)
        self.approve("bob", pending["request"], latest, "exercise")
        check(exercise.dispatch("exercise", now=now)["status"] == "exercised")
        check(exercise.dispatch("exercise", now=now)["status"] == "not-due")
        check(target("SELECT count(*) FROM organization") == "0")
        previous = latest
        rotated = writer.dispatch("capture", now=now+1)
        check(rotated["status"] == "full")
        latest = rotated["checkpoint"]
        expiry = dict(latest=latest, retire=previous)
        self.blocked(lambda: writer.dispatch("expire-request", **expiry))
        self.config["exercise_seconds"] = 2
        pending = self.manager("exercise", target).dispatch("exercise", now=now+2)
        for name in ("bob", "carol"):
            self.approve(name, pending["request"], latest, "exercise")
        check(self.manager("exercise", target).dispatch("exercise", now=now+2)["status"]=="exercised")
        self.config["exercise_seconds"] = 3600
        self.blocked(lambda: writer.dispatch("expire-request", latest=latest, retire=latest))
        self.blocked(lambda: writer.dispatch("expire-request", latest=latest, retire=self.base))
        expiry["request"] = writer.dispatch("expire-request", **expiry)["id"]
        for name in ("alice", "bob"):
            self.manager(name).dispatch("approve", purpose="expire", person=self.people[name], **expiry)
        self.config["hold_backups"] = True
        self.blocked(lambda: writer.dispatch("expire", **expiry))
        self.config["hold_backups"] = False
        check(writer.dispatch("expire", **expiry)["packages"] == 2)
        check(not (writer.store/(previous+".enc")).exists())
        check((writer.store/(latest+".enc")).is_file())
        print("PASS  Full rollover, recurring exercise, active chain protection, hold and quorum expiration")
        restore = self.manager("restore", target)
        request = restore.dispatch("request", latest=latest)["id"]
        check(restore.dispatch("restore", latest=latest, request=request)["received"] == 0)
        self.approve("alice", request, latest, "restore")
        self.approve("carol", request, latest, "restore")
        check(restore.dispatch("restore", latest=latest, request=request)["status"] == "restored-offline")
        check(target("SELECT count(*) FROM audit_index WHERE expired_by IS NOT NULL") == "2")
        check(target("SELECT count(*) FROM delivery_grant WHERE revoked_at IS NULL") == "0")
        try:
            restore.dispatch("restore", latest=latest, request=request)
        except recover.Rejected:
            pass
        else:
            raise RuntimeError("Repeated recovery accepted")
        print("PASS  Scheduled incremental backup, 2-of-3 recovery, rollback-only exercise and independent restore")

    @staticmethod
    def blocked(call):
        try:
            call()
        except recover.Rejected:
            return
        raise RuntimeError("Expected protected operation to be refused")

    def approve(self, name, request, latest, purpose):
        self.manager(name).dispatch("approve", latest=latest, person=self.people[name],
                                    purpose=purpose, request=request)
