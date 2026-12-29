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
        self.contacts = contacts = {}
        for role in ("writer", "restore", "exercise", "alice", "bob", "carol", "next", "dana"):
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
        latest = self.rotate(target)
        restore = self.manager("restore", target)
        request = restore.dispatch("request", latest=latest)["id"]
        check(restore.dispatch("restore", latest=latest, request=request)["received"] == 0)
        self.approve("alice", request, latest, "restore")
        self.approve("dana", request, latest, "restore")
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

    def rotate(self, target):
        writer = self.manager("writer")
        # Migrate both a full and an incremental package.
        latest = writer.dispatch("capture")["checkpoint"]
        self.people["dana"] = str(uuid4())
        replacement = dict(person=self.people["dana"], device=self.contacts["dana"])
        policy = self.config["policy"]
        successor = dict(policy, epoch=1, suite="chacha20", writer=self.contacts["next"],
                         admins=policy["admins"][:2]+[replacement])
        self.config.update(successor=successor, rotation_seconds=1)
        writer = self.manager("writer")
        check(writer.dispatch("status")["rotation_due"])
        pending = writer.dispatch("capture")
        check(pending["status"] == "rotation-pending")
        check(writer.dispatch("capture") == dict(pending, candidate=None, proof=None))
        old = dict(latest=latest, request=pending["request"])
        self.manager("carol").dispatch("rotate-approve", person=self.people["carol"], **old)
        writer.dispatch("compromise", latest=latest, compromised=managed.pin(self.contacts["carol"]))
        incident = writer.dispatch("health",latest=latest)
        check("compromise-hold" in incident["critical"] and incident["quorum"]["eligible"]==2)
        check(sum(k["compromised"] for k in incident["keys"])==1)
        self.blocked(lambda: writer.dispatch("capture"))
        self.blocked(lambda: writer.dispatch("request", latest=latest))
        self.blocked(lambda: self.manager("next").dispatch("stage", **old))
        args = dict(latest=latest, request=writer.dispatch("rotate", latest=latest)["request"])
        self.blocked(lambda: self.manager("carol").dispatch("rotate-approve", person=self.people["carol"], **args))
        fresh = self.manager("next")
        self.manager("alice").dispatch("rotate-approve", person=self.people["alice"], **args)
        self.blocked(lambda: fresh.dispatch("stage", **args))
        self.manager("bob").dispatch("rotate-approve", person=self.people["bob"], **args)
        self.blocked(lambda: writer.dispatch("stage", **args))
        staged = fresh.dispatch("stage", **args)
        self.blocked(lambda: self.manager("alice").dispatch("prove-approve", person=self.people["alice"],
                                                            candidate=latest, **args))
        staged_health = writer.dispatch("health",latest=latest)
        check(staged_health["migration"]["phase"]=="staged" and staged_health["migration"]["verified_staged"]==2)
        args["candidate"] = staged["checkpoint"]
        self.blocked(lambda: fresh.dispatch("activate", **args))
        for name in ("alice", "dana"):
            self.manager(name).dispatch("prove-approve", person=self.people[name], **args)
        check(self.manager("exercise", target).dispatch("prove", **args)["status"] == "exercised")
        check(target("SELECT count(*) FROM organization") == "0")
        receipt = fresh.register/staged["proof"]/"receipt.enc"
        saved = receipt.read_bytes()
        damaged = json.loads(saved)
        cipher = damaged[0]["ciphertext"]
        damaged[0]["ciphertext"] = ("A" if cipher[0] != "A" else "B") + cipher[1:]
        receipt.write_bytes(recover.encode(damaged))
        self.blocked(lambda: fresh.dispatch("activate", **args))
        check(writer.dispatch("status")["checkpoint"] == latest)
        receipt.write_bytes(saved)
        activated = fresh.dispatch("activate", **args)
        check(activated["checkpoint"] == staged["checkpoint"] != latest)
        self.blocked(lambda: writer.dispatch("status"))
        self.config["policy"] = self.config.pop("successor")
        self.config.pop("rotation_seconds")
        fresh = self.manager("next")
        check(fresh.dispatch("status")["suite"] == "chacha20")
        report = managed.Manager(self.config, self.binary).dispatch("health", latest=staged["checkpoint"])
        check(report["migration"]["verified_packages"]==2 and report["epoch"]==1)
        check(report["keys"][0]["observed_age_seconds"] < report["keys"][1]["observed_age_seconds"])
        check("compromise-hold" not in report["critical"] and "encryption" not in json.dumps(report))
        print("PASS  Owner and backup inventory, compromise visibility, custody and migration coverage")
        check(fresh.dispatch("verify", latest=staged["checkpoint"])["status"] == "verified")
        self.blocked(lambda: self.manager("writer").dispatch("capture"))
        # This capture needs the exercise host's encrypted catalog handoff.
        captured = fresh.dispatch("capture")
        check(captured["status"] == "full")
        print("PASS  Scheduled rotation, compromise freeze, replacement, suite migration and verified activation")
        return captured["checkpoint"]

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
