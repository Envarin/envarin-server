#!/usr/bin/env python3
"""Threshold recovery with separate writer, administrator and destination devices."""
import argparse
import fcntl
import getpass
import json
from pathlib import Path
import sys
import tempfile
import time
from uuid import UUID, uuid4

import health
import recover as db
from recover import digest, encode, persist, read, require
from lifecycle import Lifecycle, observed, pin, replace


def catalog(state, receipts):
    # The writer retains only change detection metadata, never a second
    # decryptable copy of the database or any recovery shares.
    return dict(hashes={t: sorted(db.by_hash(state[t])) for t in db.TABLES},
                events={str(r["sequence"]): digest(encode(r)) for r in db.rows(state, "administration_event")},
                positions=db.rows(state, "audit_index"),
                denials=sorted(digest(encode(d)) for d in db.denials(state)), witnesses=receipts)


def continuity(old, new):
    require(set(old["hashes"]) == set(new["hashes"]), "Schema changed. Start a new backup chain")
    require(set(old["denials"]) <= set(new["denials"]), "Revocation rollback")
    for table in ("audit_control", "config_revision", "change_policy", "access_review", "secret_rotation"):
        require(set(old["hashes"][table]) <= set(new["hashes"][table]), "Immutable history lost")
    positions = {(r["project_id"], r["ordinal"]): r for r in new["positions"]}
    expired = set()
    for row in old["positions"]:
        current = positions.get((row["project_id"], row["ordinal"]))
        if current != row:
            require(current and current["expired_by"] and current["source_id"] is None
                    and row["source_id"] is not None and row["environment_id"] == current["environment_id"],
                    "Changed audit history")
            expired.add(str(row["source_id"]))
    for key, value in old["events"].items():
        require(new["events"].get(key) == (None if key in expired else value), "Event rollback")


def patch(old, state):
    result = {}
    for table in db.TABLES:
        previous = set(old["hashes"][table]) if old else set()
        current = db.by_hash(state[table])
        result[table] = [sorted(previous - current.keys()),
                         [current[k] for k in sorted(current.keys() - previous)]]
    return result


def read_secret():
    line = getpass.getpass("Device password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
    require(bool(line), "Device credential required")
    return line


def contact(device, vault, label, fingerprint, password):
    command = ["backup", "v2-contact", str(UUID(int=0)), "initial", fingerprint, str(vault), label]
    return json.loads(db.native(device, command, password.encode() + b"\n"))


class Manager(Lifecycle):
    def __init__(self, config, device, vault=None, label=None, password=None, execute=db.sql):
        self.cfg = config
        self.device, self.vault, self.label = device, vault, label
        self.secret, self.execute = password, execute
        self.deployment = str(UUID(config["deployment"]))
        self.policy = config["policy"]
        self.writer = pin(self.policy["writer"])
        self.store = Path(config["store"])
        self.register = Path(config["register"])
        require(self.store.resolve() != self.register.resolve(), "Use independent checkpoint storage")
        self.head = self.register/"head.json"
        self.witnesses = {str(UUID(w["project"])): (w["pin"], Path(w["archive"])) for w in config["witnesses"]}
        require(self.witnesses and len(self.witnesses) == len(config["witnesses"]), "Invalid witness inventory")
        roles = [self.policy[k] for k in ("writer", "restore", "exercise")]
        roles.extend(a["device"] for a in self.policy["admins"])
        require(not {pin(c) for c in roles}.intersection(p for p, _ in self.witnesses.values()),
                "Witness must be independent")
        for field in ("backup_seconds", "exercise_seconds", "max_age", "full_every"):
            require(type(config[field]) is int and 0 < config[field] < 2**31, "Invalid schedule")
        self.interval = config.get("rotation_seconds")
        require(self.interval is None or (type(self.interval) is int and 0 < self.interval < 2**31),
                "Invalid rotation interval")
        self.retention=config.get("retention_seconds")
        require(self.retention is None or (type(self.retention) is int and self.retention > 0),
                "Invalid retention minimum")
        self.binding = digest(encode([self.deployment, self.policy]))

    def crypt(self, op, parent, payload, actor=None, request=None, votes=None, new_parent=None):
        private = op not in ("v2-verify","v2-expire","v2-transition")
        cmd = ["backup", op, self.deployment, parent, pin(actor) if actor else self.writer]
        prefix = b""
        if private:
            require(self.vault and self.label, "Supply the role's device vault")
            if self.secret is None:
                self.secret = read_secret()
            cmd.extend([str(self.vault), self.label])
            prefix = self.secret.encode() + b"\n"
        if op.startswith("v2-"):
            prefix += encode(dict(policy=self.policy, request=request, votes=votes, new_parent=new_parent)) + b"\n"
        return db.native(self.device, cmd, prefix + payload)

    def packages(self, chain):
        parent = "initial"
        for key in chain:
            require(len(key) == 64 and all(c in "0123456789abcdef" for c in key), "Invalid package ID")
            package = read(self.store/(key + ".enc"))
            require(digest(package) == key, "Package substitution")
            self.crypt("v2-verify", parent, package)
            yield parent, package
            parent = key

    def snapshot(self, checkpoint):
        path = self.register/checkpoint
        return {project: (key, path/(project+".jsonl")) for project, (key, _) in self.witnesses.items()}

    def capture(self, head, now, first=False):
        previous = head["chain"]
        if not first and now < head["time"] + self.cfg["backup_seconds"]:
            return dict(status="not-due", checkpoint=previous[-1])
        old = None
        if previous:
            for _ in self.packages(previous):
                pass
            sealed = read(self.register/previous[-1]/"catalog.enc")
            require(digest(sealed) == head["catalog"], "Writer catalog changed")
            old = json.loads(self.crypt("open", previous[-1], sealed))
        state, streams = db.capture(self.execute)
        with tempfile.TemporaryDirectory(dir=self.register) as tmp:
            copies = {}
            for project, (key, archive) in self.witnesses.items():
                target = Path(tmp)/(project+".jsonl")
                persist(target, read(archive, 64*1024*1024))
                copies[project] = (key, target)
            view, receipts = db.attest(self.device, copies, state, old["witnesses"] if old else {},
                                       self.cfg["max_age"], self.writer)
            require(view == streams, "Database and witnesses disagree")
            current = catalog(state, receipts)
            if old:
                continuity(old, current)
            chain = previous if len(previous) < self.cfg["full_every"] else []
            parent = chain[-1] if chain else "initial"
            plain = encode(dict(profile=db.PROFILE, changes=patch(old if chain else None, state), witnesses=receipts))
            package = self.crypt("v2-seal", parent, plain)
            self.crypt("v2-verify", parent, package)
            key = digest(package)
            metadata = self.crypt("seal", key, encode(current))
            persist(self.store/(key+".enc"), package)
            directory = self.register/key
            directory.mkdir(mode=0o700)
            for _, archive in copies.values():
                persist(directory/archive.name, read(archive, 64*1024*1024))
            persist(directory/"catalog.enc", metadata)
            point = dict(binding=self.binding, chain=chain+[key], time=now, catalog=digest(metadata),
                         observed=observed(self.policy, now, head.get("observed")),
                         key_start=head.get("key_start", head.get("time", now)),
                         retired=head.get("retired", []), retain_until=now+self.retention if self.retention else None)
            persist(directory/"point.json", encode(point))
            if first:
                persist(self.head, encode(point))
            else:
                replace(self.head, point)
        return dict(status="incremental" if chain else "full", checkpoint=key, time=now)

    def start(self, purpose, head, now, successor=None):
        request = dict(id=str(uuid4()), purpose=purpose, checkpoint=head["chain"][-1],
                       issued=now, expires=now+86400)
        if successor is not None:
            request["successor"] = successor
            self.crypt("v2-transition", request["checkpoint"], b"", request=request)
        directory = self.register/request["id"]
        directory.mkdir(mode=0o700)
        persist(directory/"request.json", encode(request))
        return request

    def request(self, identifier, now):
        directory = self.register/str(UUID(identifier))
        request = json.loads(read(directory/"request.json"))
        require(request["id"] == identifier and request["issued"] <= now < request["expires"]
                and request["purpose"] in ("exercise", "restore", "expire", "rotate"), "Invalid or expired request")
        require(not (directory/"consumed").exists(), "Already used")
        return directory, request

    def approve(self, identifier, expected, purpose, person, now):
        directory, request = self.request(identifier, now)
        require(request["checkpoint"] == expected and request["purpose"] == purpose,
                "Confirm purpose and checkpoint independently")
        chain = self.point(expected)["chain"]
        admins = self.policy["admins"]
        slots = [i for i, a in enumerate(admins) if a["person"] == person]
        require(len(slots) == 1, "Unknown administrator")
        slot = slots[0]
        votes = [json.loads(self.crypt("v2-vote", parent, data, admins[slot]["device"], request))
                 for parent, data in self.packages(chain)]
        persist(directory/f"{slot}.vote", encode(votes))
        return dict(status="contributed", request=identifier, purpose=purpose, checkpoint=expected)

    def point(self, key):
        require(len(key)==64 and all(c in "0123456789abcdef" for c in key), "Invalid checkpoint")
        require(not (self.register/key).is_symlink(), "Invalid register location")
        point = json.loads(read(self.register/key/"point.json"))
        require(point["binding"] == self.binding and point["chain"][-1] == key, "Checkpoint mismatch")
        return point

    def eligible(self, key, head, now):
        require(self.retention and self.cfg.get("hold_backups") is False,
                "Backup expiration disabled or on hold")
        point = self.point(key)
        chain = point["chain"]
        require(not set(chain).intersection(head["chain"]), "Active generation")
        for record in self.register.glob("*/point.json"):
            other = json.loads(read(record))
            require(key not in other["chain"][:-1], "A later package depends on this checkpoint")
        for item in chain:
            captured = self.point(item)
            require(captured["retain_until"] and now >= max(captured["retain_until"],
                    captured["time"] + self.retention), "Minimum retention still active")
        last = json.loads(read(self.register/"exercise.json"))
        require(last.get("status") == "exercised" and last["checkpoint"] in head["chain"]
                and not last.get("pending") and now < last["time"] + self.cfg["exercise_seconds"],
                "Require a successful current-generation exercise")
        for _ in self.packages(head["chain"]):
            pass
        # A current project hold conservatively protects every managed copy.
        # Compare with the last captured prefix to reject an older hold-free view.
        with tempfile.TemporaryDirectory() as tmp:
            for project, (witness, path) in self.witnesses.items():
                previous = self.snapshot(head["chain"][-1])[project][1]
                current = Path(tmp)/project
                data = read(path, 64*1024*1024)
                current.write_bytes(data)
                db.native(self.device, ["audit-verify", project, str(current), witness,
                          str(self.cfg["max_age"]), str(previous), witness])
                holds = set()
                for line in data.splitlines()[1:]:
                    frame = json.loads(line)
                    if len(frame)==17 and frame[5]=="hold":
                        holds.add(frame[4])
                    if len(frame)==17 and frame[5]=="release":
                        holds.discard(frame[6])
                require(not holds, "Active environment hold")
        return point

    def expire(self, directory, request, chain, ballots, now):
        for index, (parent, package) in enumerate(self.packages(chain)):
            self.crypt("v2-expire", parent, package, request=request, votes=[v[index] for v in ballots])
        files = []
        for key in reversed(chain):
            files.append(self.store/(key+".enc"))
            # Migrated intermediate deltas have no independent writer catalog.
            if "catalog" in self.point(key):
                files.append(self.register/key/"catalog.enc")
            files.extend((self.register/key).glob("*.jsonl"))
        require(all(p.is_file() and not p.is_symlink() for p in files), "Incomplete generation")
        persist(directory/"consumed", encode(dict(time=now, checkpoint=request["checkpoint"])))
        for path in files:
            path.unlink()
        result = dict(status="expired", time=now, checkpoint=request["checkpoint"],
                      request=request["id"], packages=len(chain), approvals=len(ballots))
        persist(directory/"result.json", encode(result))
        return result

    def ballots(self, directory, chain):
        ballots = []
        for slot in range(len(self.policy["admins"])):
            path = directory/f"{slot}.vote"
            if path.exists():
                votes = json.loads(read(path))
                require(len(votes)==len(chain) and all(v["slot"] == slot for v in votes), "Invalid contribution")
                ballots.append(votes)
        return ballots

    def finish(self, identifier, checkpoint, purpose, now, *, candidate=False):
        directory, request = self.request(identifier, now)
        require(request["checkpoint"] == checkpoint and request["purpose"] == purpose,
                "Wrong checkpoint or destination")
        chain = self.point(checkpoint)["chain"]
        ballots = self.ballots(directory, chain)
        if len(ballots) < self.policy["threshold"]:
            return dict(status="awaiting-approval", request=identifier, checkpoint=checkpoint,
                        purpose=purpose, received=len(ballots), required=self.policy["threshold"])
        if purpose == "expire":
            return self.expire(directory, request, chain, ballots, now)
        state = {t: [] for t in db.TABLES}
        for index, (parent, package) in enumerate(self.packages(chain)):
            doc = json.loads(self.crypt("v2-open", parent, package, self.policy[purpose], request,
                                        [v[index] for v in ballots]))
            require(doc["profile"] == db.PROFILE, "Unknown database profile")
            state = db.replay(state, doc["changes"])
        exercise = purpose == "exercise"
        witnesses = self.snapshot(checkpoint) if exercise else self.witnesses
        age = self.cfg["max_age"] + (86400 if exercise else 0)
        streams, receipts = db.attest(self.device, witnesses, state, doc["witnesses"], age, self.writer)
        require(receipts == doc["witnesses"], "Need exact independently retained evidence")
        # Consume before any database mutation. A failed operation requires fresh approval.
        persist(directory/"consumed", encode(dict(time=now, checkpoint=checkpoint)))
        db.restore(self.execute, state, streams, exercise=exercise)
        if candidate:
            receipt = self.crypt("v2-receipt", checkpoint, encode(catalog(state, receipts)),
                                 self.policy["exercise"], request)
            persist(directory/"receipt.enc", receipt)
        result = dict(status="exercised" if exercise else "restored-offline", time=now,
                      request=identifier, checkpoint=checkpoint, approvals=len(ballots))
        persist(directory/"result.json", encode(result))
        return result

    def dispatch(self, action, *, latest=None, request=None, person=None, purpose=None, retire=None,
                 compromised=None, candidate=None, now=None):
        now = int(time.time()) if now is None else now
        # The protected control directory is separate from the backup store.
        with (self.register/"lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if action == "init":
                require(not self.head.exists() and not any(self.store.glob("*.enc")),
                        "Initialize only an empty store and register")
                return self.capture({"chain": []}, now, first=True)
            head = json.loads(read(self.head))
            key = head["chain"][-1]
            require(head == self.point(key) and head["time"] <= now, "Invalid register or clock rollback")
            monitor = action == "health"
            if monitor:
                action = "status"
            lifecycle = self.lifecycle(action, head, now, latest, request, person, compromised, candidate)
            if action != "status" and lifecycle is not None:
                return lifecycle
            if action == "capture":
                return self.capture(head, now)
            if action in ("expire-request","expire") or (action=="approve" and purpose=="expire"):
                require(key==latest and retire, "Supply the active and retiring checkpoint digests")
                point=self.eligible(retire,head,now)
                if action=="expire-request":
                    return self.start("expire",point,now)
                require(request, "Specify expiration request")
                if action=="expire":
                    return self.finish(request,retire,"expire",now)
                return self.approve(request,retire,"expire",person,now)
            if action == "approve":
                require(latest and person and request and purpose, "Confirm request, person, purpose and checkpoint")
                require(purpose in ("exercise", "restore"), "Use dedicated rotation workflow")
                require(purpose != "restore" or latest == key, "Stale recovery request")
                return self.approve(request, latest, purpose, person, now)
            if action in ("request", "restore", "verify"):
                require(latest == key, "Compare with independent current checkpoint")
                if action == "request":
                    return self.start("restore", head, now)
                if action == "verify":
                    for _ in self.packages(head["chain"]):
                        pass
                    return dict(status="verified", checkpoint=key)
                require(request, "Specify approved recovery request")
                return self.finish(request, key, "restore", now)

            state = self.register/"exercise.json"
            last = json.loads(read(state)) if state.exists() else {}
            if last.get("binding", self.binding) != self.binding:
                last = {}
            require(last.get("time", 0) <= now, "Exercise clock rollback")
            due = "time" not in last or now >= last["time"] + self.cfg["exercise_seconds"]
            if action == "status":
                status = dict(**lifecycle, checkpoint=key, backup_age=now-head["time"],
                            backup_due=now >= head["time"] + self.cfg["backup_seconds"],
                            exercise_due=due, last_exercise=last.get("time"), pending=last.get("pending"))
                return health.report(self, head, now, latest, status) if monitor else status
            require(action == "exercise", "Unknown operation")
            if not due:
                return dict(status="not-due", checkpoint=key)
            pending = last.get("pending")
            if not pending or pending["expires"] <= now or (self.register/str(UUID(pending["id"]))/"consumed").exists():
                pending = self.start("exercise", head, now)
                last["binding"] = self.binding
                last["pending"] = pending
                replace(state, last)
            result = self.finish(pending["id"], pending["checkpoint"], "exercise", now)
            if result["status"] == "exercised":
                replace(state, dict(result, binding=self.binding))
            return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["contact", "init", "capture", "status", "health", "verify", "exercise",
                                           "request", "approve", "restore", "expire-request", "expire", *Lifecycle.actions])
    parser.add_argument("--config", type=Path)
    parser.add_argument("--device", required=True, type=Path)
    parser.add_argument("--vault", type=Path)
    parser.add_argument("--label")
    parser.add_argument("--pin")
    parser.add_argument("--latest")
    parser.add_argument("--feed", type=Path)
    parser.add_argument("--retire")
    parser.add_argument("--candidate")
    parser.add_argument("--request")
    parser.add_argument("--person")
    parser.add_argument("--purpose", choices=["exercise", "restore", "expire"])
    args = parser.parse_args()
    require(not args.feed or (args.action=="health" and args.latest), "Feed requires health and --latest")
    if args.action == "contact":
        require(args.vault and args.label and args.pin, "Supply vault, label and device pin")
        return contact(args.device, args.vault, args.label, args.pin, read_secret())
    if args.action == "health":
        try:
            require(args.config, "Supply protected local policy")
            report = Manager(json.loads(read(args.config)), args.device).dispatch("health", latest=args.latest)
            if args.feed:
                health.publish(args.feed, report)
            return report
        except (db.Rejected, OSError, ValueError, IndexError, KeyError, TypeError, db.sp.SubprocessError):
            return dict(profile=health.PROFILE, status="unknown", critical=[], warnings=[],
                        unknown=["monitor-unavailable"])
    require(args.config, "Supply protected local policy")
    manager = Manager(json.loads(read(args.config)), args.device, args.vault, args.label)
    return manager.dispatch(args.action, latest=args.latest, request=args.request,
                            person=args.person, purpose=args.purpose, retire=args.retire, compromised=args.pin, candidate=args.candidate)


if __name__ == "__main__":
    try:
        result = main()
        print(json.dumps(result))
        if result.get("profile") == health.PROFILE:
            sys.exit(health.EXIT[result["status"]])
    except db.Rejected as error:
        sys.exit(str(error))
    except (OSError, ValueError, IndexError, KeyError, TypeError, db.sp.SubprocessError, EOFError):
        sys.exit("Managed recovery failed. Check protected state, schedule, vault and database access.")
