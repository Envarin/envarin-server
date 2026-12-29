"""Managed key transitions. All entry points run under the register lock."""
import base64
import hashlib
import json
import os
import tempfile

from recover import digest, encode, persist, read, require


def pin(contact):
    # Rust serializes the public key in declaration order.
    signing = contact["signing"]
    data = [{"ed25519": signing["ed25519"], "ml_dsa_65": signing["ml_dsa_65"]}, contact["encryption"]]
    return base64.b64encode(hashlib.sha256(encode(data)).digest()).decode()


def replace(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        handle.write(encode(value))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(handle.name, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def observed(policy, now, previous=None):
    """First observation in this register, never a claim about key generation."""
    previous = previous or {}
    return {pin(c): previous.get(pin(c), now) for c in contacts(policy)}


def contacts(policy):
    return [policy[k] for k in ("writer", "restore", "exercise")] + [a["device"] for a in policy["admins"]]


def components(devices):
    return {digest(key.encode()) for c in devices for key in
            (c["signing"]["ed25519"], c["signing"]["ml_dsa_65"], c["encryption"])}


class Lifecycle:
    actions = ("rotate", "compromise", "rotate-approve", "stage", "prove-approve", "prove", "activate")

    def lifecycle(self, action, head, now, latest, request, person, compromised, expected_candidate):
        key = head["chain"][-1]
        path = self.register/key/"rotation.json"
        state = json.loads(read(path)) if path.exists() else {}
        require(now >= max(head.get("key_start", 0), state.get("time", 0)), "Rotation clock rollback")
        banned = set(state.get("blocked", []))
        started = head.get("key_start", head["time"])
        deadline = started + self.interval if self.interval is not None else None
        due = deadline is not None and now >= deadline
        healthy = [a for a in self.policy["admins"] if not components([a["device"]]) & banned]
        pending = state.get("request")
        if action == "status":
            return dict(epoch=self.policy.get("epoch", 0), suite=self.policy.get("suite", "aes256"),
                        key_start=started, rotation_at=deadline, rotation_due=due,
                        eligible_custodians=len(healthy), threshold=self.policy["threshold"],
                        quorum_deficit=max(0, self.policy["threshold"] - len(healthy)),
                        compromised=state.get("incidents", []), rotation=pending,
                        expires=state.get("expires"), candidate=state.get("candidate"), proof=state.get("proof"))
        if action == "compromise":
            require(key == latest and compromised, "Confirm current checkpoint and affected device pin")
            devices = contacts(self.policy)
            proposals = [pending] + [e["cancelled"] for e in state.get("incidents", [])]
            for identifier in proposals:
                if identifier and not any(pin(c) == compromised for c in devices):
                    proposal = json.loads(read(self.register/identifier/"request.json"))
                    devices.extend(contacts(proposal["successor"]))
            affected = [c for c in devices if pin(c) == compromised]
            require(affected, "Unknown device")
            incidents = state.get("incidents", []) + [dict(pin=compromised, time=now, cancelled=pending)]
            replace(path, dict(time=now, incidents=incidents, blocked=sorted(banned | components(affected))))
            return dict(status="suspended", checkpoint=key)
        scheduled = action == "capture" and due and not banned
        if action not in self.actions and not scheduled:
            require(not banned, "Compromise hold. Replace affected keys before resuming")
            # A routine transition freezes the source chain, but leaves the
            # active quorum available for disaster recovery until cutover.
            require(not pending or action != "capture", "Complete the pending key rotation")
            return None

        require(scheduled or latest == key, "Confirm active checkpoint independently")
        proposed = self.cfg.get("successor")
        require(proposed, "Supply the independently verified successor policy")
        retired = set(head.get("retired", []))
        require(not components(contacts(proposed)) & (banned | retired), "Retired or compromised key")
        candidate = type(self)(dict(self.cfg, policy=proposed), self.device, self.vault,
                               self.label, self.secret, self.execute)
        if scheduled or action == "rotate":
            # A deliberate restart must name the superseded request. A new
            # incident always cancels the proposal and all associated votes.
            require(not request or (not scheduled and request == pending), "Unexpected rotation ID")
            if not pending or state["expires"] <= now or request:
                ticket = self.start("rotate", head, now, successor=proposed)
                replace(path, dict(time=now, incidents=state.get("incidents", []), blocked=sorted(banned),
                                   request=ticket["id"], expires=ticket["expires"]))
                return dict(status="rotation-pending", checkpoint=key, request=ticket["id"])
            request = pending

        require(pending and pending == request, "Confirm current rotation ID")
        directory, ticket = self.request(pending, now)
        require(ticket["purpose"] == "rotate" and ticket["checkpoint"] == key
                and ticket["successor"] == proposed, "Unexpected successor or checkpoint")
        if scheduled or action == "rotate":
            return dict(status="rotation-pending", checkpoint=key, request=pending,
                        candidate=state.get("candidate"), proof=state.get("proof"))
        if action in ("rotate-approve", "stage"):
            require("candidate" not in state, "Already staged")
            if action == "rotate-approve":
                require(any(a["person"] == person for a in healthy), "Unknown or suspended custodian")
                return self.approve(pending, key, "rotate", person, now)
            ballots = self.ballots(directory, head["chain"])
            require(len(ballots) >= self.policy["threshold"] and
                    all(self.policy["admins"][v[0]["slot"]] in healthy for v in ballots),
                    "Require a healthy quorum")
            point = self.stage(head, candidate, ticket, ballots)
            proof = candidate.start("exercise", point, now)
            state.update(candidate=point["chain"][-1], proof=proof["id"], time=now)
            replace(path, state)
            return dict(status="staged", checkpoint=state["candidate"], proof=proof["id"])

        target = state.get("candidate")
        require(target and expected_candidate == target, "Confirm staged checkpoint independently")
        point = candidate.point(target)
        proof = state["proof"]
        if action == "prove-approve":
            return candidate.approve(proof, target, "exercise", person, now)
        if action == "prove":
            return candidate.finish(proof, target, "exercise", now, candidate=True)

        require(action == "activate", "Unknown operation")
        trial = self.register/proof
        result = json.loads(read(trial/"result.json"))
        exercise = json.loads(read(trial/"request.json"))
        require(result["status"] == "exercised" and result["checkpoint"] == target
                and result["request"] == exercise["id"] == proof and result["time"] <= now,
                "Require a successful candidate exercise")
        for _ in candidate.packages(point["chain"]):
            pass
        metadata = candidate.crypt("v2-catalog", target, read(trial/"receipt.enc"), request=exercise)
        removed = components(contacts(self.policy)) - components(contacts(proposed))
        point.update(observed=observed(proposed, now, head.get("observed")),
                     catalog=digest(metadata), key_start=now, retired=sorted(retired | banned | removed),
                     predecessor=key, rotation=pending)
        # All staging artifacts are immutable or retryable until this single
        # head switch. Keep the original chain and its retention evidence.
        folder = self.register/target
        if (folder/"catalog.enc").exists():
            stored = read(folder/"catalog.enc")
            require(candidate.crypt("open", target, stored) == candidate.crypt("open", target, metadata),
                    "Catalog changed during interrupted activation")
            point["catalog"] = digest(stored)
        else:
            persist(folder/"catalog.enc", metadata)
        replace(folder/"point.json", point)
        replace(self.head, point)
        return dict(status="activated", checkpoint=target, epoch=proposed["epoch"])

    def stage(self, head, candidate, ticket, ballots):
        chain = []
        for i, (parent, package) in enumerate(self.packages(head["chain"])):
            previous = head["chain"][i]
            old = self.point(previous)
            link = chain[-1] if chain else "initial"
            sealed = self.crypt("v2-migrate", parent, package, candidate.policy["writer"],
                                ticket, [v[i] for v in ballots], new_parent=link)
            candidate.crypt("v2-verify", link, sealed)
            key = digest(sealed)
            persist(self.store/(key+".enc"), sealed)
            folder = self.register/key
            folder.mkdir(mode=0o700)
            for _, archive in self.snapshot(previous).values():
                persist(folder/archive.name, read(archive, 64*1024*1024))
            chain.append(key)
            point = dict(binding=candidate.binding, chain=chain, time=old["time"],
                         retain_until=old["retain_until"])
            persist(folder/"point.json", encode(point))
        return point
