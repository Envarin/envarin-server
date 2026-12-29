"""Read-only, customer-side monitoring under the managed register lock."""
import json
from uuid import UUID

from lifecycle import contacts, pin
from recover import Rejected, read, require

PROFILE = "envarin.poc/backup-health-v1"
EXIT = {"ok": 0, "warning": 1, "critical": 2, "unknown": 3}


def verified(manager, chain, alerts, failure):
    count = 0
    try:
        for _ in manager.packages(chain):
            count += 1
        require(count == len(chain) and count, "Incomplete chain")
    except (Rejected, OSError):
        alerts.add(failure)
    return count


def report(manager, head, now, latest, status):
    options = manager.cfg.get("health", {})
    require(isinstance(options, dict) and options.keys() <= {"warning_seconds", "deprecated_suites"},
            "Invalid health policy")
    window = options.get("warning_seconds", 604800)
    deprecated = options.get("deprecated_suites", [])
    require(type(window) is int and 0 <= window < 2**31 and isinstance(deprecated, list)
            and all(s in ("aes256", "chacha20") for s in deprecated), "Invalid health policy")

    critical, warnings, unknown = set(), set(), set()
    anchor = status["checkpoint"]
    if latest is None:
        unknown.add("independent-checkpoint-missing")
    elif latest != anchor:
        critical.add("checkpoint-mismatch")
    active = verified(manager, head["chain"], critical, "active-chain-unverified")
    if status["backup_due"]:
        warnings.add("capture-due")
    if status["exercise_due"]:
        warnings.add("exercise-due")
    if status["suite"] in deprecated:
        warnings.add("deprecated-recipient-suite")
    if status["rotation_due"]:
        critical.add("rotation-overdue")
    elif status["rotation_at"] is None:
        unknown.add("rotation-unscheduled")
    elif status["rotation_at"] <= now + window:
        warnings.add("rotation-upcoming")
    if status["quorum_deficit"]:
        critical.add("quorum-unavailable")
    elif status["eligible_custodians"] == status["threshold"]:
        warnings.add("no-spare-custodian")
    if status["compromised"]:
        critical.add("compromise-hold")

    flagged = {event["pin"] for event in status["compromised"]}
    keys = []
    for role, device in zip(["writer", "restore", "exercise"] + ["custodian"]*len(manager.policy["admins"]),
                            contacts(manager.policy), strict=True):
        fingerprint = pin(device)
        start = head.get("observed", {}).get(fingerprint)
        if start is None:
            unknown.add("first-observation-unavailable")
        else:
            require(type(start) is int and 0 <= start <= now, "Invalid observation time")
        keys.append(dict(role=role, pin=fingerprint, compromised=fingerprint in flagged,
                         observed_age_seconds=None if start is None else now-start))

    # Never infer approval or successful restoration from the presence of votes.
    migration = dict(phase="idle", active_packages=len(head["chain"]), verified_packages=active)
    request = status["rotation"]
    if request:
        warnings.add("rotation-pending")
        folder = manager.register/str(UUID(request))
        ticket = json.loads(read(folder/"request.json"))
        require(ticket["id"] == request and ticket["purpose"] == "rotate" and
                ticket["checkpoint"] == anchor and ticket["expires"] == status["expires"],
                "Unexpected rotation evidence")
        migration.update(phase="awaiting-stage", expires=status["expires"])
        if now >= status["expires"]:
            critical.add("rotation-request-expired")
        proposed = manager.cfg.get("successor")
        if not proposed or ticket["successor"] != proposed:
            critical.add("successor-policy-mismatch")
        else:
            manager.crypt("v2-transition", anchor, b"", request=ticket)
            migration.update(target_epoch=proposed["epoch"], target_suite=proposed["suite"],
                             target_threshold=proposed["threshold"])
            if proposed["suite"] in deprecated:
                warnings.add("deprecated-target-suite")
            target = status["candidate"]
            if target:
                candidate = type(manager)(dict(manager.cfg, policy=proposed), manager.device)
                chain = candidate.point(target)["chain"]
                count = verified(candidate, chain, critical, "candidate-chain-unverified")
                if len(chain) != len(head["chain"]):
                    critical.add("candidate-size-mismatch")
                migration.update(phase="staged", staged_packages=len(chain), verified_staged=count)
                trial = manager.register/str(UUID(status["proof"]))
                if (trial/"result.json").exists():
                    result = json.loads(read(trial/"result.json"))
                    require(result["request"] == status["proof"] and result["status"] == "exercised"
                            and result["checkpoint"] == target and result["time"] <= now,
                            "Unexpected exercise evidence")
                    migration["phase"] = "exercise-recorded"
                elif (trial/"consumed").exists():
                    critical.add("exercise-incomplete")

    level = "critical" if critical else "warning" if warnings else "unknown" if unknown else "ok"
    return dict(profile=PROFILE, deployment=manager.deployment, observed_at=now,
                status=level, critical=sorted(critical), warnings=sorted(warnings), unknown=sorted(unknown),
                checkpoint=anchor, checkpoint_confirmed=latest == anchor,
                epoch=status["epoch"], epoch_age_seconds=now-head["key_start"] if "key_start" in head else None,
                suite=status["suite"], rotation_at=status["rotation_at"], keys=keys, migration=migration,
                capture_age_seconds=status["backup_age"], last_exercise=status["last_exercise"],
                quorum=dict(required=status["threshold"], eligible=status["eligible_custodians"],
                            deficit=status["quorum_deficit"], availability="policy-only"))


def publish(path, report):
    """Emit only fixed finding codes and the deployment scope for the Agent."""
    from lifecycle import replace
    require("deployment" in report and "observed_at" in report, "Unavailable observation")
    body = {key: report[key] for key in ("deployment", "observed_at", "status", "critical", "warnings", "unknown")}
    body["profile"] = "envarin.poc/backup-observation-v1"
    if path.exists():
        previous = json.loads(read(path, 8192))
        require(previous["profile"] == body["profile"] and previous["deployment"] == body["deployment"]
                and previous["observed_at"] < body["observed_at"], "Feed scope or clock mismatch")
    replace(path, body)
