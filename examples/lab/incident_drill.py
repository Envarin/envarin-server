"""Real, independent synthetic responder vaults and two local notification inboxes."""
import json
from pathlib import Path
import secrets
import subprocess as sp
import sys
import tempfile
import time
from uuid import uuid4

import membership
sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"recovery"))
import health


def check(ok):
    if not ok:
        raise RuntimeError("Incident drill failed")


def exercise(binary, agent, project_feed=None, owner=None):
    with tempfile.TemporaryDirectory() as temp:
        home = Path(temp)
        for folder in ("primary", "escalation", "journal"):
            (home/folder).mkdir(mode=0o700)
        pins, passwords = {}, {}
        for role in ("monitor", "alice", "bob"):
            passwords[role] = secrets.token_urlsafe(24)
            vault = home/role
            membership.vault(binary, str(vault), secrets.token_urlsafe(24), passwords[role])
            info = sp.run([binary, "vault", "member", "check", vault, "laptop"],
                          input=passwords[role]+'\n{"op":"info"}\n', text=True, stdout=sp.PIPE, check=True)
            pins[role] = json.loads(info.stdout)["ok"]["devices"][0]["fingerprint"]
        deployment = str(uuid4())
        feed = home/"health.json"
        policy = dict(journal=str(home/"journal"), checkpoint=str(home/"anchor"), feed=str(feed),
                      source=dict(deployment=deployment), monitor=pins["monitor"],
                      responders=[dict(person=str(uuid4()), pin=pins[r]) for r in ("alice","bob")], max_age_seconds=300,
                      ack_seconds=1, remedy_seconds=120,
                      thresholds=dict(warning=1, unknown=1),
                      primary=dict(directory=str(home/"primary")), escalation=dict(directory=str(home/"escalation")))
        if project_feed:
            raw = project_feed.read_bytes()
            check(all(marker not in raw for marker in (b"LAB_QUEUE", b"sampleBase", b'"bindings"', b'"pin"')))
            feed.write_bytes(raw)
            body = json.loads(raw)["body"]
            policy["source"] = dict(project=body["project"], environment=body["environment"], owner=owner)
        config = home/"policy.json"
        config.write_text(json.dumps(policy))

        def run(action, *args, role=None, expected=0, vault=None, evidence=None):
            cmd = [agent, "incident-"+action, config, *args]
            if role:
                if role != "monitor":
                    cmd.append(pins[role])
                cmd.extend([home/(vault or role), "laptop"])
                if evidence:
                    cmd.append(evidence)
            result = sp.run(cmd, input=passwords.get(vault or role, "")+"\n", text=True, stdout=sp.PIPE,
                            stderr=sp.PIPE, timeout=30, env={"ENVARIN_POC_DEVICE": str(binary.resolve())})
            if result.returncode != expected:
                raise RuntimeError(f"Unexpected {action} exit {result.returncode}")
            return json.loads(result.stdout) if result.stdout else None

        def observe(critical):
            health.publish(feed, dict(deployment=deployment, observed_at=int(time.time()),
                           status="critical" if critical else "ok", critical=critical,
                           warnings=[], unknown=[], private_marker="PRIVATE_FIXTURE"))

        first = run("init", role="monitor")["checkpoint"]
        if not project_feed:
            observe(["quorum-unavailable"])
        result = run("once", role="monitor")
        check(result["active"] and not result["monitor_gap"] and not result["pending"])
        if project_feed:
            modified = json.loads(feed.read_bytes())
            modified["body"]["observed_at"] -= 1
            feed.write_text(json.dumps(modified))
            check(run("once", role="monitor", expected=2)["monitor_gap"])
            run("verify", first)
            print("PASS  Signed environment feed, redacted notification and invalid observation detection")
            return
        identifier = run("list")["incidents"][0]["incident"]
        time.sleep(1.05)
        run("once", role="monitor")
        run("once", role="monitor")
        check(len(list((home/"escalation").iterdir())) == 1 and len(list((home/"primary").iterdir())) == 1)
        run("ack", identifier, role="alice", vault="bob", expected=1)
        run("ack", identifier, role="alice")
        run("ack", identifier, role="bob", expected=1)
        ticket = str(uuid4())
        run("remediate", identifier, role="bob", evidence=ticket, expected=1)
        run("remediate", identifier, role="alice", evidence=ticket)
        run("resolve", identifier, role="bob", expected=1)
        time.sleep(1.05)
        observe([])
        run("once", role="monitor")
        run("resolve", identifier, role="alice", expected=1)
        run("resolve", identifier, role="bob")
        check(run("once", role="monitor")["active"] == 0)
        history = run("history", first)["history"]
        check([e["event"] for e in history] == ["opened","escalate-ack","acknowledged","remediated","resolved"])
        for inbox in ("primary", "escalation"):
            for message in (home/inbox).iterdir():
                check(not any(x in message.read_text() for x in [ticket, deployment, "PRIVATE_FIXTURE", *pins.values()]))
        latest = sorted((home/"journal").glob("*.event"))[-1]
        saved = latest.read_bytes()
        latest.rename(home/"omitted")
        run("verify", expected=1)
        altered = json.loads(saved)
        altered["body"]["time"] += 1
        latest.write_text(json.dumps(altered))
        run("verify", expected=1)
        latest.write_bytes(saved)
        run("verify", first)
        print("PASS  Escalation, signed actions, independent closure, redaction, tampering and rollback detection")


if __name__ == "__main__":
    release = Path(sys.argv[1]).resolve()/"target/release"
    exercise(release/"envarin-device", release/"envarin-agent")
