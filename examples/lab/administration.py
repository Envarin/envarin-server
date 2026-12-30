"""Provision a temporary three-account test entirely through public client operations."""
import json
import os
from pathlib import Path
import select
import secrets
import subprocess as sp
import tempfile
import sys
from uuid import UUID

import membership
import recovery_drill
import incident_drill

HERE = Path(__file__).resolve().parent
ROLES = ("owner", "partner", "member")


def workspace(client, issuer, api, passwords):
    print("Private lab terminal only. Keep the temporary credentials out of logs.")
    print("In each client terminal, from", client)
    print("./scripts/connect.sh", issuer, api)
    for role in ROLES:
        print("lab-" + role, passwords["LAB_" + role.upper() + "_PASSWORD"])
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "lab-deployer.secret"
        with path.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(passwords["LAB_DEPLOYER_SECRET"] + "\n")
        print("Temporary lab-deployer client secret file:", path)
        path = Path(temporary) / "lab-schema.secret"
        with path.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(passwords["LAB_SCHEMA_SECRET"] + "\n")
        print("Temporary lab-schema client secret file:", path)
        path = Path(temporary) / "lab-agent.secret"
        with path.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(passwords["LAB_AGENT_SECRET"] + "\n")
        print("Temporary lab-agent client secret file:", path)
        path = Path(temporary) / "lab-witness.secret"
        with path.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(passwords["LAB_WITNESS_SECRET"] + "\n")
        print("Temporary lab-witness client secret file:", path)
        input("Press Return here to destroy the disposable lab. ")


def test(client, issuer, api, passwords, restart, sql, lease=None):
    binary = client / "target/release/envarin-device"
    with tempfile.TemporaryDirectory() as temp:
        agent = Path(temp) / "envarin-agent"
        sp.run(["dart", "pub", "get", "--enforce-lockfile"], cwd=client / "apps/agent", check=True)
        sp.run(["dart", "compile", "exe", "apps/agent/bin/envarin_agent.dart", "-o", agent], cwd=client, check=True)
        if lease and lease.protected_device:
            sys.path.insert(0, str(client / "integrations/protection"))
            from machine_fixture import profile
            path, directory = profile(Path(temp), issuer, api, "lab-leased")
            lease.settings.update(protection=str(path), directory=str(directory))
            if lease.attested_device:
                import trust_lab
                trust_lab.prepare(lease, client, Path(temp), issuer, api)
        identities = {}
        for role in (*ROLES, "personal", "workload", "pipeline", "agent", "witness"):
            root, unlock = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
            directory = str(Path(temp) / role)
            membership.vault(binary, directory, root, unlock)
            identities[role] = dict(directory=directory, root=root, unlock=unlock)
            if role == "member":
                second = secrets.token_urlsafe(24)
                cmd = [binary, "vault", "member", "add", directory, "second"]
                result = sp.run(cmd, input=root+"\n"+second+'\n{"op":"info"}\n',
                                text=True, stdout=sp.PIPE, check=True, timeout=15)
                if "ok" not in json.loads(result.stdout):
                    raise RuntimeError("Unable to register second test device")
                identities[role]["second"] = second
        cmd = ["dart", f"--packages={client}/apps/cli/.dart_tool/package_config.json", HERE / "administration.dart"]
        with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, text=True,
                      env={**os.environ, "ENVARIN_POC_DEVICE": str(binary)}) as peer:
            try:
                peer.stdin.write(json.dumps(dict(issuer=issuer, api=api, identities=identities, lease=lease.settings if lease else None,
                    python=sys.executable, authority=str(client / "integrations/rotation"),
                    rotation_adapter=str(HERE / "rotation_adapter.py"),
                    managed_adapter=str(HERE / "managed_adapter.py"),
                    gate=str(client / "integrations/github-actions/gate.py"),
                    agent=str(agent), witness_secret=passwords["LAB_WITNESS_SECRET"], agent_secret=passwords["LAB_AGENT_SECRET"],
                    schema=passwords["LAB_SCHEMA_SECRET"], deployer=passwords["LAB_DEPLOYER_SECRET"], publisher=passwords["LAB_PUBLISHER_SECRET"],
                    cli=str(client / "apps/cli/bin/envarin.dart"))) + "\n")
                peer.stdin.flush()
                while True:
                    if not select.select([peer.stdout], [], [], 240 if lease and lease.attested_device else 100)[0]:
                        raise RuntimeError("Administration scenario timed out")
                    message = peer.stdout.readline().strip()
                    if message in ("alter-audit", "restore-audit"):
                        # Simulate operator edits only inside the disposable integration database.
                        old, new = "create-project", "altered-project"
                        if message == "restore-audit":
                            old, new = new, old
                        changed = sql(f"UPDATE administration_event SET action='{new}' WHERE action='{old}' RETURNING sequence")
                        if not changed:
                            raise RuntimeError("No project audit fixture")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message in ("alter-threshold", "restore-threshold"):
                        if message == "alter-threshold":
                            policy_id = int(sql("SELECT min(version) FROM change_policy WHERE approvals=1 AND internal_min=0"))
                        count = 2 if message == "alter-threshold" else 1
                        sql(f"UPDATE change_policy SET approvals={count} WHERE version={policy_id}")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message.startswith("recovery-base "):
                        _, project, pin, reader = message.split()
                        recovery = recovery_drill.Drill(binary, temp, sql, project, pin, reader)
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "recovery-restore":
                        recovery.complete()
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message.startswith("age-events "):
                        _, env, other = message.split()
                        # New synthetic events, never rewrite an observed timestamp.
                        sql(f"""INSERT INTO administration_event(happened_at,issuer,subject,action,resource_id)
                            SELECT clock_timestamp()-interval '10 days','fixture','aged','seed',id
                            FROM project_environment CROSS JOIN generate_series(1,2)
                            WHERE id IN ('{UUID(env)}','{UUID(other)}')""")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message in ("alter-expiring", "restore-expiring"):
                        if message == "alter-expiring":
                            sql("UPDATE administration_event SET subject='changed' WHERE subject='aged'")
                        else:
                            if sql("SELECT count(*) FROM administration_event WHERE subject='changed'") != "4" or \
                                    sql("SELECT count(*) FROM audit_control WHERE fields[6]='expire'") != "0":
                                raise RuntimeError("Manifest mismatch left partial changes")
                            sql("UPDATE administration_event SET subject='aged' WHERE subject='changed'")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message in ("alter-expiration", "restore-expiration"):
                        delta = 1 if message == "alter-expiration" else -1
                        sql(f"UPDATE audit_index SET original_time=original_time+({delta}) WHERE expired_by IS NOT NULL")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "check-expiration":
                        if sql("SELECT count(*) FROM administration_event WHERE subject='aged'") != "2" or \
                                sql("SELECT count(*) FROM audit_index WHERE source_id IS NULL") != "2":
                            raise RuntimeError("Incorrect source expiration")
                        print("PASS  Signed retention, overlapping holds, authorized expiration and environment isolation")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "check-rotation":
                        if sql("""SELECT count(*) FROM secret_rotation WHERE packet->'context'->>7='verified'""") != "1" or \
                                sql("SELECT count(*) FROM secret_rotation WHERE packet::text LIKE '%ROTATION_FIXTURE%'") != "0":
                            raise RuntimeError("Unexpected rotation history")
                        print("PASS  External key overlap, live consumers, quorum, signed rollout checks, lost ACK and revocation verification")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "check-agent-rotation":
                        # A waiting or expedited assignment can checkpoint the same
                        # verified generation more than once. Count distinct Agent cycles.
                        cycles = sql("""SELECT count(DISTINCT r.packet->'context'->>8)
                            FROM secret_rotation r
                            WHERE r.packet->'context'->>7='verified'
                              AND EXISTS (SELECT 1 FROM agent_job j WHERE j.id=r.binding
                                          AND j.packet->'context'->>13='rotate')""")
                        if cycles != "2":
                            raise RuntimeError(f"Expected scheduled and emergency cycles, saw {cycles}")
                        if sql("SELECT count(*) FROM secret_rotation WHERE packet::text LIKE '%MANAGED_FIXTURE%'") != "0":
                            raise RuntimeError("Unexpected plaintext in rotation journal")
                        print("PASS  Governed Agent rotation, overdue schedule, lost reply, two managed instances, incident replay and withdrawal")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "check-silence" and lease and lease.attested_device:
                        sql("""BEGIN;
                            DO $$ BEGIN
                                IF NOT EXISTS (SELECT FROM schema_pipeline g WHERE g.authority IS NOT NULL
                                    AND g.revoked_at IS NULL AND pipeline_allowed(g)) THEN
                                    RAISE EXCEPTION 'Missing live delegated grant'; END IF;
                                UPDATE trust_seen SET observed_at=clock_timestamp()-interval '10 days'
                                    WHERE policy IN (SELECT id FROM trust_current WHERE kind='agent');
                                IF EXISTS (SELECT FROM agent_job j JOIN trust_current t
                                    ON t.environment_id=j.environment_id AND t.kind='agent' WHERE job_allowed(j))
                                    OR EXISTS (SELECT FROM schema_pipeline g WHERE g.authority IS NOT NULL
                                    AND g.revoked_at IS NULL AND pipeline_allowed(g)) THEN
                                    RAISE EXCEPTION 'Stale Agent authority'; END IF;
                            END $$;
                            ROLLBACK;""")
                        print("PASS  Silent Agent loses cached authority and delegated CI grants before sweep")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message.startswith("bind-ci ") and lease and lease.attested_device:
                        peer.stdin.write(lease.bind_ci(message.split()[1])+"\n")
                        peer.stdin.flush()
                    elif message.startswith("fleet-policy ") and lease and lease.attested_device:
                        lease.fleet_policy(*message.split()[1:])
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message.startswith("fleet-permit ") and lease and lease.attested_device:
                        lease.fleet_permit(int(message.split()[1]))
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message in ("install-ci","advance-ci") and lease and lease.attested_device:
                        if message == "install-ci":
                            lease.install_ci()
                        else:
                            lease.advance_ci()
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "change-pcr" and lease and lease.attested_device:
                        lease.drift()
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "check-trust" and lease and lease.attested_device:
                        if sql("SELECT string_agg(state,',' ORDER BY ordinal) FROM workload_trust")!="active,suspended,active":
                            raise RuntimeError("Unexpected trust history")
                        print("PASS  TPM quotes, missing, replayed and misbound ticket denial, PCR drift, suspension and replacement")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "check-lease" and lease:
                        if lease.db.execute("SELECT count(*) FROM pg_roles WHERE rolname LIKE 'v-%'").fetchone()[0]:
                            raise RuntimeError("Unrevoked workload role")
                        if lease.protected_device:
                            print("PASS  Protected device provisioning, stable identity and empty workload stdin")
                        print("PASS  Projected login, signed release, Vault credential renewal, role removal and encrypted report")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "check-retirements":
                        # Check terminal effects after reinstatement, including a
                        # replay with a new grant UUID but an old encapsulation.
                        sql("""BEGIN;
                            DO $$
                            DECLARE g config_grant%ROWTYPE; inv uuid:=gen_random_uuid();
                            BEGIN
                                SELECT c.* INTO STRICT g FROM config_grant c JOIN project_invite i
                                    ON i.id=c.invitation JOIN access_review a ON a.environment_id=i.environment_id
                                    WHERE a.action='automatic' AND a.target=i.organization_id::text
                                    AND a.snapshot @> jsonb_build_object('bindings',jsonb_build_array(
                                        jsonb_build_object('kind','grant','id',c.id))) LIMIT 1;
                                IF g.revoked_at IS NULL OR EXISTS (SELECT FROM project_invite
                                    WHERE id=g.invitation AND (state<>'revoked' OR provision IS NOT NULL))
                                    OR EXISTS (SELECT FROM change_reviewer WHERE invitation=g.invitation
                                        AND removed_at IS NULL)
                                THEN RAISE EXCEPTION 'Missing retirement'; END IF;
                                INSERT INTO project_invite(id,environment_id,issuer,subject,organization_id,state)
                                    SELECT inv,environment_id,issuer,subject,organization_id,'active'
                                    FROM project_invite WHERE id=g.invitation;
                                IF NOT FOUND THEN RAISE EXCEPTION 'Reinstatement failed'; END IF;
                                INSERT INTO config_grant(id,set_id,revision,invitation,rights,packet)
                                    VALUES(gen_random_uuid(),g.set_id,g.revision,inv,g.rights,g.packet);
                                IF FOUND THEN RAISE EXCEPTION 'Envelope reused'; END IF;
                                INSERT INTO config_grant(id,set_id,revision,invitation,rights,packet)
                                    VALUES(gen_random_uuid(),g.set_id,g.revision,inv,g.rights,
                                        jsonb_set(g.packet,'{envelope,encapsulation}',to_jsonb('fresh'::text)));
                                IF NOT FOUND THEN RAISE EXCEPTION 'Fresh envelope blocked'; END IF;
                            END $$;
                            ROLLBACK;""")
                        print("PASS  Retired provision, shares and reviewer authority, blocked envelope reuse")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "check-pipeline":
                        if lease and lease.attested_device:
                            if sql("SELECT count(*) FROM trust_current WHERE evidence->>'reason'='silence'") != "1":
                                raise RuntimeError("The silent device remained trusted")
                            if sql("SELECT count(*) FROM trust_seen t JOIN trust_current c ON c.id=t.policy WHERE c.kind<>'workload'") != "3":
                                raise RuntimeError("Missing monitored services")
                            if sql("SELECT count(*) FROM workload_trust WHERE evidence->>'reason' IN ('stage','promote')")!="3":
                                raise RuntimeError("Missing witnessed OS update")
                            if sql("SELECT count(*) FROM fleet_event WHERE action='wave' AND evidence->'authorization'->>'signature' IS NOT NULL")!="2":
                                raise RuntimeError("Missing witnessed waves")
                            print("PASS  Signed controller waves, two admins, canary health, replay denial, automatic pause, role isolation and stale control rejection")
                            print("PASS  mTLS, signed CI baseline, measured OS promotion and retired baseline rejection")
                            print("PASS  Scheduled suspension and fresh proofs for CI, Agent and witness")
                        for table in ("agent_job", "config_grant", "distribution_event", "schema_pipeline", "schema_submission", "config_revision", "config_change", "administration_event"):
                            counts = sql(f"""SELECT count(*), count(*) FILTER (WHERE row_to_json(t)::text ~
                                 'PIPELINE_FIXTURE|samplePipeline|fixture-pipeline') FROM {table} t""")
                            total, leaked = counts.split("|")
                            if int(total) == 0 or int(leaked) != 0:
                                raise RuntimeError(f"Unexpected pipeline storage for {table}")
                        print("PASS  Unattended grant renewal, offline catch-up, secret review, policy freeze and revocation")
                        print("PASS  No fixture names, schemas or values in agent, pipeline, revision, change or event rows")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "check-changes":
                        for table in ("change_policy", "change_reviewer", "config_change", "change_vote", "administration_event"):
                            counts = sql(f"""SELECT count(*), count(*) FILTER (WHERE row_to_json(t)::text ~
                                 'CHANGE_TEST|privateCommit|sampleDraft') FROM {table} t""")
                            total, leaked = counts.split("|")
                            if int(total) == 0 or int(leaked) != 0:
                                raise RuntimeError(f"Unexpected change evidence for {table}")
                        print("PASS  No fixture messages, names or values in change or event rows")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message.startswith("check-incidents "):
                        incident_drill.exercise(binary, agent, Path(temp)/"project.feed", message.split()[1])
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "check-storage":
                        for table in ("config_set", "config_revision", "config_grant", "config_proposal", "config_release", "config_export", "report_challenge", "workload_report", "administration_event"):
                            counts = sql(f"""SELECT count(*), count(*) FILTER (WHERE row_to_json(t)::text ~
                                'EnvLabPrivateTitle|LAB_QUEUE_HOST|LAB_QUEUE_SECRET|sampleBaseHost|sampleBaseSecret|sampleOnlyProposed|REF_FIXTURE|sampleShared|demoPrefix|SCHEMA_FIXTURE|sampleSchema|fixture-contract')
                                FROM {table} t""")
                            total, leaked = counts.split("|")
                            if int(total) == 0 or int(leaked) != 0:
                                raise RuntimeError(f"Unexpected storage result for {table}")
                        print("PASS  No fixture contracts, titles, entry names or values in configuration or event rows")
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message == "restart":
                        restart()
                        peer.stdin.write("ok\n")
                        peer.stdin.flush()
                    elif message.startswith("PASS") and peer.wait(timeout=10) == 0:
                        print(message)
                        return
                    else:
                        role, _, url = message.partition(" ")
                        if role not in ROLES:
                            raise RuntimeError("Unexpected administration test result")
                        membership.authorize(issuer, url, passwords["LAB_" + role.upper() + "_PASSWORD"], "lab-" + role)
            finally:
                if peer.poll() is None:
                    peer.kill()
