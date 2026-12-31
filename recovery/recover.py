#!/usr/bin/env python3
"""Offline PostgreSQL backup and recovery for Envarin schema V27. Connection settings come from libpq."""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
from uuid import UUID

# Dependency order. Data can never supply an identifier or executable SQL.
TABLES = """delivery_slot delivery_grant delivery delivery_event
organization membership member_device organization_owner organization_invite
project project_environment project_invite config_set config_revision config_grant
config_proposal config_release report_challenge workload_report config_export
change_policy change_reviewer config_change change_vote agent_job schema_pipeline
schema_submission administration_event audit_reader audit_cursor audit_control audit_index access_review secret_rotation workload_trust fleet_event contact_alias distribution_event""".split()
TRANSIENT = ["selected_identity", "selection_challenge", "quote_challenge", "trust_seen", "trust_monitor", "agent_heartbeat", "rotation_exchange"]
INBOX = ["notification_channel", "notification_state", "notification_preferences"]
IDENTITIES = {"delivery_event": "id", "administration_event": "sequence", "change_policy": "version"}
PROFILE = "envarin.poc/postgres-v19/1"
LIMIT = 45 * 1024 * 1024
SETTINGS = """SET LOCAL search_path=pg_catalog,public;
SET LOCAL TIME ZONE 'UTC';
SET LOCAL DateStyle='ISO, YMD';
SET LOCAL bytea_output='hex';
SET LOCAL lock_timeout='5s';
"""


class Rejected(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def read(path, limit=LIMIT):
    require(path.is_file() and not path.is_symlink(), "Missing or unsafe file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit, "File size outside the recovery profile")
    return raw


def persist(path, data):
    # Publish only a complete encrypted artifact. Never overwrite another point.
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sql(query):
    result = sp.run(["psql", "-XAtqw", "-v", "ON_ERROR_STOP=1"], input=query.encode(),
                    stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=180)
    require(result.returncode == 0, "Database operation failed or target not empty")
    return result.stdout.decode().strip()


def literal(data):
    # ASCII hexadecimal transport prevents SQL or psql meta-command interpretation.
    return "convert_from(decode('" + data.hex() + "','hex'),'UTF8')::jsonb"


def records(table):
    # Keep PostgreSQL's own JSONB text, including numeric precision and bytea.
    where = (" WHERE EXISTS (SELECT FROM workload_report w WHERE w.nonce=t.nonce)"
             if table == "report_challenge" else "")
    return f"SELECT coalesce(jsonb_agg(to_jsonb(t)::text),'[]') FROM {table} t{where}"


STREAMS = """SELECT coalesce(jsonb_object_agg(project_id,frames),'{}') FROM
(SELECT project_id,jsonb_agg(fields ORDER BY ordinal) AS frames
 FROM audit_stream GROUP BY project_id) streams"""
SCHEMA = """SELECT array_agg(tablename::text ORDER BY tablename) FROM pg_tables
WHERE to_regprocedure('public.fleet_step(uuid,uuid,jsonb)') IS NOT NULL
AND schemaname='public' AND tablename<>'flyway_schema_history'"""


def capture(execute):
    fields = [f"'{table}',({records(table)})" for table in TABLES]
    fields.extend([f"'streams',({STREAMS})", f"'schema',({SCHEMA})"])
    query = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n" + SETTINGS
    data = json.loads(execute(query + "SELECT jsonb_build_object(" + ",".join(fields) + "); COMMIT;"))
    # V26 and earlier do not have device-specific inbox state.
    require(sorted(data.pop("schema") or []) in (sorted(TABLES + TRANSIENT), sorted(TABLES + TRANSIENT + INBOX)),
            "Unexpected database schema")
    streams = data.pop("streams")
    return data, streams


def rows(state, table):
    return [json.loads(row) for row in state[table]]


def indexed(state, table, column="id"):
    return {row[column]: row for row in rows(state, table)}


def by_hash(data):
    result = {digest(row.encode()): row for row in data}
    require(len(data) == len(result), "Duplicate database row")
    return result


def changes(old, new):
    result = {}
    for table in TABLES:
        before, after = by_hash(old[table]), by_hash(new[table])
        result[table] = [sorted(before.keys() - after.keys()),
                         [after[k] for k in sorted(after.keys() - before.keys())]]
    return result


def replay(old, patch):
    require(set(patch) == set(TABLES), "Unknown recovery schema")
    result = {}
    for table in TABLES:
        before = by_hash(old[table])
        removed, added = patch[table]
        for key in removed:
            require(key in before, "Missing incremental predecessor")
            del before[key]
        result[table] = list(before.values()) + added
        by_hash(result[table])
    continuity(old, result)
    return result


def denials(state):
    """Terminal denials also cover identities outside project audit streams."""
    result = set()
    for table in TABLES:
        for row in rows(state, table):
            if table == "delivery_grant":
                identity = tuple(row[k] for k in ("slot_id", "relationship_id", "issuer", "subject", "client_id", "action"))
            else:
                identity = row.get("id")
            if table == "agent_job":
                identity = (row["id"], row["set_id"], row["revision"])
            for flag in ("retired_at", "revoked_at", "archived_at", "suspended_at", "removed_at"):
                if row.get(flag):
                    result.add((table, identity, flag))
            if row.get("state") == "revoked" or row.get("enabled") is False:
                result.add((table, identity, "disabled"))
    return result


def continuity(old, new):
    require(denials(old) <= denials(new), "Revoked access would be restored")
    for table in ("audit_control", "config_revision", "change_policy", "access_review", "secret_rotation", "workload_trust", "fleet_event", "distribution_event"):
        require(set(old[table]) <= set(new[table]), "Immutable history lost")
    positions = {(r["project_id"], r["ordinal"]): r for r in rows(new, "audit_index")}
    expired = set()
    for row in rows(old, "audit_index"):
        next_row = positions.get((row["project_id"], row["ordinal"]))
        require(next_row is not None, "Missing audit position")
        if next_row != row:
            require(row["source_id"] is not None and next_row["source_id"] is None
                    and next_row["expired_by"] and row["environment_id"] == next_row["environment_id"],
                    "Unauthorized change to audit index")
            expired.add(row["source_id"])
    events = indexed(new, "administration_event", "sequence")
    for row in rows(old, "administration_event"):
        seq = row["sequence"]
        require((seq not in events) if seq in expired else events.get(seq) == row,
                "Unexplained event loss or resurrection")


def validate_reviews(state, streams):
    """Match the exact PostgreSQL JSONB commitments and their terminal effects."""
    witnessed = {(project, frame[6]): frame[12] for project, frames in streams.items()
                 for frame in frames if len(frame) == 14 and frame[5] == "access-review"}
    records = {(r["project_id"], r["id"]): digest(raw.encode())
               for raw in state["access_review"] for r in [json.loads(raw)]}
    require(witnessed == records, "Review evidence differs from witness")
    if not records:
        return
    revoked = {"grant": "config_grant", "pipeline": "schema_pipeline",
               "delegated-pipeline": "schema_pipeline", "release": "config_release",
               "reviewer": "change_reviewer", "invite": "project_invite"}
    tables = {table: indexed(state, table) for table in set(revoked.values())}
    jobs = {(j["id"], j["set_id"], j["revision"]): j for j in rows(state, "agent_job")}
    for review in rows(state, "access_review"):
        if review["action"] not in ("automatic", "suspend"):
            continue
        for binding in review["snapshot"]["bindings"]:
            kind, key = binding["kind"], binding["id"]
            if kind in ("agent", "delegate"):
                job = jobs.get((key, binding["set_id"], binding["revision"]), {})
                require(job.get("retired_at"), "Retired Agent authorization restored")
                continue
            require(kind in revoked, "Unknown retired grant type")
            grant = tables[revoked[kind]].get(key, {})
            if kind == "invite":
                require(grant.get("state") == "revoked" and grant.get("provision") is None,
                        "Retired invitation restored")
            else:
                require(grant.get("removed_at" if kind == "reviewer" else "revoked_at"),
                        "Retired grant restored")


def validate_coverage(state, streams):
    """Match the current capsule to the last independently recorded publication."""
    for row in rows(state, "project"):
        project = row["id"]
        last = next((f for f in reversed(streams[project]) if len(f) == 14 and
                     f[5] in ("recovery-covered", "recovery-consumed")), None)
        capsule = row.get("continuity")
        if last is None:
            # Archives captured before V25 have no coverage events.
            require("recovery_schedule" not in row or not (row.get("recovery_required") or capsule),
                    "Missing recovery evidence")
            continue
        require(row.get("recovery_required") and (capsule is not None) == (last[5] == "recovery-covered"),
                "Recovery state differs from witness")
        if capsule is not None:
            # Capture preserves PostgreSQL's JSONB key order. Capsules contain
            # ASCII protocol fields and integers, with no floating point data.
            commitment = digest(json.dumps(capsule, ensure_ascii=False).encode())
            actor = digest(json.dumps([project, project, commitment, None, None]).encode())
            require(actor == last[4], "Recovery capsule differs from witness")


def validate_streams(state, streams):
    projects = set(indexed(state, "project"))
    cursors = indexed(state, "audit_cursor", "project_id")
    require(projects and projects == set(cursors) == set(streams), "Incomplete project coverage")
    validate_reviews(state, streams)
    validate_coverage(state, streams)
    for table, action in (("secret_rotation", "secret-rotation"), ("workload_trust", "workload-trust"), ("fleet_event", "fleet-trust"), ("distribution_event", "distribution")):
        evidence = {(project, f[6]): f[12] for project, frames in streams.items()
                    for f in frames if len(f) == 14 and f[5] == action}
        require(evidence == {(r["project_id"], r["id"]): digest(raw.encode())
                             for raw in state[table] for r in [json.loads(raw)]},
                "Permanent evidence differs from witness")
    # These witnessed actions have unambiguous permanent targets.
    rules = {
        "revoke": ("project_invite", "state"),
        "archive-project": ("project", "archived_at"),
        "witness-revoked": ("audit_reader", "revoked_at"),
        "release-withdrawn": ("config_release", "revoked_at"),
        "schema-revoked": ("schema_pipeline", "revoked_at"),
    }
    tables = {t: indexed(state, t) for t, _ in rules.values()}
    revisions = {}
    for project, frames in streams.items():
        for frame in frames:
            if len(frame) == 14 and frame[5] == "config-revision":
                revisions[frame[8]] = (project, int(frame[9]), frame[11])
            if len(frame) == 14 and frame[5] in rules:
                table, field = rules[frame[5]]
                value = tables[table].get(frame[6], {}).get(field)
                require(value == "revoked" if field == "state" else value, "Witnessed revocation missing")
    # An obsolete active revision could resurrect an Agent removed by a later edit.
    current = {row["id"]: (row["project_id"], row["head"], row["digest"])
               for row in rows(state, "config_set")}
    require(current == revisions, "Configuration head differs from witnessed history")


def native(device, args, data=b""):
    result = sp.run([str(device), *args], input=data, stdout=sp.PIPE, stderr=sp.DEVNULL,
                    env={}, timeout=120)
    require(result.returncode == 0, "Vault, signature, scope or witness verification failed")
    return result.stdout


def attest(device, witnesses, state, old, max_age, backup_pin):
    """Verify immutable copies, using the previous signed receipt as a required prefix."""
    streams, receipts = {}, {}
    require(set(old) <= set(witnesses), "Witness coverage decreased")
    with tempfile.TemporaryDirectory() as tmp:
        path, prior = Path(tmp)/"view", Path(tmp)/"prior"
        for project, (pin, archive) in witnesses.items():
            require(pin != backup_pin, "Use a separate witness")
            data = read(archive, 64 * 1024 * 1024)
            path.write_bytes(data)
            args = ["audit-verify", project, str(path), pin, str(max_age)]
            if project in old:
                require(old[project]["pin"] == pin, "Witness pin changed")
                prior.write_text(old[project]["receipt"])
                args.extend([str(prior), pin])
            report = json.loads(native(device, args))
            header, *frames = data.splitlines()
            streams[project] = [json.loads(line) for line in frames]
            receipts[project] = dict(pin=pin, receipt=header.decode())
            cursor = indexed(state, "audit_cursor", "project_id").get(project)
            require(cursor and all(cursor[k] == report["head"][k] for k in ("height", "root")),
                    "Witness and database heads differ")
    validate_streams(state, streams)
    return streams, receipts


def restore(execute, state, streams, *, exercise=False):
    # No live endpoint, no truncate and no SQL from a backup. Reconcile all
    # changes in memory first so expired rows never reach the destination.
    tables = TABLES + TRANSIENT + INBOX
    query = ["BEGIN;", SETTINGS, "LOCK TABLE " + ",".join(tables) + " IN ACCESS EXCLUSIVE MODE;"]
    empty = " OR ".join(f"EXISTS (SELECT FROM {table})" for table in tables)
    needs_coverage = any(row.get("recovery_required") or row.get("continuity") is not None for row in rows(state, "project"))
    needs_schedule = any("recovery_schedule" in row and (row.get("recovery_required") or row.get("recovery_schedule"))
                         for row in rows(state, "project"))
    query.append(f"""DO $$ BEGIN IF {empty} OR ({str(needs_schedule).lower()} AND NOT EXISTS (
        SELECT FROM pg_attribute WHERE attrelid='project'::regclass AND attname='recovery_schedule' AND NOT attisdropped)) OR ({str(needs_coverage).lower()} AND NOT EXISTS (
        SELECT FROM pg_attribute WHERE attrelid='project'::regclass AND attname='continuity' AND NOT attisdropped))
        OR NOT EXISTS (
        SELECT FROM pg_trigger WHERE tgrelid='project_invite'::regclass
        AND tgname='project_invite_lifetime' AND tgenabled IN ('O','A')) OR ({SCHEMA}) IS DISTINCT FROM
        ARRAY[{','.join(repr(t) for t in sorted(tables))}]::text[] THEN
        RAISE EXCEPTION 'Need empty compatible target'; END IF; END $$;
        ALTER TABLE administration_event DISABLE TRIGGER project_audit;
        ALTER TABLE workload_trust DISABLE TRIGGER trust_guard;""")
    guarded = ("project_invite", "config_grant", "change_reviewer", "config_release", "schema_pipeline", "agent_job")
    for table in guarded:
        query.append(f"ALTER TABLE {table} DISABLE TRIGGER review_guard;")
    for table in TABLES:
        if not state[table]:
            continue
        data = ("[" + ",".join(state[table]) + "]").encode()
        query.append(f"""INSERT INTO {table} OVERRIDING SYSTEM VALUE
            SELECT * FROM jsonb_populate_recordset(NULL::{table},{literal(data)});""")
        if table in IDENTITIES:
            col = IDENTITIES[table]
            start = max(int(row[col]) for row in rows(state, table)) + 1
            query.append(f"ALTER TABLE {table} ALTER COLUMN {col} RESTART WITH {start};")
    for table in guarded:
        query.append(f"ALTER TABLE {table} ENABLE TRIGGER review_guard;")
    query.append("ALTER TABLE workload_trust ENABLE TRIGGER trust_guard;")
    query.append("ALTER TABLE administration_event ENABLE TRIGGER project_audit;")
    # Verify the complete round trip, including audit_feed rebuilt from source
    # evidence, inside the transaction. An exception aborts the entire restore.
    for table in TABLES:
        expected = literal(encode(sorted(state[table])))
        if table in ("project", "config_export"):
            # Cast missing recovery and supplier fields to NULL on earlier archives.
            expected = f"""(SELECT coalesce(jsonb_agg(row_text ORDER BY row_text COLLATE "C"),'[]')
                FROM (SELECT (fields || value::jsonb)::text row_text
                    FROM jsonb_array_elements_text({expected})
                    CROSS JOIN (SELECT to_jsonb(p) AS fields FROM jsonb_populate_record(NULL::{table},'{{}}') p) defaults) migrated)"""
        if table == "project_invite":
            # V19–22 archives predate the optional terms. Normalize missing
            # fields to NULL without extending any historical deadline.
            expected = f"""(SELECT coalesce(jsonb_agg(row_text ORDER BY row_text COLLATE "C"),'[]')
                FROM (SELECT ('{{"accept_until":null,"access_days":null}}'::jsonb || value::jsonb)::text row_text
                    FROM jsonb_array_elements_text({expected})) migrated)"""
        query.append(f"""DO $$ BEGIN IF (SELECT coalesce(jsonb_agg(to_jsonb(t)::text
            ORDER BY to_jsonb(t)::text COLLATE "C"),'[]') FROM {table} t) IS DISTINCT FROM {expected}
            THEN RAISE EXCEPTION 'Row mismatch'; END IF; END $$;""")
    query.append(f"""DO $$ BEGIN IF ({STREAMS}) IS DISTINCT FROM {literal(encode(streams))}
        THEN RAISE EXCEPTION 'Evidence mismatch'; END IF; END $$;""")
    # Verify the archive before discarding in-flight authorizations. Require
    # fresh custodian participation even on a restore within the original TTL.
    if needs_coverage:
        query.append("UPDATE project SET recovery_request=NULL WHERE recovery_request IS NOT NULL;")
        # A V24 archive restored directly into V25 bypasses the migration's
        # backfill. Anchor its current capsule only after checking the old head.
        if not needs_schedule:
            query.append("""DO $$ BEGIN IF EXISTS (SELECT FROM pg_trigger WHERE
                    tgrelid='project'::regclass AND tgname='project_recovery') THEN
                INSERT INTO administration_event(issuer,subject,action,resource_id)
                    SELECT id::text,encode(sha256(convert_to(continuity::text,'UTF8')),'hex'),'recovery-covered',id
                    FROM project WHERE continuity IS NOT NULL;
                INSERT INTO administration_event(issuer,subject,action,resource_id)
                    SELECT id::text,encode(sha256(convert_to(id::text,'UTF8')),'hex'),'recovery-consumed',id
                    FROM project WHERE recovery_required AND continuity IS NULL;
            END IF; END $$;""")
    query.append('ROLLBACK;' if exercise else 'COMMIT;')
    execute("\n".join(query))


def run(args, execute=sql, password=None):
    private = args.action != "verify"
    paths = args.chain
    require(bool(paths) == (args.action != "base") and bool(paths) == bool(args.latest),
            "Supply the entire chain and its independently retained latest digest")
    require(bool(args.output) == (args.action in ("base", "advance")), "Unexpected or missing output")
    require(0 < args.max_age <= 2**63 - 1, "Invalid witness age")
    witnesses = {str(UUID(p)): (key, Path(path)) for p, key, path in args.witness}
    require(len(witnesses) == len(args.witness) and bool(witnesses) == private, "Check witness list")
    if private:
        require(args.vault and args.label, "Supply the dedicated vault and label")
        if password is None:
            password = getpass.getpass("Recovery device password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        require(password and "\n" not in password, "Invalid credential")
    parent = "initial"
    deployment = str(UUID(args.deployment))

    def crypt(op, raw):
        command = ["backup", op, deployment, parent, args.pin]
        if op != "verify":
            command.extend([str(args.vault), args.label])
            raw = password.encode() + b"\n" + raw
        return native(args.device, command, raw)

    state = {table: [] for table in TABLES}
    prior = {}
    for path in paths:
        package = read(path)
        if private:
            doc = json.loads(crypt("open", package))
            require(doc["profile"] == PROFILE, "Unknown backup format")
            state = replay(state, doc["changes"])
            prior = doc["witnesses"]
        else:
            crypt("verify", package)
        parent = digest(package)
    require(not paths or parent == args.latest, "Rollback or incorrect external checkpoint")
    if not private:
        return dict(status="verified", checkpoint=parent, packages=len(paths))

    if args.action == "restore":
        streams, receipts = attest(args.device, witnesses, state, prior, args.max_age, args.pin)
        require(receipts == prior, "Need the exact independent recovery checkpoint")
        restore(execute, state, streams)
        status = "restored-offline"
    else:
        latest, database_streams = capture(execute)
        streams, receipts = attest(args.device, witnesses, latest, prior, args.max_age, args.pin)
        require(streams == database_streams, "Database differs from independent evidence")
        continuity(state, latest)
        plain = encode(dict(profile=PROFILE, changes=changes(state, latest), witnesses=receipts))
        require(len(plain) <= 32 * 1024 * 1024, "Recovery package too large")
        package = crypt("seal", plain)
        crypt("verify", package)
        persist(args.output, package)
        parent = digest(package)
        state, status = latest, "sealed"
    return dict(status=status, checkpoint=parent, projects=len(streams), denials=len(denials(state)),
                expired=sum(row["expired_by"] is not None for row in rows(state, "audit_index")))


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["base", "advance", "verify", "restore"])
    parser.add_argument("--device", required=True, type=Path, help="Trusted envarin-device executable")
    parser.add_argument("--deployment", required=True, help="Customer-assigned installation UUID")
    parser.add_argument("--pin", required=True, help="Recovery device fingerprint")
    parser.add_argument("--vault", type=Path)
    parser.add_argument("--label")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--chain", type=Path, nargs="+", default=[])
    parser.add_argument("--latest", help="Latest SHA-256 from the independent register")
    parser.add_argument("--witness", nargs=3, action="append", default=[], metavar=("PROJECT", "PIN", "ARCHIVE"))
    parser.add_argument("--max-age", type=int, default=300, help="Maximum age of witness in seconds")
    return parser.parse_args(argv)


if __name__ == "__main__":
    try:
        print(json.dumps(run(arguments(sys.argv[1:]))))
    except Rejected as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, TypeError, sp.SubprocessError, EOFError):
        sys.exit("Recovery unavailable or invalid input")
