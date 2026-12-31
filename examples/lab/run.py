"""Loopback integration test. Uses an isolated Compose project and temporary service credentials."""
import argparse
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess as sp
import sys
import time
import tempfile
import re

import membership
import administration
from urllib import error, parse, request
from uuid import uuid4

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROJECT, ENVIRONMENT, SLOT, WRITER, READER = [str(uuid4()) for _ in range(5)]
SOURCE = "e+53hpD++K53C+LOZysh0IBBT065zxLrH9Z1oD0j/vY="
TARGET = "J7mKLVIaj9KhJKHbmtKHYKzlO5ix33Irl+qehRmw7qU="
SECRETS = {name: secrets.token_urlsafe(32) for name in
           ("LAB_OWNER_PASSWORD","LAB_PARTNER_PASSWORD","LAB_DB_PASSWORD", "LAB_MEMBER_PASSWORD", "LAB_PUBLISHER_SECRET", "LAB_DEPLOYER_SECRET", "LAB_OTHER_SECRET","LAB_SCHEMA_SECRET","LAB_AGENT_SECRET","LAB_WITNESS_SECRET")}
LAB = "envarin-" + secrets.token_hex(6)
HTTP = request.build_opener(request.ProxyHandler({}))


def compose(*args, **kwargs):
    return sp.run(["docker", "compose", "-p", LAB, "-f", str(HERE / "compose.yaml"), *args],
                  cwd=HERE, env={**os.environ, **SECRETS}, check=True, **kwargs)


def port(service, number):
    value = compose("port", service, str(number), stdout=sp.PIPE, text=True).stdout.strip()
    if not value.startswith("127.0.0.1:"):
        raise RuntimeError("Lab port must be bound to loopback")
    return int(value.split(":")[-1])


def sql(query):
    return compose("exec", "-T", "db", "psql", "-XAtq", "-v", "ON_ERROR_STOP=1",
                   "-U", "lab", "-d", "envarin", input=query, text=True, stdout=sp.PIPE).stdout.strip()


def wait_for(url, status, process=None):
    for _ in range(150):
        if process and process.poll() is not None:
            raise RuntimeError("Quarkus stopped during startup")
        try:
            with HTTP.open(url, timeout=2) as response:
                if response.status == status:
                    return
        except error.HTTPError as ex:
            if ex.code == status:
                return
        except (OSError, error.URLError):
            pass
        time.sleep(0.6)
    raise RuntimeError("Local service did not become ready")


def token(issuer, role):
    form = parse.urlencode({"grant_type": "client_credentials", "client_id": "lab-" + role,
                            "client_secret": SECRETS["LAB_" + role.upper() + "_SECRET"]})
    with HTTP.open(issuer + "/protocol/openid-connect/token", form.encode(), timeout=10) as response:
        return json.load(response)["access_token"]


def provision(issuer, slot, source, target):
    for value in (source, target):
        if len(base64.b64decode(value, validate=True)) != 32:
            raise ValueError("Invalid public pin")
    # Only generated UUIDs, fixed loopback issuer and validated public pins enter this lab setup.
    sql(f"""BEGIN;
      INSERT INTO delivery_slot (id, project_id, environment_id, source_pin, target_pin)
      VALUES ('{slot}', '{PROJECT}', '{ENVIRONMENT}', '{source}', '{target}');
      INSERT INTO delivery_grant (slot_id, relationship_id, issuer, subject, client_id, action, expires_at)
      VALUES ('{slot}', '{WRITER}', '{issuer}', '00000000-0000-4000-8000-000000000001',
              'lab-publisher', 'publish', now()+interval '10 minutes'),
             ('{slot}', '{READER}', '{issuer}', '00000000-0000-4000-8000-000000000002',
              'lab-deployer', 'consume', now()+interval '10 minutes');
      COMMIT;""")


def exchange(url, bearer, relationship, data=None, expected=None):
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    if relationship:
        headers["X-Envarin-Relationship"] = relationship
    req = request.Request(url, data, headers, method="PUT" if data is not None else "GET")
    try:
        response = HTTP.open(req, timeout=10)
    except error.HTTPError as ex:
        response = ex
    with response:
        if expected is not None and response.status != expected:
            raise RuntimeError(f"{req.method} expected HTTP {expected}, received {response.status}")
        if response.status == 200 and response.headers.get("Cache-Control") != "no-store":
            raise RuntimeError("Expected no-store")
        return response.status, response.read()


def boundaries(issuer, url, restart):
    writer, reader = token(issuer, "publisher"), token(issuer, "deployer")
    body = (ROOT / "core/src/test/resources/protocol/transcript-v1.json").read_bytes()
    exchange(url, None, READER, expected=401)
    exchange(url, "invalid", READER, expected=401)
    exchange(url, token(issuer, "other"), READER, expected=401)
    exchange(url, reader, None, expected=400)
    exchange(url.split("/v1/")[0]+"/v1/me", reader, None, expected=403)
    exchange(url, reader, READER, expected=403)
    provision(issuer, SLOT, SOURCE, TARGET)
    exchange(url, reader, READER, expected=404)
    # Even granting consume in PostgreSQL cannot add a missing token scope.
    sql(f"""INSERT INTO delivery_grant (slot_id, relationship_id, issuer, subject, client_id, action, expires_at)
        SELECT slot_id, relationship_id, issuer, subject, client_id, 'consume', expires_at
        FROM delivery_grant WHERE slot_id='{SLOT}' AND action='publish';""")
    exchange(url, writer, WRITER, expected=403)
    sql(f"DELETE FROM delivery_grant WHERE slot_id='{SLOT}' AND relationship_id='{WRITER}' AND action='consume';")
    exchange(url, reader, READER, body, 403)
    exchange(url, reader, WRITER, expected=403)
    for identifier in (PROJECT, ENVIRONMENT, SLOT):
        exchange(url.replace(identifier, str(uuid4())), reader, READER, expected=403)
    exchange(url, writer, WRITER, b'{"value":"sample"}', 422)
    exchange(url, writer, WRITER, body.replace(b"demo-01", b"demo-02"), 422)
    exchange(url, writer, WRITER, b" " * 524289, 413)
    wrong = str(uuid4())
    provision(issuer, wrong, TARGET, SOURCE)
    exchange(url.replace(SLOT, wrong), writer, WRITER, body, 422)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda _: exchange(url, writer, WRITER, body)[0], range(2)))
    if sorted(results) != [201, 409]:
        raise RuntimeError(f"Concurrent publication returned {results}")
    restart()
    if exchange(url, reader, READER, expected=200)[1] != body:
        raise RuntimeError("Stored transcript changed")
    sql(f"UPDATE delivery_grant SET expires_at=now() WHERE slot_id='{SLOT}' AND action='publish';")
    exchange(url, writer, WRITER, body, 403)
    sql(f"UPDATE delivery_grant SET revoked_at=now() WHERE slot_id='{SLOT}' AND action='consume';")
    exchange(url, reader, READER, expected=403)
    if sql(f"SELECT count(*) FROM delivery_event WHERE slot_id='{SLOT}' AND outcome IN (200,201,409);") != "3":
        raise RuntimeError("Missing delivery events")
    print("PASS  Keycloak audience and scopes, grants, concurrent publish, restart, exact read and revocation")


def fresh(client, issuer, url):
    suffix = "dylib" if sys.platform == "darwin" else "so"
    crypto = client / "packages/crypto"
    sp.run(["cargo", "build", "--locked", "--release", "-p", "envarin-bridge"], cwd=client, check=True)
    sp.run(["dart", "pub", "get", "--enforce-lockfile"], cwd=crypto, check=True)
    library = client / f"target/release/libenvarin_bridge.{suffix}"
    cmd = ["dart", f"--packages={crypto}/.dart_tool/package_config.json", str(HERE / "exchange.dart")]
    with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, text=True,
                  env={**os.environ, "ENVARIN_POC_LIBRARY": str(library)}) as peer:
        try:
            if not select.select([peer.stdout], [], [], 30)[0]:
                raise RuntimeError("Timed out waiting for the enrollment pins")
            source, target = json.loads(peer.stdout.readline())
            slot = str(uuid4())
            provision(issuer, slot, source, target)
            settings = dict(issuer=issuer, url=url.replace(SLOT, slot), writer=WRITER, reader=READER,
                            publisher=SECRETS["LAB_PUBLISHER_SECRET"], deployer=SECRETS["LAB_DEPLOYER_SECRET"])
            output, _ = peer.communicate(json.dumps(settings) + "\n", timeout=30)
            if peer.returncode != 0 or not output.startswith("PASS"):
                raise RuntimeError("Dart exchange failed")
            print(output.rstrip())
        finally:
            if peer.poll() is None:
                peer.kill()


def ui_realm(directory, origin):
    # The disposable web client has one exact return URL, separate from native loopback redirects.
    if not re.fullmatch(r"http://127[.]0[.]0[.]1:[1-9][0-9]{0,4}", origin) or parse.urlsplit(origin).port > 65535:
        raise ValueError("Expected http://127.0.0.1:PORT")
    realm = json.loads((HERE / "envarin-realm.json").read_text())
    native = next(c for c in realm["clients"] if c["clientId"] == "envarin-cli")
    realm["clients"].append({**native, "clientId": "envarin-web",
                             "webOrigins": [origin], "redirectUris": [origin + "/"]})
    path = Path(directory) / "ui-realm.json"
    path.write_text(json.dumps(realm))
    return str(path)


def run(client, interactive, workspace=False, lease=None, ui_origin=None, on_workspace=None):
    server = None
    try:
        compose("up", "-d", "--wait", "--wait-timeout", "120")
        issuer = f"http://127.0.0.1:{port('keycloak', 8080)}/realms/envarin"
        wait_for(issuer + "/.well-known/openid-configuration", 200)
        with socket.socket() as test:
            test.bind(("127.0.0.1", 0))
            api_port = test.getsockname()[1]
        url = (f"http://127.0.0.1:{api_port}/v1/projects/{PROJECT}/environments/"
               f"{ENVIRONMENT}/deliveries/{SLOT}")
        runtime_password = secrets.token_urlsafe(32)
        sql(f"CREATE ROLE delivery_api LOGIN PASSWORD '{runtime_password}';")
        settings = {"ENVARIN_ISSUER": issuer, "QUARKUS_HTTP_PORT": str(api_port),
                    "ENVARIN_JDBC_URL": f"jdbc:postgresql://127.0.0.1:{port('db', 5432)}/envarin",
                    "ENVARIN_DB_USER": "delivery_api", "ENVARIN_DB_PASSWORD": runtime_password,
                    "QUARKUS_FLYWAY_USERNAME": "lab", "QUARKUS_FLYWAY_PASSWORD": SECRETS["LAB_DB_PASSWORD"]}

        if ui_origin:
            settings["ENVARIN_UI_ORIGIN"] = ui_origin

        def restart():
            nonlocal server
            stop(server)
            server = sp.Popen(["java", "-jar", "target/quarkus-app/quarkus-run.jar"], cwd=ROOT,
                              env={"PATH": os.environ["PATH"], **settings})
            wait_for(url, 401, server)

        restart()
        # PostgreSQL requires UPDATE on at least one column for SELECT FOR SHARE.
        # Allow only a harmless lock column on each policy table.
        sql("""GRANT SELECT ON delivery_slot, delivery_grant, delivery TO delivery_api;
               GRANT UPDATE (lock_marker) ON delivery_slot, delivery_grant TO delivery_api;
               GRANT INSERT ON delivery, delivery_event TO delivery_api;
               GRANT SELECT, UPDATE(lock_marker) ON membership, organization TO delivery_api;
               GRANT SELECT, INSERT, UPDATE, DELETE ON selection_challenge, selected_identity TO delivery_api;
               GRANT SELECT, INSERT, UPDATE(revoked_at) ON member_device TO delivery_api;
               GRANT SELECT ON secret_rotation, workload_trust, trust_current TO delivery_api;
               GRANT SELECT ON fleet_event,fleet_current,fleet_members TO delivery_api;
               GRANT EXECUTE ON FUNCTION fleet_tick(uuid), fleet_step(uuid,uuid,jsonb),fleet_record(uuid,uuid,uuid,text,int,text,jsonb) TO delivery_api;
               GRANT EXECUTE ON FUNCTION trust_sweep() TO delivery_api;
               GRANT SELECT, INSERT, UPDATE(observed_at) ON trust_seen TO delivery_api;
               GRANT SELECT, INSERT, UPDATE(events,health) ON trust_monitor TO delivery_api;
               GRANT EXECUTE ON FUNCTION trust_append(jsonb,text) TO delivery_api;
               GRANT SELECT, INSERT, UPDATE(ticket_hash), DELETE ON quote_challenge TO delivery_api;
               GRANT EXECUTE ON FUNCTION rotation_append(jsonb,text) TO delivery_api;
               GRANT SELECT ON review_state, review_queue, access_review TO delivery_api;
               GRANT EXECUTE ON FUNCTION review_decide(uuid,jsonb),review_sweep(uuid) TO delivery_api;
               GRANT SELECT ON audit_cursor, audit_stream, audit_retention TO delivery_api;
               GRANT EXECUTE ON FUNCTION audit_decide(jsonb) TO delivery_api;
               GRANT SELECT, INSERT, UPDATE(revoked_at) ON audit_reader TO delivery_api;
               GRANT INSERT ON membership, organization, administration_event TO delivery_api;
               GRANT UPDATE(suspended_at) ON membership TO delivery_api;
               GRANT SELECT, INSERT ON organization_owner, organization_invite, project,
                   project_environment, project_invite TO delivery_api;
               GRANT UPDATE(archived_at,recovery_required,continuity,recovery_request,recovery_exercise,recovery_schedule) ON project TO delivery_api;
               GRANT EXECUTE ON FUNCTION recovery_sweep(uuid) TO delivery_api;
               GRANT UPDATE(seed,owner_device) ON project_environment TO delivery_api;
               GRANT UPDATE(accepted_by,revoked_at) ON organization_invite TO delivery_api;
               GRANT UPDATE(recipient,device,state,verification,approval,provision,acknowledgment)
                   ON project_invite TO delivery_api;
               GRANT SELECT, INSERT ON config_set, config_revision, config_grant, config_proposal TO delivery_api;
               GRANT UPDATE(head,digest,holder) ON config_set TO delivery_api;
               GRANT UPDATE(revoked_at) ON config_grant TO delivery_api;
               GRANT UPDATE(display_name) ON member_device TO delivery_api;
               GRANT SELECT, INSERT, UPDATE(label), DELETE ON contact_alias TO delivery_api;
               GRANT SELECT ON notification_inbox,notification_channel TO delivery_api;
               GRANT SELECT,INSERT,UPDATE ON notification_preferences,notification_state TO delivery_api;
               GRANT SELECT ON distribution_event TO delivery_api;
               GRANT EXECUTE ON FUNCTION distribution_record(uuid,int,uuid,text,jsonb) TO delivery_api;
               GRANT UPDATE(state) ON config_proposal TO delivery_api;
               GRANT SELECT, INSERT ON config_release, report_challenge, workload_report TO delivery_api;
               GRANT SELECT, INSERT(id,set_id,revision,environment_id,device_id,format,grant_id) ON config_export TO delivery_api;
               GRANT EXECUTE ON FUNCTION confirm_deployment(uuid,uuid,uuid,jsonb) TO delivery_api;
               GRANT UPDATE(revoked_at) ON config_release TO delivery_api;
               GRANT SELECT, INSERT ON schema_pipeline, schema_submission TO delivery_api;
               GRANT UPDATE(preview) ON schema_submission TO delivery_api;
               GRANT UPDATE(revoked_at) ON schema_pipeline TO delivery_api;
               GRANT SELECT, INSERT, UPDATE(revision,issued,report,request) ON rotation_exchange TO delivery_api;
               GRANT SELECT, INSERT, UPDATE(revision,issued,packet) ON agent_heartbeat TO delivery_api;
               GRANT SELECT, INSERT, UPDATE(result,checked_at,retired_at) ON agent_job TO delivery_api;
               GRANT SELECT, INSERT ON change_policy, change_reviewer, config_change, change_vote TO delivery_api;
               GRANT UPDATE(state) ON config_change TO delivery_api;
               GRANT UPDATE(removed_at) ON change_reviewer TO delivery_api;""")
        if sql("""SELECT has_table_privilege('delivery_api', 'delivery', 'UPDATE,DELETE')
                  OR has_table_privilege('delivery_api','administration_event','UPDATE,DELETE')
                  OR has_table_privilege('delivery_api','fleet_event','INSERT,UPDATE,DELETE')
                  OR has_table_privilege('delivery_api','workload_trust','INSERT,UPDATE,DELETE')
                  OR has_table_privilege('delivery_api','secret_rotation','INSERT,UPDATE,DELETE')
                  OR has_table_privilege('delivery_api','access_review','INSERT,UPDATE,DELETE')
                  OR has_table_privilege('delivery_api','audit_control','INSERT,UPDATE,DELETE')
                  OR has_table_privilege('delivery_api','audit_index','INSERT,UPDATE,DELETE')
                  OR has_table_privilege('delivery_api','audit_cursor','INSERT,UPDATE,DELETE')
                  OR has_table_privilege('delivery_api', 'delivery_event', 'UPDATE,DELETE')
                  OR has_column_privilege('delivery_api', 'delivery_grant', 'action', 'UPDATE')
                  OR has_column_privilege('delivery_api', 'delivery_slot', 'source_pin', 'UPDATE');""") != "f":
            raise RuntimeError("The runtime database role has excessive privileges")
        if lease and lease.attested_device:
            sql((HERE/"fleet.sql").read_text())
            print("PASS  Fleet monitor pauses a silent canary, enforces soak and completes all waves")
        # Drop migration credentials before starting the API used by the clients.
        settings.pop("QUARKUS_FLYWAY_USERNAME")
        settings.pop("QUARKUS_FLYWAY_PASSWORD")
        settings["QUARKUS_FLYWAY_MIGRATE_AT_START"] = "false"
        if not workspace:
            settings["ENVARIN_REVIEWS_POLL_SECONDS"] = "1"
        restart()
        if on_workspace:
            on_workspace(issuer, url.split("/v1/")[0], SECRETS)
            return
        if workspace:
            if ui_origin:
                print("Flutter settings for apps/flutter/.env")
                print("ENVARIN_ISSUER=" + issuer)
                print("ENVARIN_API_URL=" + url.split("/v1/")[0])
                print("ENVARIN_WEB_ORIGIN=" + ui_origin)
            administration.workspace(client,issuer,url.split("/v1/")[0],SECRETS)
            return
        boundaries(issuer, url, restart)
        if client:
            fresh(client, issuer, url)
            membership.test(client, issuer, url, SLOT, SECRETS["LAB_MEMBER_PASSWORD"], sql, restart, interactive)
            if not interactive:
                administration.test(client,issuer,url.split("/v1/")[0],SECRETS,restart,sql,lease)
    finally:
        try:
            stop(server)
        finally:
            compose("down", "-v", "--timeout", "5")


def stop(server):
    if server and server.poll() is None:
        server.terminate()
        try:
            server.wait(timeout=20)
        except sp.TimeoutExpired:
            server.kill()
            server.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--client", type=Path, help="Path to the public Envarin client checkout")
    parser.add_argument("--interactive", action="store_true", help="Also open the real browser and CLI on a terminal")
    parser.add_argument("--workspace", action="store_true", help="Run an empty multi-account lab for separate CLI terminals")
    parser.add_argument("--workload-identity",action="store_true",help="Include the isolated Kubernetes and Vault database lease scenario")
    parser.add_argument("--protected-device", action="store_true", help="Provision the leased workload with disposable SoftHSM")
    parser.add_argument("--attested-device", action="store_true", help="Require a quote from the isolated TPM simulator")
    parser.add_argument("--ui-origin", help="Enable Flutter web in --workspace at http://127.0.0.1:PORT")
    args = parser.parse_args()
    if args.ui_origin and not args.workspace:
        parser.error("--ui-origin requires --workspace")
    if args.attested_device and not args.protected_device:
        parser.error("--attested-device requires --protected-device")
    if args.protected_device and not args.workload_identity:
        parser.error("--protected-device requires --workload-identity")
    if (args.interactive or args.workspace) and not (args.client and sys.stdin.isatty() and sys.stdout.isatty()):
        parser.error("Interactive labs require --client and a terminal")
    if args.workload_identity:
        if not args.client or args.interactive or args.workspace:
            parser.error("--workload-identity requires --client and a noninteractive lab")
        from federation_test import leased_realm
        with leased_realm(args.client.resolve()) as fixture:
            fixture.protected_device = args.protected_device
            fixture.attested_device = args.attested_device
            SECRETS["LAB_REALM_FILE"]=str(fixture.home/"lease-realm.json")
            run(args.client.resolve(),False,lease=fixture)
    elif args.ui_origin:
        with tempfile.TemporaryDirectory() as tmp:
            SECRETS["LAB_REALM_FILE"] = ui_realm(tmp, args.ui_origin)
            run(args.client.resolve(), False, True, ui_origin=args.ui_origin)
    else:
        run(args.client.resolve() if args.client else None, args.interactive, args.workspace)
