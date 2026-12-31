"""Integration with both PKCE clients and a disposable Quarkus workspace."""
import os
import base64
import json
import secrets
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
import subprocess as sp
import sys
import tempfile
import time
import uuid
from urllib import request, error

import membership
import run

ORIGIN = "http://127.0.0.1:8148"


def witness_project(audit, witness, binary, worker, issuer, api, passwords):
    password = secrets.token_urlsafe(24)
    membership.vault(binary, witness, secrets.token_urlsafe(24), password)
    scope = [witness, "laptop", issuer, api, "lab-witness", audit["project"]]
    for verb in ["witness-init", "witness-once"]:
        init = verb == "witness-init"
        anchor = [str(audit["head"]["height"]), audit["head"]["root"]] if init else []
        result = sp.run([worker,verb,*scope,*anchor],env={**os.environ,"ENVARIN_POC_DEVICE":str(binary)},
                        input=password+"\n"+("" if init else passwords["LAB_WITNESS_SECRET"]+"\n"),
                        text=True,capture_output=True,timeout=40,check=True)
    receipt = json.loads(result.stdout)
    return receipt


def recovery_checks(peer, line, issuer, api, passwords, tmp, binary, worker):
    for role in ("partner", "member"):
        membership.authorize(issuer, line(), passwords[f"LAB_{role.upper()}_PASSWORD"], f"lab-{role}")
    audit = json.loads(line())
    vault = tmp / "recovery-witness"
    receipt = witness_project(audit, vault, binary, worker, issuer, api, passwords)
    evidence = receipt["recovery"]
    assert evidence["covered"] and evidence["exercised"] and evidence["last_exercise"] == audit["exercise"]
    archive = vault / receipt["archive"]
    sys.path.insert(0, str(run.ROOT / "recovery"))
    import recover
    state, streams = recover.capture(run.sql)
    with archive.open() as handle:
        next(handle)
        assert [json.loads(row) for row in handle] == streams[audit["project"]]
    recover.validate_coverage(state, streams)
    run.sql("CREATE DATABASE exercise_copy")

    def target(query):
        return run.sql("\\connect exercise_copy\n" + query)

    migrations = sorted((run.ROOT / "migrations").glob("V*.sql"), key=lambda f: int(f.name[1:].split("__")[0]))
    target("\n".join(f.read_text() for f in migrations))
    recover.restore(target, state, streams, exercise=True)
    print(json.dumps({"path": str(archive), "pin": receipt["pin"]}), file=peer.stdin, flush=True)
    print("PASS  CLI refresh and contribution, scheduled exercise, independent Agent receipt and offline database rehearsal")


def deployment_checks(peer, line, issuer, api, passwords):
    # The Flutter session receives just the public key. An independent process
    # consumes a real exported packet, including the normal online checks.
    with tempfile.TemporaryDirectory() as tmp:
        binary = client / "target/release/envarin-device"
        worker = Path(tmp) / "cli"
        directory = Path(tmp) / "workload"
        unlock = secrets.token_urlsafe(24)
        membership.vault(binary, directory, secrets.token_urlsafe(24), unlock)
        request_data = {"op":"config","operation":{"type":"deploy","request":{"action":"key"}}}
        key = sp.run([binary, "vault", "member", "project", directory, "laptop"],
                     input=unlock+"\n"+json.dumps(request_data)+"\n", text=True, capture_output=True, check=True)
        print(json.dumps(json.loads(key.stdout)["ok"]), file=peer.stdin, flush=True)
        release = json.loads(line())
        bundle = Path(tmp) / "release.envarin"
        bundle.write_text(release["bundle"])
        sp.run(["dart","compile","exe","apps/cli/bin/envarin.dart","-o",worker],cwd=client,check=True)
        def consume(action, expected, value):
            proc = sp.run([worker,"workload",action,directory,"laptop",issuer,api,"lab-deployer",
                           release["id"],release["receipt"],"d2060011-21ca-4fd7-8cb8-51d492a97a8c",
                           "--bundle",bundle],
                          env={"ENVARIN_POC_DEVICE":str(binary),"PRIVATE_INPUT":value},
                          input=unlock+"\n"+passwords["LAB_DEPLOYER_SECRET"]+"\n",
                          capture_output=True,text=True,timeout=30)
            if proc.returncode != expected:
                raise RuntimeError("Unexpected release consumer result")
        consume("check",0,"synthetic-workload-marker")
        consume("check",2,"changed")
        altered = json.loads(release["bundle"])
        altered["context"][7] = "changed"
        bundle.write_text(json.dumps(altered))
        consume("fetch",1,"")
        bundle.write_text(release["bundle"])
        print("OBSERVED",file=peer.stdin,flush=True)
        if line()!="REPLACED":
            raise RuntimeError("Expected superseded packet")
        consume("fetch",1,"")
        print("INACTIVE",file=peer.stdin,flush=True)


def agent_checks(peer, line, issuer, api, passwords):
    # The Flutter owner only receives the workload public key. Keep all
    # credentials and the actual Agent on this side of the process boundary.
    with tempfile.TemporaryDirectory() as tmp:
        binary = client / "target/release/envarin-device"
        worker = Path(tmp) / "agent"
        directory = Path(tmp) / "vault"
        unlock = secrets.token_urlsafe(24)
        membership.vault(binary, directory, secrets.token_urlsafe(24), unlock)
        request_data = {"op":"config","operation":{"type":"deploy","request":{"action":"key"}}}
        key = sp.run([binary, "vault", "member", "project", directory, "laptop"],
                     input=unlock+"\n"+json.dumps(request_data)+"\n", text=True, capture_output=True, check=True)
        print(json.dumps(json.loads(key.stdout)["ok"]), file=peer.stdin, flush=True)
        sp.run(["dart","compile","exe","apps/agent/bin/envarin_agent.dart","-o",worker],cwd=client,check=True)
        direct_checks(peer,line,issuer,api,passwords,binary,Path(tmp))
        if lease_fixture:
            lease_checks(peer, line, issuer, api, binary, Path(tmp))
        scope = json.loads(line())
        args = [directory, "laptop", issuer, api, "lab-agent", scope["set"], scope["environment"],
                scope["binding"], scope["owner"], "redistribute"]
        for verb in ["init", "once", "withdrawn"]:
            init = verb == "init"
            if verb == "withdrawn" and line()!="REVOKED":
                raise RuntimeError("Missing Flutter withdrawal")
            operation = [worker, "init" if init else "once", *args]
            if init:
                operation.extend([str(scope["revision"]),scope["anchor"],"0","0"])
            result = sp.run(operation,env={**os.environ,"ENVARIN_POC_DEVICE":str(binary)},
                            input=unlock+"\n"+("" if init else passwords["LAB_AGENT_SECRET"]+"\n"),
                            text=True,capture_output=True,timeout=40)
            if result.returncode != (1 if verb=="withdrawn" else 0):
                raise RuntimeError(f"Unexpected Agent outcome for {verb}")
            if verb=="once":
                if json.loads(result.stdout)["refreshed"]!=1:
                    raise RuntimeError("Missing grant delivery")
                print("DELIVERED",file=peer.stdin,flush=True)
        print("STOPPED",file=peer.stdin,flush=True)
        rotation_checks(peer, line, issuer, api, passwords, binary, worker, Path(tmp))
        audit = json.loads(line())
        witness = Path(tmp) / "witness"
        receipt = witness_project(audit, witness, binary, worker, issuer, api, passwords)
        package = Path(tmp) / "snapshot.jsonl"
        print(json.dumps({"path":str(witness / receipt["archive"]), "pin":receipt["pin"], "package":str(package)}),
              file=peer.stdin,flush=True)
        owner_pin = line()
        # The auditor needs no server, passwords, vault or account session.
        for pin, expected in [(owner_pin, 0), (receipt["pin"], 2)]:
            offline = sp.run([worker, "audit-package", audit["project"], package, pin, receipt["pin"]],
                             env={"ENVARIN_POC_DEVICE":str(binary)}, text=True, capture_output=True, timeout=30)
            if offline.returncode != expected:
                raise RuntimeError("Unexpected package verification status")
            if expected == 0 and json.loads(offline.stdout)["witnessed"] != receipt["head"]["height"]:
                raise RuntimeError("Incorrect witness coverage")
        recovery_checks(peer, line, issuer, api, passwords, Path(tmp), binary, worker)


def lease_checks(peer, line, issuer, api, binary, tmp):
    if line() != "LEASE":
        raise RuntimeError("Missing lease setup")
    lab = lease_fixture
    runtime = {"ENVARIN_POC_DEVICE":str(binary),
               "ENVARIN_KUBERNETES_TOKEN_FILE":lab.settings["projected"]}
    if protected_device:
        sys.path.insert(0, str(client/"integrations/protection"))
        from machine_fixture import profile
        path, directory = profile(tmp, issuer, api, "lab-leased")
        plan = json.loads(sp.check_output(
            ["dart", "run", "tool/check_server.dart", "--device-plan", issuer, api, ORIGIN],
            cwd=client/"apps/flutter", input=path.read_text(), text=True, timeout=30))
        label, credentials = "worker", ""
        path.write_bytes(plan["files"]["worker.json"].encode())
        script = tmp/"provision-worker.sh"
        script.write_text(plan["files"][script.name])
        (tmp/"envarin-device").symlink_to(binary)
        (tmp/"envarin-cli").symlink_to(tmp/"cli")
        runtime.update(ENVARIN_DEVICE_PROFILE=str(path), ENVARIN_DEVICE_PROFILE_SHA256=plan["digest"])

        def provision():
            return sp.check_output(["/bin/sh", script], env={"ENVARIN_DEVICE_PROFILE":str(path)},
                                   stdin=sp.DEVNULL, text=True, timeout=35).strip()

        pin = provision()
        contact = json.loads((directory/"device.public").read_bytes())
        if not pin or pin != provision() or contact != json.loads((directory/"device.public").read_bytes()):
            raise RuntimeError("Device changed across restarts")
        key = dict(pin=pin, contact=contact)
        print("PASS  Flutter device plan, pinned SoftHSM bootstrap and stable device after restart")
    else:
        directory = tmp / "leased"
        label, credentials = "laptop", secrets.token_urlsafe(24)+"\n"
        membership.vault(binary, directory, secrets.token_urlsafe(24), credentials.strip())
        command = {"op":"config","operation":{"type":"deploy","request":{"action":"key"}}}
        result = sp.run([binary, "vault", "member", "project", directory, label],
                        text=True, input=credentials+json.dumps(command)+"\n", check=True, capture_output=True)
        key = json.loads(result.stdout)["ok"]
    metadata = dict(key, binding=lab.settings["binding"],
                    profile=base64.b64encode(lab.profile.read_bytes()).decode())
    if attested_device:
        import trust_lab
        trust_lab.prepare(lab, client, tmp, issuer, api)
        t = lab.settings["trust"]
        metadata["trust"] = {k:t[k] for k in ("keys","reserve","old","new")}
        runtime.update(ENVARIN_QUOTE_HELPER=t["helper"], ENVARIN_AK="0x81000012", ENVARIN_PCRS="7")
    print(json.dumps(metadata), file=peer.stdin, flush=True)
    release = json.loads(line())
    def launch(action, *args):
        return sp.run([tmp/"cli", "workload", action, directory, label, issuer, api, "lab-leased",
                       release["id"], release["receipt"], str(uuid.uuid4()), *args],
                      env=runtime, input=credentials, capture_output=True, text=True, timeout=65)
    if launch("run", "--", sys.executable, "-c", "pass").returncode == 0:
        raise RuntimeError("Ordinary execution accepted a leased release")
    result = launch("run-leased", lab.profile, "--", sys.executable, lab.program, str(lab.port))
    if result.returncode or result.stdout.strip()!="succeeded" or result.stderr:
        raise RuntimeError("Projected login or leased process failed")
    if lab.db.execute("SELECT count(*) FROM pg_roles WHERE rolname LIKE 'v-%'").fetchone()[0]:
        raise RuntimeError("Leased role still present")
    print("CLEAN",file=peer.stdin,flush=True)
    if attested_device:
        if line() != "DRIFT":
            raise RuntimeError("Missing attestation check")
        # Change the PCR after a leased job starts. Reauthorization must
        # stop the direct child and clean up its database lease.
        marker = tmp/"started"
        child = 'import os,sys,time;open(sys.argv[1],"x").write(str(os.getpid()));time.sleep(60)'
        with sp.Popen([tmp/"cli","workload","run-leased",directory,label,issuer,api,"lab-leased",
                       release["id"],release["receipt"],str(uuid.uuid4()),lab.profile,"--",
                       sys.executable,"-c",child,marker], env=runtime, stdin=sp.DEVNULL,
                      stdout=sp.PIPE,stderr=sp.PIPE) as process:
            try:
                for _ in range(200):
                    if marker.exists() or process.poll() is not None:
                        break
                    time.sleep(.1)
                if not marker.exists():
                    raise RuntimeError("Attested workload did not start")
                lab.drift()
                output, _ = process.communicate(timeout=40)
                if process.returncode != 1 or output:
                    raise RuntimeError("Measurement drift did not stop the workload")
            finally:
                if process.poll() is None:
                    process.terminate()
        try:
            os.kill(int(marker.read_text()), 0)
        except ProcessLookupError:
            pass
        else:
            raise RuntimeError("Leased child survived suspension")
        if lab.db.execute("SELECT count(*) FROM pg_roles WHERE rolname LIKE 'v-%'").fetchone()[0]:
            raise RuntimeError("Credential cleanup failed on suspension")
        if launch("fetch").returncode == 0:
            raise RuntimeError("Suspended device accepted")
        path, directory = Path(t["profile"]), Path(t["directory"])
        plan = json.loads(sp.check_output(
            ["dart", "run", "tool/check_server.dart", "--device-plan", issuer, api, ORIGIN],
            cwd=client/"apps/flutter", input=path.read_text(), text=True, timeout=30))
        path.write_bytes(plan["files"]["worker.json"].encode())
        script.write_text(plan["files"][script.name])
        runtime.update(ENVARIN_DEVICE_PROFILE=str(path), ENVARIN_DEVICE_PROFILE_SHA256=plan["digest"],
                       ENVARIN_AK="0x81000011", ENVARIN_VERIFIER_HELPER=t["verifier"])
        pin = provision()
        contact = json.loads((directory/"device.public").read_bytes())
        print(json.dumps(dict(pin=pin,contact=contact,verifier=lab.bind_ci(pin),pins=lab.cert_pins())),file=peer.stdin,flush=True)
        recovered = json.loads(line())
        lab.install_ci(recovered.pop("config"))
        if launch("fetch").returncode == 0:
            raise RuntimeError("Replacement accepted retired release")
        release = recovered
        for _ in range(5):
            if launch("fetch").returncode == 0:
                break
            time.sleep(.5)
        else:
            raise RuntimeError("Recovery with customer verifier failed")
        lab.stale_crl()
        if launch("fetch").returncode == 0:
            raise RuntimeError("Stale manufacturer CRL accepted")
        print("RECOVERED",file=peer.stdin,flush=True)
        print("PASS  Independent mTLS verification, certificate report and stale CRL denial")
        print("PASS  Flutter TPM quotes, silence and drift suspension, pinned replacement and reissue")
    if line()!="LEASE_OK":
        raise RuntimeError("Invalid signed lease report")
    print("PASS  Flutter approval, Kubernetes identity, Vault renewal, role removal and encrypted cleanup report")


def direct_checks(peer,line,issuer,api,passwords,binary,tmp):
    if line()!="DIRECT":
        raise RuntimeError("Missing stored rotation")
    directory,home=tmp/"workload",tmp/"direct"
    unlock=secrets.token_urlsafe(24)
    membership.vault(binary,directory,secrets.token_urlsafe(24),unlock)
    binding=str(uuid.uuid4())
    authority=client/"integrations/rotation"
    sp.run([sys.executable,authority/"api_keys.py","init",home,binding],check=True,capture_output=True)
    adapter=[sys.executable,str(Path(__file__).with_name("rotation_adapter.py").resolve()),str(authority),str(home)]
    def invoke(op,cycle="-",**extra):
        result=sp.run(adapter,input=json.dumps(dict(op=op,cycle=cycle,binding=binding,**extra)),
                      text=True,capture_output=True,check=True)
        return json.loads(result.stdout)
    initial=invoke("inspect")
    def reply(data):
        print(data,file=peer.stdin,flush=True)
    reply(json.dumps({"binding":binding,"value":initial["value"]}))
    scope=json.loads(line())
    request_data={"op":"config","operation":{"type":"deploy","request":{"action":"key"}}}
    result=sp.run([binary,"vault","member","project",directory,"laptop"],
                  text=True,input=unlock+"\n"+json.dumps(request_data)+"\n",check=True,capture_output=True)
    key=json.loads(result.stdout)["ok"]
    public=tmp/"contact"
    public.write_text(json.dumps(key["contact"]))
    targets=[dict(set=scope[k],id=str(uuid.uuid4()),instances=[str(uuid.uuid4())],client="lab-deployer",
                  subject="00000000-0000-4000-8000-000000000002",pin=key["pin"],public_key=str(public),rollout=adapter)
             for k in ("set","consumer")]
    item=dict(binding=binding,set=scope["set"],entry=scope["entry"],provider=adapter,targets=targets)
    policy=tmp/"direct.json"
    policy.write_text(json.dumps(dict(project=scope["project"],environment=scope["environment"],max_age_seconds=86400,secrets=[item])))
    cli=tmp/"cli"
    host=tmp/"host"
    for src,out in [("envarin",cli),("rotation_host",host)]:
        sp.run(["dart","compile","exe",f"apps/cli/bin/{src}.dart","-o",out],cwd=client,check=True)
    def pair():
        p=sp.Popen([host,policy,"desktop"],stdout=sp.PIPE,text=True)
        try:
            code=p.stdout.readline().strip()
            port=int(code.split(".")[1])
            probe=request.Request(f"http://127.0.0.1:{port}/rotation",method="OPTIONS",
                                  headers={"Origin":"https://unrelated.invalid"})
            try:
                with run.HTTP.open(probe,timeout=5):
                    raise RuntimeError("Unexpected browser access to desktop adapter")
            except error.HTTPError as ex:
                if ex.code!=403 or ex.headers.get("Access-Control-Allow-Origin"):
                    raise RuntimeError("Missing origin restriction") from ex
            reply(code)
            return p
        except BaseException:
            p.terminate()
            p.wait()
            raise
    p=pair()
    try:
        releases=json.loads(line())
        def check_instance(i,match):
            t=targets[i]
            r=releases[t["id"]]
            dispatch=json.loads((home/r["release"]).read_text())
            if dispatch["receipt"]!=r["receipt"] or dispatch["set"]!=t["set"]:
                raise RuntimeError("Invalid rollout")
            replacement=invoke("prepare",dispatch["cycle"],previous=initial["version"])
            result=sp.run([cli,"workload","check",directory,"laptop",issuer,api,"lab-deployer",
                           r["release"],r["receipt"],t["instances"][0]],input=unlock+"\n"+passwords["LAB_DEPLOYER_SECRET"]+"\n",
                          env={"ENVARIN_POC_DEVICE":str(binary),"DIRECT_FIXTURE":(replacement if match else initial)["value"]},
                          capture_output=True,text=True,timeout=30)
            if result.returncode!=(0 if match else 2):
                raise RuntimeError("Unexpected workload adoption")
        check_instance(0,True)
        check_instance(1,False)
        reply("MIXED")
        if line()!="RECHECK" or invoke("inspect")["version"]!=initial["version"]:
            raise RuntimeError("Premature retirement")
        check_instance(1,True)
        reply("MATCHED")
        if line()!="INVALIDATE":
            raise RuntimeError("Missing second retirement check")
        check_instance(1,False)
        reply("CHANGED")
        if line()!="REPAIR" or invoke("inspect")["version"]!=initial["version"]:
            raise RuntimeError("Stale deployment evidence accepted")
        check_instance(1,True)
        reply("RESTORED")
        if line()!="RECONNECT" or invoke("inspect")["version"]==initial["version"]:
            raise RuntimeError("Missing retirement")
        p.terminate()
        p.wait()
        p=pair()
        if line()!="DIRECT_OK":
            raise RuntimeError("Unverified retirement")
    finally:
        p.terminate()
        p.wait()


def rotation_checks(peer, line, issuer, api, passwords, binary, worker, tmp):
    directory, home = tmp / "rotator", tmp / "managed"
    unlock = secrets.token_urlsafe(24)
    membership.vault(binary, directory, secrets.token_urlsafe(24), unlock)
    binding = str(uuid.uuid4())
    authority = client / "integrations/rotation"
    sp.run([sys.executable,authority / "api_keys.py","init",home,binding],check=True,capture_output=True)
    data = {"op":"config","operation":{"type":"deploy","request":{"action":"key"}}}
    key = sp.run([binary, "vault", "member", "project", directory, "laptop"],
                 input=unlock+"\n"+json.dumps(data)+"\n", text=True,capture_output=True,check=True)
    print(json.dumps({**json.loads(key.stdout)["ok"],"binding":binding}),file=peer.stdin,flush=True)
    adapter = [sys.executable,str(Path(__file__).with_name("managed_adapter.py").resolve()),str(authority),str(home)]
    policy = tmp / "policy.json"
    manifest = json.dumps({**json.loads(line()),"binding":binding,"provider":adapter,"rollout":adapter,
                           "instances":[str(uuid.uuid4())],"max_age_seconds":86400,"emergency":True})
    policy.write_text(manifest)
    print(manifest,file=peer.stdin,flush=True)
    job = json.loads(line())
    args=[directory,"laptop",issuer,api,"lab-agent",job["set"],job["environment"],job["binding"],job["owner"],"rotate"]
    env={**os.environ,"ENVARIN_POC_DEVICE":str(binary),"ENVARIN_ROTATION_CONTROL":"1"}
    sp.run([worker,"init",*args,str(job["revision"]),job["anchor"],"0","0"],
           env=env,input=unlock+"\n",text=True,capture_output=True,check=True)
    for expected in ["retry","verified","scheduled","cancelled","verified","consistent"]:
        if line()!="POLL":
            raise RuntimeError("Missing rotation poll")
        result=sp.run([worker,"once",*args,policy],env=env,input=unlock+"\n"+passwords["LAB_AGENT_SECRET"]+"\n",
                      text=True,capture_output=True,timeout=60)
        if result.returncode!=(2 if expected=="retry" else 0) or json.loads(result.stdout)["status"]!=expected:
            raise RuntimeError("Unexpected rotation outcome for "+expected)
        if "report unavailable" in result.stderr or binding in result.stdout:
            raise RuntimeError("Rotation telemetry failed")
        print(expected,file=peer.stdin,flush=True)
    if line()!="ROTATED":
        raise RuntimeError("Missing rotation retirement")


def test(issuer, api, passwords):
    if lease_fixture:
        jwt = federation_test.fixture(actions)
        federation_test.exchange(issuer, "lab-schema", jwt, True)
        federation_test.exchange(issuer, "lab-schema", jwt, False)
        print("PASS  Flutter plan and single-use GitHub Actions OIDC fixture")
    for origin in [ORIGIN, "http://127.0.0.1:8149"]:
        req = request.Request(api + "/v1/me", method="OPTIONS", headers={
            "Origin": origin, "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization,x-envarin-relationship"})
        try:
            response = run.HTTP.open(req, timeout=5)
        except error.HTTPError as ex:
            response = ex
        with response:
            allowed = response.headers.get("Access-Control-Allow-Origin")
            if allowed != (ORIGIN if origin == ORIGIN else None):
                raise ValueError("Unexpected CORS response")
    ext = "dylib" if sys.platform == "darwin" else "so"
    library = client / f"target/release/libenvarin_bridge.{ext}"
    with sp.Popen(["dart", "run", "tool/check_server.dart", issuer, api, ORIGIN],
                  cwd=client / "apps/flutter", env={**os.environ, "ENVARIN_POC_LIBRARY": str(library),
                    "ENVARIN_POC_DEVICE":str(client/"target/release/envarin-device"), "LAB_ISSUER":issuer, "ENVARIN_TEST_LEASE":"1" if lease_fixture else "0"},
                  stdin=sp.PIPE, stdout=sp.PIPE, text=True) as peer:
        # A buffered read can consume a job and its following POLL together.
        # Apply the timeout to complete lines, not descriptor readiness.
        messages = Queue()
        def receive():
            for message in peer.stdout:
                messages.put(message.strip())
            messages.put(None)
        reader = Thread(target=receive, daemon=True)
        reader.start()
        def line():
            try:
                value = messages.get(timeout=90)
            except Empty:
                raise TimeoutError("Client stopped responding") from None
            if value is None:
                raise RuntimeError("Client exited unexpectedly")
            return value
        try:
            password = passwords["LAB_OWNER_PASSWORD"]
            membership.authorize(issuer, line(), password, "lab-owner")
            fragment = membership.authorize(issuer, line(), password, "lab-owner", web_origin=ORIGIN)
            print(fragment, file=peer.stdin, flush=True)
            for role in ("partner", "member"):
                membership.authorize(issuer, line(), passwords[f"LAB_{role.upper()}_PASSWORD"], f"lab-{role}")
            if line()!="WORKLOAD":
                raise RuntimeError("Missing workload enrollment request")
            deployment_checks(peer,line,issuer,api,passwords)
            if line()!="AGENT":
                raise RuntimeError("Missing Flutter enrollment request")
            agent_checks(peer,line,issuer,api,passwords)
            if line() != "PASS" or peer.wait(timeout=15):
                raise RuntimeError("Client integration failed")
            print("PASS  Flutter PKCE, enrollment, continuous coverage, verified custodian exercise, customer recovery, supplier replacement, access reissue, encrypted revisions, independent verification, supplier proposals, masked review, write-only status, automatic redistribution, change review, approval, publication, history, comparison, governed rollback, live and pinned references, schema layers, strict readiness, workload enrollment, encrypted bundles, signed runtime checks, delegation, signed health, revocation, project audit replay, witness coverage, signed evidence packages, recertification, escalation, automatic suspension, grant retirement, scheduled and emergency rotation, reconciliation, direct rotation with two releases and lost retirement recovery")
        finally:
            if peer.poll() is None:
                peer.kill()


if __name__ == "__main__":
    protected_device = "--protected-device" in sys.argv[2:]
    attested_device = "--attested-device" in sys.argv[2:]
    if attested_device and not protected_device:
        sys.exit("--attested-device requires --protected-device")
    if protected_device and "--workload-identity" not in sys.argv[2:]:
        sys.exit("--protected-device requires --workload-identity")
    client = Path(sys.argv[1]).resolve()
    sp.run(["cargo","build","--locked","--release","--bin","envarin-device","-p","envarin-core"],cwd=client,check=True)
    sp.run(["dart","pub","get","--enforce-lockfile"],cwd=client / "apps/agent",check=True)
    sp.run(["dart","pub","get","--enforce-lockfile"],cwd=client / "apps/cli",check=True)
    lease_fixture = None
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(run.ui_realm(tmp, ORIGIN))
        run.SECRETS["LAB_REALM_FILE"] = str(path)
        if "--workload-identity" in sys.argv[2:]:
            import federation_test
            from federation.clients import configure
            from cryptography.hazmat.primitives.asymmetric import rsa
            with federation_test.leased_realm(client) as lease_fixture:
                realm = json.loads(path.read_text())
                lab = json.loads((lease_fixture.home/"lease-realm.json").read_text())
                deployer = next(c for c in realm["clients"] if c["clientId"]=="lab-deployer")
                realm["clients"].append(dict(deployer,clientId="lab-leased"))
                realm["users"].append(next(u for u in lab["users"] if u.get("serviceAccountClientId")=="lab-leased"))
                plan = sp.check_output(["dart","run","tool/check_server.dart","--federation-plan"],
                                       cwd=client/"apps/flutter",text=True)
                configure(realm,json.loads(plan))
                # Test keys replace external discovery only in the disposable realm.
                actions = rsa.generate_private_key(public_exponent=65537,key_size=2048)
                for provider in realm["identityProviders"]:
                    cfg = provider["config"]
                    cfg.pop("jwksUrl")
                    cfg["useJwksUrl"]="false"
                    cfg["publicKeySignatureVerifier"] = (federation_test.public(actions) if provider["alias"]=="actions"
                        else lab["identityProviders"][0]["config"]["publicKeySignatureVerifier"])
                path.write_text(json.dumps(realm))
                run.run(client, False, workspace=True, ui_origin=ORIGIN, on_workspace=test)
        else:
            run.run(client, False, workspace=True, ui_origin=ORIGIN, on_workspace=test)
