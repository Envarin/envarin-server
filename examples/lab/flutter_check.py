"""Integration with both PKCE clients and a disposable Quarkus workspace."""
import os
import json
import secrets
from pathlib import Path
import select
import subprocess as sp
import sys
import tempfile
from urllib import request, error

import membership
import run

ORIGIN = "http://127.0.0.1:8148"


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


def test(issuer, api, passwords):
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
                  cwd=client / "apps/flutter", env={**os.environ, "ENVARIN_POC_LIBRARY": str(library)},
                  stdin=sp.PIPE, stdout=sp.PIPE, text=True) as peer:
        def line():
            if not select.select([peer.stdout], [], [], 90)[0]:
                raise TimeoutError("Client stopped responding")
            return peer.stdout.readline().strip()
        try:
            password = passwords["LAB_OWNER_PASSWORD"]
            membership.authorize(issuer, line(), password, "lab-owner")
            fragment = membership.authorize(issuer, line(), password, "lab-owner", web_origin=ORIGIN)
            print(fragment, file=peer.stdin, flush=True)
            for role in ("partner", "member"):
                membership.authorize(issuer, line(), passwords[f"LAB_{role.upper()}_PASSWORD"], f"lab-{role}")
            if line()!="AGENT":
                raise RuntimeError("Missing Flutter enrollment request")
            agent_checks(peer,line,issuer,api,passwords)
            if line() != "PASS" or peer.wait(timeout=15):
                raise RuntimeError("Client integration failed")
            print("PASS  Flutter PKCE, enrollment, encrypted revisions, independent verification, change review, approval, publication, history, comparison, governed rollback, live and pinned references, delegation, signed health and revocation")
        finally:
            if peer.poll() is None:
                peer.kill()


if __name__ == "__main__":
    client = Path(sys.argv[1]).resolve()
    sp.run(["cargo","build","--locked","--release","--bin","envarin-device","-p","envarin-core"],cwd=client,check=True)
    sp.run(["dart","pub","get","--enforce-lockfile"],cwd=client / "apps/agent",check=True)
    with tempfile.TemporaryDirectory() as tmp:
        run.SECRETS["LAB_REALM_FILE"] = run.ui_realm(tmp, ORIGIN)
        run.run(client, False, workspace=True, ui_origin=ORIGIN, on_workspace=test)
