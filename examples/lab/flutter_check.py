"""Integration with both PKCE clients and a disposable Quarkus workspace."""
import os
from pathlib import Path
import select
import subprocess as sp
import sys
import tempfile
from urllib import request, error

import membership
import run

ORIGIN = "http://127.0.0.1:8148"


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
            if line() != "PASS" or peer.wait(timeout=15):
                raise RuntimeError("Client integration failed")
            print("PASS  Flutter PKCE, enrollment, encrypted revisions, independent verification, sharing and revocation")
        finally:
            if peer.poll() is None:
                peer.kill()


if __name__ == "__main__":
    client = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        run.SECRETS["LAB_REALM_FILE"] = run.ui_realm(tmp, ORIGIN)
        run.run(client, False, workspace=True, ui_origin=ORIGIN, on_workspace=test)
