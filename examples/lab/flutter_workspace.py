"""Start a disposable connected Flutter lab on random loopback ports."""
import argparse
import functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import threading
from urllib.request import urlopen

import run


class Static(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


def workload_file(directory, secret):
    path = Path(directory) / "lab-deployer.secret"
    with path.open("x") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(secret + "\n")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--macos", action="store_true", help="Also build the local macOS app")
    parser.add_argument("--workload", action="store_true", help="Provide a private temporary lab-deployer credential file for the workload CLI")
    parser.add_argument("--check", action="store_true", help="Exercise the build and stop without displaying passwords")
    args = parser.parse_args()
    if not args.check and not (sys.stdin.isatty() and sys.stdout.isatty()):
        parser.error("Use a private terminal for temporary lab credentials")
    client = args.client.resolve()
    app = client / "apps/flutter/build"
    handler = functools.partial(Static, directory=str(app / "connected-web"))
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        run.SECRETS["LAB_REALM_FILE"] = run.ui_realm(tmp, origin)

        def start(issuer, api, passwords):
            settings = Path(tmp) / "flutter.env"
            settings.write_text(f"ENVARIN_ISSUER={issuer}\nENVARIN_API_URL={api}\nENVARIN_WEB_ORIGIN={origin}\n")
            for target in (["web", "macos"] if args.macos else ["web"]):
                sp.run(["./scripts/ui.sh", target], cwd=client, check=True,
                       env={**os.environ, "ENVARIN_UI_ENV": str(settings)})
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                with urlopen(origin + "/main.dart.js", timeout=10) as response:
                    data = response.read()
                    if not all(url.encode() in data for url in (issuer, api, origin)):
                        raise ValueError("Missing compiled workspace URL")
                if args.check:
                    print("PASS  Connected web build and disposable service URLs")
                    return
                print("Open", origin + "/")
                if args.macos:
                    print("Desktop app", app / "macos/Build/Products/Release/Envarin Lab.app")
                print("Use only test data. These accounts and this database are temporary.")
                for role in ("owner", "partner", "member"):
                    print("lab-" + role, passwords["LAB_" + role.upper() + "_PASSWORD"])
                if args.workload:
                    print("Workload issuer", issuer)
                    print("Workload API", api)
                    print("Temporary lab-deployer client secret file", workload_file(tmp, passwords["LAB_DEPLOYER_SECRET"]))
                input("Press Return here to stop the workspace and remove the disposable database. ")
            finally:
                server.shutdown()

        run.run(client, False, workspace=True, ui_origin=origin, on_workspace=start)


if __name__ == "__main__":
    main()
