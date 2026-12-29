"""Loopback rollout inbox and failure injection for the synthetic authority."""
import json
import os
from pathlib import Path
import sys
from uuid import UUID

os.umask(0o077)
sys.path.insert(0, sys.argv[1])
import api_keys

directory = Path(sys.argv[2])
request = json.load(sys.stdin)
op = request["op"]
if op == "deploy":
    release = str(UUID(request["release"]))
    assert set(request) == {"op", "cycle", "binding", "set", "target", "environment",
                            "instances", "release", "receipt"}
    inbox = directory / release
    if inbox.exists():
        assert json.loads(inbox.read_text()) == request
    else:
        inbox.write_text(json.dumps(request))
    result = dict(op=op, binding=request["binding"], cycle=request["cycle"], release=release, accepted=True)
else:
    result = api_keys.transact(directory, request)
    if op == "retire":
        # The provider committed. Lose the response and one verification read.
        (directory / "lost").touch()
        sys.exit(1)
    if op == "verify" and (directory / "lost").exists():
        (directory / "lost").unlink()
        result["previous_status"] = "unknown"
print(json.dumps(result))
