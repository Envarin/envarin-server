"""Start overdue and drop one successful retirement reply to exercise recovery."""
import json
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, sys.argv[1])
from managed_keys import exchange

home = Path(sys.argv[2])
request = json.load(sys.stdin)
if request["op"] == "inspect":
    with sqlite3.connect(home / "authority.db") as db:
        db.execute("UPDATE credentials SET activated=activated-172800 WHERE cycle IS NULL AND activated>unixepoch()-86400")
reply = exchange(home, request)
if request["op"] == "retire" and not (home / "dropped").exists():
    (home / "dropped").touch()
    sys.exit(1)
print(json.dumps(reply))
