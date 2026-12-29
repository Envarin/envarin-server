"""Destructive cases run only on a fresh isolated database inside the disposable lab."""
from pathlib import Path
import base64
import json
import secrets
import sys
import subprocess as sp
from uuid import UUID, uuid4

import membership

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "recovery"))
import recover
import managed_drill


def denied(call):
    try:
        call()
    except recover.Rejected:
        return
    raise RuntimeError("Expected recovery rejection")


class Drill:
    def __init__(self, binary, temp, sql, project, witness_pin, reader):
        self.home = Path(temp)
        self.sql = sql
        self.reader = UUID(reader)
        self.device = binary
        self.deployment = str(uuid4())
        self.base = self.home / "base.enc"
        self.delta = self.home / "advance.enc"
        self.password = secrets.token_urlsafe(24)
        vault = self.home / "recovery"
        membership.vault(binary, str(vault), secrets.token_urlsafe(24), self.password)
        info = sp.run([binary, "vault", "member", "check", vault, "laptop"],
                      input=self.password+'\n{"op":"info"}\n', text=True, stdout=sp.PIPE, check=True)
        self.pin = json.loads(info.stdout)["ok"]["devices"][0]["fingerprint"]
        archive = self.home / "witness" / f"audit-laptop-{UUID(project)}.jsonl"
        if len(base64.b64decode(witness_pin, validate=True)) != 32:
            raise RuntimeError("Bad witness pin")
        self.common = ["--device", str(binary), "--deployment", self.deployment, "--pin", self.pin]
        self.private = ["--vault", str(vault), "--label", "laptop", "--witness", project, witness_pin, str(archive)]
        result = self.call("base", ["--output", str(self.base)])
        self.first = result["checkpoint"]
        self.managed = managed_drill.ManagedDrill(binary, self.home, sql, project, witness_pin, archive)
        if result["expired"] or b'"administration_event"' in self.base.read_bytes():
            raise RuntimeError("Invalid base")
        self.call("verify", ["--chain", str(self.base), "--latest", self.first])

    def call(self, operation, args, execute=None):
        private = [] if operation == "verify" else self.private
        return recover.run(recover.arguments([operation, *self.common, *private, *args]),
                           execute or self.sql, self.password)

    def complete(self):
        # A denial outside the project feed must survive as well.
        self.sql("UPDATE delivery_grant SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL")
        base = ["--chain", str(self.base), "--latest", self.first]
        next_point = self.call("advance", [*base, "--output", str(self.delta)])
        latest = next_point["checkpoint"]
        chain = ["--chain", str(self.base), str(self.delta), "--latest", latest]
        self.call("verify", chain)
        denied(lambda: self.call("verify", ["--chain", str(self.base), "--latest", latest]))
        denied(lambda: self.call("verify", ["--chain", str(self.delta), str(self.base), "--latest", latest]))
        damaged = self.home / "damaged.enc"
        raw = bytearray(self.delta.read_bytes())
        raw[len(raw)//2] ^= 1
        damaged.write_bytes(raw)
        denied(lambda: self.call("verify", ["--chain", str(self.base), str(damaged),
                                            "--latest", recover.digest(raw)]))
        def unexpected(_):
            raise RuntimeError("Accessed database before authentication")
        denied(lambda: self.call("restore", base, unexpected))
        denied(lambda: self.call("restore", [*base[:-1], latest], unexpected))

        target = "drill_" + uuid4().hex
        self.sql("CREATE DATABASE " + target)
        def local(query):
            return self.sql("\\connect " + target + "\n" + query)
        migrations = sorted((ROOT / "migrations").glob("V*.sql"), key=lambda p:int(p.name[1:].split("_")[0]))
        local("\n".join(p.read_text() for p in migrations))
        def expected_failure(query):
            try:
                local(query)
            except sp.CalledProcessError as error:
                if error.returncode == 3:  # psql ON_ERROR_STOP
                    raise recover.Rejected("Transaction rejected") from error
                raise

        # A destination changing a single restored value must abort before commit.
        local("""CREATE FUNCTION alter_copy() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN NEW.name := 'altered'; RETURN NEW; END $$;
                 CREATE TRIGGER alter_copy BEFORE INSERT ON project
                 FOR EACH ROW EXECUTE FUNCTION alter_copy();""")
        denied(lambda: self.call("restore", chain, expected_failure))
        if local("SELECT count(*) FROM organization") != "0":
            raise RuntimeError("Failed restore left partial data")
        local("DROP TRIGGER alter_copy ON project")
        restored = self.call("restore", chain, local)
        denied(lambda: self.call("restore", chain, expected_failure))
        if (restored["expired"] != 2 or restored["denials"] != next_point["denials"]
                or local(f"SELECT count(*) FROM audit_reader WHERE id='{self.reader}' AND revoked_at IS NOT NULL") != "1"
                or local("SELECT count(*) FROM delivery_grant WHERE revoked_at IS NULL") != "0"
                or local("SELECT count(*) FROM administration_event WHERE subject='aged'") != "2"
                or local("SELECT count(*) FROM selected_identity") != "0"):
            raise RuntimeError("Restoration revived stale evidence or access")
        # A restored server must be able to append after the imported sequence.
        before = int(local("SELECT height FROM audit_cursor"))
        local("""INSERT INTO administration_event(issuer,subject,action,resource_id,audit_nonce)
              SELECT issuer,subject::text,'witness-pulse',id,gen_random_uuid()
              FROM audit_reader WHERE revoked_at IS NULL LIMIT 1""")
        if int(local("""SELECT height FROM audit_cursor c JOIN audit_stream s
              ON s.project_id=c.project_id AND s.ordinal=c.height WHERE fields[6]='witness-pulse'""")) != before + 1:
            raise RuntimeError("Restored audit trigger missing")
        second = "managed_" + uuid4().hex
        self.sql("CREATE DATABASE " + second)
        def managed_target(query):
            return self.sql("\\connect " + second + "\n" + query)
        managed_target("\n".join(p.read_text() for p in migrations))
        self.managed.complete(managed_target)
        print("PASS  Encrypted incremental restore, rollback checkpoint, expiry, revocations, atomic failure, occupied target and audit continuity")
