"""Disposable PostgreSQL test of invitation deadlines across V22 upgrade and restore."""
import sys
from pathlib import Path

import run

sys.path.insert(0, str(run.ROOT / "recovery"))
import recover


def test():
    scripts = {int(p.name[1:].split("__")[0]): p.read_text()
               for p in (run.ROOT / "migrations").glob("V*.sql")}
    old = "\n".join(scripts[n] for n in range(1, 23))
    run.sql(old)
    run.sql("""
        INSERT INTO organization(id,display_name) VALUES(gen_random_uuid(),'Test');
        INSERT INTO membership(id,issuer,subject,organization_id,display_name,root_pin,expires_at)
            SELECT gen_random_uuid(),'test','owner',id,'Owner',repeat('x',44),now()+interval '30 days' FROM organization;
        INSERT INTO organization_owner SELECT organization_id,id FROM membership;
        INSERT INTO member_device(id,membership_id,fingerprint,classical_pin,pq_pin,encryption_pin,evidence)
            SELECT gen_random_uuid(),id,'device','a','b','c','{}' FROM membership;
        INSERT INTO project SELECT gen_random_uuid(),organization_id,'Example' FROM organization_owner;
        INSERT INTO project_environment SELECT gen_random_uuid(),p.id,'Test',d.id FROM project p,member_device d;
        INSERT INTO project_invite(id,environment_id,issuer,subject)
            SELECT gen_random_uuid(),id,'test',gen_random_uuid() FROM project_environment;
    """)
    deadline = "SELECT expires_at FROM project_invite WHERE issuer='test';"
    before = run.sql(deadline)
    legacy, streams = recover.capture(run.sql)
    run.sql(scripts[23])
    run.sql("UPDATE project_invite SET state='accepted';")
    assert run.sql(deadline) == before
    run.sql("""
        INSERT INTO project_invite(id,environment_id,issuer,subject,expires_at,accept_until,access_days)
            SELECT gen_random_uuid(),id,'new',gen_random_uuid(),now()+interval '2 hours',now()+interval '2 hours',7
            FROM project_environment;
        UPDATE project_invite SET state='accepted' WHERE issuer='new';
        UPDATE project_invite SET accept_until=now()-interval '1 minute',state='verified' WHERE issuer='new';
    """)
    assert run.sql("""SELECT expires_at BETWEEN now()+interval '167 hours' AND now()+interval '168 hours'
                       FROM project_invite WHERE issuer='new'""") == 't'
    run.sql("CREATE DATABASE rehearsal;")

    def target(query):
        return run.sql("\\connect rehearsal\n" + query)

    target(old + "\n" + scripts[23])
    recover.restore(target, legacy, streams, exercise=True)
    state, streams = recover.capture(run.sql)
    recover.restore(target, state, streams)
    assert target(deadline) == before
    print("PASS  Legacy V22 deadlines, acceptance terms, V22 rehearsal and V23 restore")


if __name__ == "__main__":
    try:
        run.compose("up", "-d", "--wait", "db")
        test()
    finally:
        run.compose("down", "-v", "--timeout", "5")
