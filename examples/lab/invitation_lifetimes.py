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

    target(old + "\n" + scripts[23] + "\n" + scripts[24] + "\n" + scripts[25])
    recover.restore(target, legacy, streams, exercise=True)
    state, streams = recover.capture(run.sql)
    recover.restore(target, state, streams, exercise=True)
    # Opaque test markers isolate the database round trip from client cryptography.
    run.sql(scripts[24])
    run.sql("""UPDATE project SET recovery_required=true,continuity='{"marker":"sealed"}',
               recovery_request='{"kind":"restore"}',recovery_exercise='{"marker":"receipt"}';""")
    protected, streams = recover.capture(run.sql)
    recover.restore(target, protected, streams, exercise=True)
    run.sql(scripts[25])
    assert run.sql("SELECT recovery_request IS NULL FROM project") == 't'
    assert run.sql("SELECT count(*) FROM audit_stream WHERE fields[6]='recovery-covered'") == '1'
    run.sql("""UPDATE project SET recovery_schedule='{"days":7,"due":1}',
               recovery_request=jsonb_build_object('kind','restore','nonce',gen_random_uuid(),'expires','9999999999');""")
    assert run.sql("SELECT recovery_sweep(NULL)") == '0'
    run.sql("UPDATE project SET recovery_request=NULL")
    assert run.sql("SELECT recovery_sweep(NULL)") == '1'
    assert run.sql("SELECT recovery_sweep(NULL)") == '0'
    opened = run.sql("SELECT recovery_request->>'nonce' FROM project")
    run.sql("""UPDATE project SET recovery_request=recovery_request || '{"expires":"1"}'::jsonb""")
    assert run.sql("SELECT recovery_sweep(NULL)") == '0'
    run.sql("UPDATE project SET recovery_schedule=recovery_schedule-'retry'")
    assert run.sql("SELECT recovery_sweep(NULL)") == '1'
    assert run.sql("SELECT recovery_request->>'nonce' FROM project") != opened
    scheduled, frames = recover.capture(run.sql)
    recover.continuity(protected, scheduled)
    recover.validate_coverage(scheduled, frames)
    forged = dict(scheduled, project=[row.replace('sealed', 'changed') for row in scheduled["project"]])
    try:
        recover.validate_coverage(forged, frames)
    except recover.Rejected:
        pass
    else:
        raise AssertionError("Mismatched recovery material was accepted")
    recover.restore(target, scheduled, frames)
    assert target("SELECT recovery_schedule->>'days' FROM project") == '7'
    assert target("SELECT recovery_sweep(NULL)") == '0'
    assert target(deadline) == before
    assert target("""SELECT recovery_required AND recovery_request IS NULL
                     AND continuity->>'marker'='sealed' AND recovery_exercise->>'marker'='receipt'
                     FROM project;""") == 't'
    print("PASS  V22 and V23 rehearsals, V24 coverage, V25 schedule retained and pending approvals discarded")


if __name__ == "__main__":
    try:
        run.compose("up", "-d", "--wait", "db")
        test()
    finally:
        run.compose("down", "-v", "--timeout", "5")
