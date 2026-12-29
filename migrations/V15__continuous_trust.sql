-- Service operations reuse the challenge protocol. Scope may be a release,
-- a job, a schema grant or a reader. No live session survives recovery.
TRUNCATE quote_challenge;
ALTER TABLE quote_challenge DROP CONSTRAINT quote_challenge_release_id_fkey;
CREATE TABLE trust_seen (
    policy uuid PRIMARY KEY REFERENCES workload_trust(id),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE VIEW trust_current AS
SELECT t.*, coalesce(t.evidence->'fields'->>12,'workload') AS kind,
    coalesce(s.observed_at,to_timestamp(t.recorded_us::double precision/1000000))
        + nullif(t.evidence->'fields'->>13,'0')::int*interval '1 second' AS deadline
FROM (SELECT DISTINCT ON (environment_id,target_id) * FROM workload_trust
      ORDER BY environment_id,target_id,ordinal DESC) t
LEFT JOIN trust_seen s ON t.id=s.policy;

-- Neither a stale monitor nor a change of purpose can silently reopen a slot.
CREATE FUNCTION trust_guard() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE
    f jsonb:=NEW.evidence->'fields';
    k text:=coalesce(f->>12,'workload');
BEGIN
    IF EXISTS (SELECT FROM trust_current WHERE environment_id=NEW.environment_id
               AND target_id=NEW.target_id AND kind<>k)
    THEN RAISE EXCEPTION 'Cannot change trust purpose'; END IF;
    IF k<>'workload' AND NEW.state='active' AND EXISTS (
        SELECT FROM trust_current WHERE project_id=NEW.project_id AND kind=k
        AND (k='witness' OR environment_id=NEW.environment_id)
        AND (environment_id,target_id)<>(NEW.environment_id,NEW.target_id)
        AND evidence->'fields'->>5=f->>5 AND evidence->'fields'->>6=f->>6)
    THEN RAISE EXCEPTION 'Duplicate machine identity'; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER trust_guard BEFORE INSERT ON workload_trust FOR EACH ROW EXECUTE FUNCTION trust_guard();

CREATE OR REPLACE FUNCTION trust_allowed(env uuid, target uuid, client text, service uuid, pin text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT NOT EXISTS(SELECT FROM trust_current WHERE environment_id=env AND kind='workload')
    OR coalesce((SELECT state='active' AND (deadline IS NULL OR deadline>clock_timestamp())
        AND evidence->'fields'->>5=client AND evidence->'fields'->>6=service::text AND evidence->'fields'->>7=pin
        FROM trust_current WHERE environment_id=env AND target_id=target AND kind='workload'),false)
$$;

CREATE FUNCTION trust_sweep() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE
    candidate record;
    f jsonb;
    total integer:=0;
BEGIN
    FOR candidate IN SELECT id,environment_id FROM trust_current
        WHERE state='active' AND deadline<=clock_timestamp() ORDER BY project_id,environment_id LIMIT 128
    LOOP
        PERFORM 1 FROM project_environment WHERE id=candidate.environment_id FOR UPDATE SKIP LOCKED;
        IF NOT FOUND THEN CONTINUE; END IF;
        SELECT evidence->'fields' INTO f FROM trust_current WHERE id=candidate.id
            AND state='active' AND deadline<=clock_timestamp();
        IF NOT FOUND THEN CONTINUE; END IF;
        f:=jsonb_set(jsonb_set(f,'{4}',f->3),'{3}',to_jsonb(gen_random_uuid()));
        IF trust_append(jsonb_build_object('actor','monitor','reason','silence','fields',f),'suspended')
            THEN total:=total+1;
        END IF;
    END LOOP;
    RETURN total;
END $$;
REVOKE ALL ON FUNCTION trust_sweep() FROM PUBLIC;

-- Cached results and delegated grants must stop being usable as soon as the
-- signing machine is suspended, replaced or overdue, even between sweeps.
CREATE FUNCTION machine_allowed(env uuid, purpose text, client text, principal uuid, pin text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT NOT EXISTS (SELECT FROM trust_current WHERE environment_id=env AND kind=purpose)
        OR EXISTS (SELECT FROM trust_current WHERE environment_id=env AND kind=purpose
            AND state='active' AND (deadline IS NULL OR deadline>clock_timestamp())
            AND evidence->'fields'->>5=client AND evidence->'fields'->>6=principal::text
            AND evidence->'fields'->>7=pin)
$$;
CREATE OR REPLACE FUNCTION job_allowed(j agent_job) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT j.retired_at IS NULL AND service_allowed(j.environment_id,j.issuer,j.subject,j.client_id)
       AND machine_allowed(j.environment_id,'agent',j.client_id,j.subject,j.packet->'context'->>10)
       AND (j.machine IS NULL OR service_allowed(j.environment_id,j.issuer,
          (j.packet->'context'->>7)::uuid,j.packet->'context'->>6))
$$;
CREATE OR REPLACE FUNCTION pipeline_allowed(g schema_pipeline) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT service_allowed(g.environment_id,g.issuer,g.subject,g.client_id)
       AND machine_allowed(g.environment_id,'ci',g.client_id,g.subject,g.packet->'context'->>5)
       AND (g.authority IS NULL OR EXISTS (SELECT FROM agent_job j WHERE j.receipt=g.authority AND job_allowed(j)))
$$;
