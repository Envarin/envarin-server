-- Keep one immutable enrollment for every pair of keys. Only owner-signed
-- staging and attested promotion may retain that same pair on the same target.
DROP INDEX trust_device;
DROP INDEX trust_ak;
CREATE UNIQUE INDEX trust_device ON workload_trust(environment_id,(evidence->'fields'->>7))
    WHERE state='active' AND NOT (evidence ? 'reason');
CREATE UNIQUE INDEX trust_ak ON workload_trust(environment_id,(evidence->'fields'->>8))
    WHERE state='active' AND NOT (evidence ? 'reason');

CREATE OR REPLACE VIEW trust_current AS
SELECT t.*, coalesce(t.evidence->'fields'->>12,'workload') AS kind,
    least(to_timestamp((t.evidence->'fields'->>17)::double precision),
        coalesce(s.observed_at,to_timestamp(coalesce((t.evidence->>'since_us')::bigint,
            t.recorded_us)::double precision/1000000))
        + nullif(t.evidence->'fields'->>13,'0')::int*interval '1 second') AS deadline
FROM (SELECT DISTINCT ON (environment_id,target_id) * FROM workload_trust
      ORDER BY environment_id,target_id,ordinal DESC) t
LEFT JOIN trust_seen s ON t.id=s.policy;

CREATE OR REPLACE FUNCTION trust_append(doc jsonb, status text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE
    f jsonb:=doc->'fields';
    p uuid:=(f->>0)::uuid;
    env uuid:=(f->>1)::uuid;
    target uuid:=(f->>2)::uuid;
    pos bigint;
    prev text;
    frame text[];
    prior workload_trust%ROWTYPE;
    old_fields jsonb;
BEGIN
    PERFORM 1 FROM project_environment WHERE id=env AND project_id=p FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT height+1,root INTO STRICT pos,prev FROM audit_cursor WHERE project_id=p FOR UPDATE;
    SELECT * INTO prior FROM workload_trust WHERE environment_id=env AND target_id=target
        ORDER BY ordinal DESC LIMIT 1;
    IF f->>4 IS DISTINCT FROM coalesce(prior.id::text,'initial') THEN RETURN false; END IF;
    old_fields:=prior.evidence->'fields';
    IF status='suspended' THEN
        IF prior.state IS DISTINCT FROM 'active' THEN RETURN false; END IF;
    ELSIF doc->>'reason' IN ('stage','promote') THEN
        -- A transition is never a replacement or a way out of suspension.
        IF NOT EXISTS (SELECT FROM trust_current WHERE id=prior.id AND state='active'
            AND (deadline IS NULL OR deadline>clock_timestamp())) THEN RETURN false; END IF;
        IF doc->>'reason'='stage' THEN
            IF jsonb_array_length(old_fields)<>15 OR jsonb_array_length(f)<>18
               OR (f-17-16-15-4-3) IS DISTINCT FROM (old_fields-4-3)
               OR old_fields->>14='-' OR (f->>17)::bigint<=extract(epoch FROM clock_timestamp())
               OR EXISTS (SELECT FROM workload_trust h WHERE h.environment_id=env AND h.target_id=target
                   AND h.evidence->'fields'->>7=f->>7 AND h.evidence->'fields'->>10=f->>15)
            THEN RETURN false; END IF;
            -- Staging alone must never reset the silence timer.
            doc:=doc || jsonb_build_object('since_us',prior.recorded_us);
        ELSE
            IF jsonb_array_length(old_fields)<>18 OR jsonb_array_length(f)<>15
               OR extract(epoch FROM clock_timestamp()) < (old_fields->>16)::bigint
               OR (f-4-3) IS DISTINCT FROM (jsonb_set(old_fields-17-16-15,'{10}',old_fields->15)-4-3)
            THEN RETURN false; END IF;
        END IF;
    ELSIF doc ? 'reason' OR jsonb_array_length(f)>15 OR EXISTS (
        SELECT FROM workload_trust t WHERE t.environment_id=env AND t.state='active'
        AND (t.evidence->'fields'->>7=f->>7 OR t.evidence->'fields'->>8=f->>8))
    THEN RETURN false; END IF;
    INSERT INTO workload_trust VALUES((f->>3)::uuid,p,env,target,pos,prev,
        (extract(epoch FROM clock_timestamp())*1000000)::bigint,status,doc);
    IF doc->>'reason'='stage' THEN
        INSERT INTO trust_seen(policy,observed_at)
        SELECT (f->>3)::uuid,observed_at FROM trust_seen WHERE policy=prior.id;
    ELSIF status='active' AND doc->>'reason'='promote' THEN
        -- Only this pending request may follow its own promotion. Leave
        -- UPDATE(policy) unavailable to the runtime database role.
        UPDATE quote_challenge SET policy=(f->>3)::uuid
        WHERE policy=prior.id AND nonce=doc->'evidence'->>'nonce'
            AND release_id=(doc->>'release')::uuid AND ticket_hash IS NULL
            AND expires_at>clock_timestamp();
        IF NOT FOUND THEN RAISE EXCEPTION 'Missing live promotion request'; END IF;
    END IF;
    SELECT fields INTO STRICT frame FROM trust_feed WHERE project_id=p AND ordinal=pos;
    UPDATE audit_cursor SET height=pos,
        root=encode(sha256(convert_to('envarin.poc/audit-v1|'||array_to_string(frame,'|'),'UTF8')),'hex')
        WHERE project_id=p;
    RETURN true;
END $$;
CREATE OR REPLACE FUNCTION trust_sweep() RETURNS integer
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
        IF trust_append(jsonb_build_object('actor','monitor','reason',
            CASE WHEN to_timestamp((f->>17)::double precision)<=clock_timestamp()
                 THEN 'update-expired' ELSE 'silence' END,'fields',f),'suspended')
            THEN total:=total+1;
        END IF;
    END LOOP;
    RETURN total;
END $$;
