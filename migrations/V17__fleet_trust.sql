-- The signed catalog and every automatic decision share the project's witness.
CREATE TABLE fleet_event (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES project(id),
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    rollout uuid,
    action text NOT NULL CHECK(action IN ('baseline','group','rollout','wave','pause','resume','cancel','complete')),
    released int NOT NULL CHECK(released BETWEEN 0 AND 32),
    reason text NOT NULL,
    ordinal bigint NOT NULL,
    previous text NOT NULL,
    recorded_us bigint NOT NULL,
    evidence jsonb NOT NULL,
    UNIQUE(project_id,ordinal)
);
CREATE INDEX fleet_latest ON fleet_event(rollout,ordinal DESC);
CREATE INDEX fleet_scope ON fleet_event(environment_id,ordinal DESC);

CREATE VIEW fleet_feed AS
SELECT a.project_id,a.ordinal,ARRAY[a.project_id::text,a.ordinal::text,a.previous,a.recorded_us::text,
    encode(sha256(convert_to(a.evidence->>'actor','UTF8')),'hex'),
    'fleet-trust',a.id::text,a.environment_id::text,'-','0','-','-',
    encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),'-'] AS fields
FROM fleet_event a;

CREATE OR REPLACE VIEW audit_stream AS
    SELECT project_id,ordinal,fields FROM audit_feed
    UNION ALL SELECT project_id,ordinal,fields FROM audit_control
    UNION ALL SELECT project_id,ordinal,
        ARRAY['expired',project_id::text,ordinal::text,previous,original_time::text,
            environment_id::text,original_link,expired_by::text]
        FROM audit_index WHERE expired_by IS NOT NULL
    UNION ALL SELECT project_id,ordinal,fields FROM review_feed
    UNION ALL SELECT project_id,ordinal,fields FROM rotation_feed
    UNION ALL SELECT project_id,ordinal,fields FROM trust_feed
    UNION ALL SELECT project_id,ordinal,fields FROM fleet_feed;

CREATE FUNCTION fleet_record(env uuid, event uuid, plan_id uuid, op text, n int, why text, doc jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE p uuid; pos bigint; prev text; frame text[];
BEGIN
    SELECT project_id INTO STRICT p FROM project_environment WHERE id=env FOR UPDATE;
    SELECT height+1,root INTO STRICT pos,prev FROM audit_cursor WHERE project_id=p FOR UPDATE;
    INSERT INTO fleet_event VALUES(event,p,env,plan_id,op,n,why,pos,prev,
        (extract(epoch FROM clock_timestamp())*1000000)::bigint,doc) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT fields INTO STRICT frame FROM fleet_feed WHERE project_id=p AND ordinal=pos;
    UPDATE audit_cursor SET height=pos,
        root=encode(sha256(convert_to('envarin.poc/audit-v1|'||array_to_string(frame,'|'),'UTF8')),'hex')
        WHERE project_id=p;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION fleet_record(uuid,uuid,uuid,text,int,text,jsonb) FROM PUBLIC;

CREATE VIEW fleet_current AS
SELECT p.id AS rollout,p.environment_id,p.project_id,p.evidence->'fields' AS policy,
    p.evidence->'stages' AS stages,p.evidence->>'actor' AS signer,
    h.id AS head,h.action,h.reason,h.released,h.ordinal,
    to_timestamp(h.recorded_us::double precision/1000000) AS changed,
    jsonb_array_length(p.evidence->'stages') AS total
FROM fleet_event p CROSS JOIN LATERAL
    (SELECT * FROM fleet_event WHERE rollout=p.id ORDER BY ordinal DESC LIMIT 1) h
WHERE p.action='rollout';

CREATE VIEW fleet_members AS
SELECT r.rollout,r.environment_id,t.target_id,d.i AS position,d.stage,
    CASE WHEN t.state<>'active' OR t.deadline<=clock_timestamp() THEN 'unhealthy'
         WHEN d.i>r.released AND t.id=(d.stage->'fields'->>4)::uuid THEN 'queued'
         WHEN d.i<=r.released AND t.id=(d.stage->'fields'->>3)::uuid THEN 'staged'
         WHEN d.i<=r.released AND t.evidence->>'reason'='promote'
              AND t.evidence->'fields'->>4=d.stage->'fields'->>3 THEN 'promoted'
         ELSE 'replaced' END AS status,
    to_timestamp(t.recorded_us::double precision/1000000) AS since,s.observed_at
FROM fleet_current r CROSS JOIN LATERAL jsonb_array_elements(r.stages) WITH ORDINALITY d(stage,i)
JOIN trust_current t ON t.environment_id=r.environment_id AND t.target_id=(d.stage->'fields'->>2)::uuid
LEFT JOIN trust_seen s ON s.policy=t.id;

-- Lock in the same order as trust_append. Each batch succeeds or rolls back
-- as a unit. Subsequent waves require a fresh proof AFTER the soak interval.
CREATE FUNCTION fleet_tick(plan_id uuid) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE
    r fleet_current%ROWTYPE;
    m record;
    instant timestamptz;
    soak interval;
    timeout interval;
    through int;
    why text;
    ready boolean:=true;
    actor jsonb:=jsonb_build_object('actor','fleet-monitor');
BEGIN
    PERFORM 1 FROM project_environment WHERE id=(SELECT environment_id FROM fleet_event WHERE id=plan_id)
        FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN RETURN 0; END IF;
    SELECT * INTO r FROM fleet_current WHERE rollout=plan_id AND action IN ('rollout','wave','resume');
    IF NOT FOUND THEN RETURN 0; END IF;
    instant:=clock_timestamp();
    soak:=(r.policy->>8)::int*interval '1 second';
    timeout:=(r.policy->>9)::int*interval '1 second';
    IF instant>=to_timestamp((r.policy->>11)::bigint) THEN why:='window-expired';
    ELSIF NOT EXISTS (
        SELECT FROM project_environment e JOIN project p ON p.id=e.project_id
        JOIN organization o ON o.id=p.organization_id JOIN organization_owner a ON a.organization_id=o.id
        JOIN membership b ON b.id=a.membership_id JOIN member_device d ON d.membership_id=b.id
        WHERE e.id=r.environment_id AND e.owner_device=d.id AND d.fingerprint=r.signer
        AND p.archived_at IS NULL AND o.suspended_at IS NULL AND d.revoked_at IS NULL
        AND b.suspended_at IS NULL AND b.expires_at>instant)
    THEN why:='owner-inactive';
    END IF;
    FOR m IN SELECT * FROM fleet_members WHERE rollout=plan_id ORDER BY position LOOP
        EXIT WHEN why IS NOT NULL;
        IF m.status IN ('unhealthy','replaced') THEN why:=m.status;
        ELSIF m.status='staged' THEN
            ready:=false;
            IF instant>=r.changed+timeout THEN why:='promotion-timeout'; END IF;
        ELSIF m.status='promoted' THEN
            IF m.observed_at IS NULL OR m.observed_at<m.since+soak OR m.observed_at<instant-timeout
                OR (r.action='resume' AND m.observed_at<r.changed) THEN
                ready:=false;
                IF instant>=greatest(m.since,r.changed,coalesce(m.observed_at,m.since))+timeout
                    THEN why:='proof-timeout'; END IF;
            END IF;
        END IF;
    END LOOP;
    IF why IS NULL AND (NOT ready OR instant<to_timestamp((r.policy->>10)::bigint)) THEN RETURN 0; END IF;
    IF why IS NULL AND r.released=r.total THEN
        PERFORM fleet_record(r.environment_id,gen_random_uuid(),plan_id,'complete',r.total,'verified',actor);
        RETURN 1;
    END IF;
    IF why IS NULL THEN
        through:=least(r.total,CASE WHEN r.released=0 THEN (r.policy->>6)::int
                        ELSE r.released+(r.policy->>7)::int END);
        BEGIN
            FOR i IN r.released..(through-1) LOOP
                IF NOT trust_append((r.stages->i)||jsonb_build_object('actor',r.signer,
                    'reason','stage','fleet',plan_id),'active') THEN
                    RAISE EXCEPTION 'Stale fleet stage' USING ERRCODE='P1701';
                END IF;
            END LOOP;
            PERFORM fleet_record(r.environment_id,gen_random_uuid(),plan_id,'wave',through,
                CASE WHEN r.released=0 THEN 'canary' ELSE 'batch' END,actor);
            RETURN 1;
        EXCEPTION WHEN SQLSTATE 'P1701' THEN why:='stage-conflict';
        END;
    END IF;
    PERFORM fleet_record(r.environment_id,gen_random_uuid(),plan_id,'pause',r.released,why,actor);
    RETURN 1;
END $$;
REVOKE ALL ON FUNCTION fleet_tick(uuid) FROM PUBLIC;
