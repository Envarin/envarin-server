-- The first enrollment enables enforcement for the whole environment.
-- Every subsequent event supersedes exactly one deployment target.
CREATE TABLE workload_trust (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES project(id),
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    target_id uuid NOT NULL,
    ordinal bigint NOT NULL,
    previous text NOT NULL,
    recorded_us bigint NOT NULL,
    state text NOT NULL CHECK(state IN ('active','suspended')),
    evidence jsonb NOT NULL,
    UNIQUE(project_id,ordinal)
);
CREATE INDEX trust_latest ON workload_trust(environment_id,target_id,ordinal DESC);
CREATE UNIQUE INDEX trust_device ON workload_trust(environment_id,(evidence->'fields'->>7)) WHERE state='active';
CREATE UNIQUE INDEX trust_ak ON workload_trust(environment_id,(evidence->'fields'->>8)) WHERE state='active';

CREATE TABLE quote_challenge (
    nonce text PRIMARY KEY,
    policy uuid NOT NULL REFERENCES workload_trust(id),
    release_id uuid NOT NULL REFERENCES config_release(id),
    operation text NOT NULL,
    session_hash text NOT NULL,
    expires_at timestamptz NOT NULL,
    ticket_hash text UNIQUE
);
CREATE INDEX quote_expiry ON quote_challenge(expires_at);

CREATE VIEW trust_feed AS
SELECT a.project_id,a.ordinal,ARRAY[a.project_id::text,a.ordinal::text,a.previous,a.recorded_us::text,
    encode(sha256(convert_to(a.evidence->>'actor','UTF8')),'hex'),
    'workload-trust',a.id::text,a.environment_id::text,'-','0','-','-',
    encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),'-'] AS fields
FROM workload_trust a;

CREATE OR REPLACE VIEW audit_stream AS
    SELECT project_id,ordinal,fields FROM audit_feed
    UNION ALL SELECT project_id,ordinal,fields FROM audit_control
    UNION ALL SELECT project_id,ordinal,
        ARRAY['expired',project_id::text,ordinal::text,previous,original_time::text,
            environment_id::text,original_link,expired_by::text]
        FROM audit_index WHERE expired_by IS NOT NULL
    UNION ALL SELECT project_id,ordinal,fields FROM review_feed
    UNION ALL SELECT project_id,ordinal,fields FROM rotation_feed
    UNION ALL SELECT project_id,ordinal,fields FROM trust_feed;

CREATE FUNCTION trust_append(doc jsonb, status text) RETURNS boolean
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
BEGIN
    PERFORM 1 FROM project_environment WHERE id=env AND project_id=p FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT height+1,root INTO STRICT pos,prev FROM audit_cursor WHERE project_id=p FOR UPDATE;
    SELECT * INTO prior FROM workload_trust WHERE environment_id=env AND target_id=target
        ORDER BY ordinal DESC LIMIT 1;
    IF f->>4 IS DISTINCT FROM coalesce(prior.id::text,'initial')
       OR (status='suspended' AND prior.state IS DISTINCT FROM 'active')
       OR (status='active' AND EXISTS (SELECT FROM workload_trust t WHERE t.environment_id=env
           AND t.state='active' AND (t.evidence->'fields'->>7=f->>7 OR t.evidence->'fields'->>8=f->>8)))
    THEN RETURN false; END IF;
    INSERT INTO workload_trust VALUES((f->>3)::uuid,p,env,target,pos,prev,
        (extract(epoch FROM clock_timestamp())*1000000)::bigint,status,doc);
    SELECT fields INTO STRICT frame FROM trust_feed WHERE project_id=p AND ordinal=pos;
    UPDATE audit_cursor SET height=pos,
        root=encode(sha256(convert_to('envarin.poc/audit-v1|'||array_to_string(frame,'|'),'UTF8')),'hex')
        WHERE project_id=p;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION trust_append(jsonb,text) FROM PUBLIC;

CREATE FUNCTION trust_allowed(env uuid, target uuid, client text, service uuid, pin text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT NOT EXISTS(SELECT FROM workload_trust WHERE environment_id=env) OR coalesce((
        SELECT state='active' AND evidence->'fields'->>5=client
          AND evidence->'fields'->>6=service::text AND evidence->'fields'->>7=pin
        FROM workload_trust WHERE environment_id=env AND target_id=target
        ORDER BY ordinal DESC LIMIT 1),false)
$$;
