-- The encrypted owner journal is also the outbox for external operations.
CREATE TABLE secret_rotation (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES project(id),
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    set_id uuid NOT NULL REFERENCES config_set(id),
    binding uuid NOT NULL,
    ordinal bigint NOT NULL,
    previous text NOT NULL,
    recorded_us bigint NOT NULL,
    packet jsonb NOT NULL,
    receipt text NOT NULL UNIQUE,
    UNIQUE(project_id,ordinal)
);
CREATE UNIQUE INDEX rotation_steps ON secret_rotation(environment_id,set_id,binding,((packet->'context'->>5)::bigint));
CREATE INDEX rotation_latest ON secret_rotation(environment_id,set_id,binding,ordinal DESC);

CREATE VIEW rotation_feed AS
SELECT a.project_id,a.ordinal,ARRAY[a.project_id::text,a.ordinal::text,a.previous,a.recorded_us::text,
    encode(sha256(convert_to(a.packet->'context'->>3,'UTF8')),'hex'),
    'secret-rotation',a.id::text,a.environment_id::text,'-','0','-','-',
    encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),'-'] AS fields
FROM secret_rotation a;

CREATE OR REPLACE VIEW audit_stream AS
    SELECT project_id,ordinal,fields FROM audit_feed
    UNION ALL SELECT project_id,ordinal,fields FROM audit_control
    UNION ALL SELECT project_id,ordinal,
        ARRAY['expired',project_id::text,ordinal::text,previous,original_time::text,
            environment_id::text,original_link,expired_by::text]
        FROM audit_index WHERE expired_by IS NOT NULL
    UNION ALL SELECT project_id,ordinal,fields FROM review_feed
    UNION ALL SELECT project_id,ordinal,fields FROM rotation_feed;

CREATE FUNCTION rotation_append(doc jsonb, digest text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE
    f jsonb:=doc->'context';
    p uuid:=(f->>0)::uuid;
    s uuid:=(f->>1)::uuid;
    env uuid:=(f->>2)::uuid;
    slot uuid:=(f->>4)::uuid;
    pos bigint;
    prev text;
    frame text[];
    last_step secret_rotation%ROWTYPE;
BEGIN
    SELECT height+1,root INTO STRICT pos,prev FROM audit_cursor WHERE project_id=p FOR UPDATE;
    SELECT * INTO last_step FROM secret_rotation WHERE environment_id=env AND set_id=s AND binding=slot
        ORDER BY ordinal DESC LIMIT 1;
    IF f->>6 IS DISTINCT FROM coalesce(last_step.receipt,'initial')
       OR (f->>5)::bigint IS DISTINCT FROM coalesce((last_step.packet->'context'->>5)::bigint,0)+1
    THEN RETURN false; END IF;
    INSERT INTO secret_rotation VALUES(gen_random_uuid(),p,env,s,slot,pos,prev,
        (extract(epoch FROM clock_timestamp())*1000000)::bigint,doc,digest);
    SELECT fields INTO STRICT frame FROM rotation_feed WHERE project_id=p AND ordinal=pos;
    UPDATE audit_cursor SET height=pos,
        root=encode(sha256(convert_to('envarin.poc/audit-v1|'||array_to_string(frame,'|'),'UTF8')),'hex')
        WHERE project_id=p;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION rotation_append(jsonb,text) FROM PUBLIC;
