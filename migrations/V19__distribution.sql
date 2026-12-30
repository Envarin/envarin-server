-- Display labels never participate in authorization or signed routing.
ALTER TABLE member_device ADD COLUMN display_name text;
CREATE TABLE contact_alias (
    owner_id uuid NOT NULL REFERENCES membership(id),
    target_id uuid NOT NULL REFERENCES organization(id),
    label text NOT NULL,
    PRIMARY KEY(owner_id,target_id)
);

-- Append-only encrypted rules and owner receipts. A receipt is tied to exactly
-- one new grant. Old grants without receipts remain manual and revision-bound.
CREATE TABLE distribution_event (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES project(id),
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    version int NOT NULL CHECK (version>0),
    grant_id uuid UNIQUE REFERENCES config_grant(id),
    digest text NOT NULL UNIQUE,
    packet jsonb NOT NULL,
    ordinal bigint NOT NULL,
    previous text NOT NULL,
    recorded_us bigint NOT NULL,
    UNIQUE(project_id,ordinal)
);
CREATE UNIQUE INDEX distribution_version ON distribution_event(environment_id,version) WHERE grant_id IS NULL;
CREATE VIEW distribution_feed AS
SELECT a.project_id,a.ordinal,ARRAY[a.project_id::text,a.ordinal::text,a.previous,a.recorded_us::text,
    encode(sha256(convert_to(a.digest,'UTF8')),'hex'),
    'distribution',a.id::text,a.environment_id::text,'-','0','-','-',
    encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),'-'] AS fields
FROM distribution_event a;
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
    UNION ALL SELECT project_id,ordinal,fields FROM fleet_feed
    UNION ALL SELECT project_id,ordinal,fields FROM distribution_feed;

CREATE FUNCTION distribution_record(env uuid, ver int, grant_key uuid, hash text, doc jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE p uuid; pos bigint; prev text; frame text[];
BEGIN
    SELECT project_id INTO STRICT p FROM project_environment WHERE id=env FOR UPDATE;
    SELECT height+1,root INTO STRICT pos,prev FROM audit_cursor WHERE project_id=p FOR UPDATE;
    INSERT INTO distribution_event VALUES(gen_random_uuid(),p,env,ver,grant_key,hash,doc,pos,prev,
        (extract(epoch FROM clock_timestamp())*1000000)::bigint) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT fields INTO STRICT frame FROM distribution_feed WHERE project_id=p AND ordinal=pos;
    UPDATE audit_cursor SET height=pos,
        root=encode(sha256(convert_to('envarin.poc/audit-v1|'||array_to_string(frame,'|'),'UTF8')),'hex')
        WHERE project_id=p;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION distribution_record(uuid,int,uuid,text,jsonb) FROM PUBLIC;
