-- Keep project ordering and revision receipts intact. Only single-environment
-- administration events can become compact, owner-authorized commitments.
CREATE TABLE audit_control (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES project(id),
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    ordinal bigint NOT NULL,
    fields text[] NOT NULL,
    UNIQUE(project_id,ordinal)
);
CREATE INDEX audit_controls_by_environment ON audit_control(environment_id,ordinal);
ALTER TABLE audit_index ALTER COLUMN source_id DROP NOT NULL,
    ADD COLUMN expired_by uuid REFERENCES audit_control(id),
    ADD COLUMN original_time bigint,
    ADD COLUMN original_link text,
    ADD CHECK ((source_id IS NOT NULL AND expired_by IS NULL AND original_time IS NULL AND original_link IS NULL)
        OR (source_id IS NULL AND expired_by IS NOT NULL AND original_time IS NOT NULL
            AND original_link IS NOT NULL AND environment_id IS NOT NULL AND revision IS NULL));

CREATE VIEW audit_stream AS
    SELECT project_id,ordinal,fields FROM audit_feed
    UNION ALL SELECT project_id,ordinal,fields FROM audit_control
    UNION ALL SELECT project_id,ordinal,
        ARRAY['expired',project_id::text,ordinal::text,previous,original_time::text,
            environment_id::text,original_link,expired_by::text]
        FROM audit_index WHERE expired_by IS NOT NULL;

CREATE VIEW audit_retention AS
    SELECT e.project_id, e.id AS environment_id,
        coalesce((SELECT c.id::text FROM audit_control c WHERE c.environment_id=e.id
            ORDER BY ordinal DESC LIMIT 1),'-') AS previous,
        (SELECT fields[7]::integer FROM audit_control c WHERE c.environment_id=e.id
            AND fields[6]='policy' ORDER BY ordinal DESC LIMIT 1) AS days,
        ARRAY(SELECT h.id::text FROM audit_control h WHERE h.environment_id=e.id AND h.fields[6]='hold'
            AND NOT EXISTS (SELECT FROM audit_control r WHERE r.environment_id=e.id
                AND r.fields[6]='release' AND r.fields[7]=h.id::text) ORDER BY h.ordinal) AS holds,
        (SELECT count(*) FROM audit_index i WHERE i.environment_id=e.id AND i.expired_by IS NOT NULL) AS expired
    FROM project_environment e;

-- Called after verifying the selected owner's dual signature in Quarkus.
-- Recompute the exact batch under the same cursor lock as event appends.
CREATE FUNCTION audit_decide(decision jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    f text[] := ARRAY(SELECT jsonb_array_elements_text(decision));
    p uuid := f[2]::uuid;
    env uuid := f[3]::uuid;
    request_id uuid := f[5]::uuid;
    issued bigint := f[8]::bigint;
    pos bigint;
    prev text;
    state audit_retention%ROWTYPE;
    item record;
    manifest text := '';
    n integer := 0;
    cutoff bigint;
BEGIN
    SELECT height+1,root INTO STRICT pos,prev FROM audit_cursor WHERE project_id=p FOR UPDATE;
    SELECT * INTO STRICT state FROM audit_retention WHERE project_id=p AND environment_id=env;
    IF cardinality(f)<>17 OR array_position(f,NULL::text) IS NOT NULL OR f[1]<>'envarin.poc/retention-v1'
       OR state.previous<>f[4] OR abs(extract(epoch FROM clock_timestamp())-issued)>300
       OR EXISTS (SELECT FROM audit_control WHERE id=request_id) THEN RETURN false; END IF;
    IF f[6]<>'expire' AND f[9:12]<>ARRAY['-','-','-','-'] THEN RETURN false; END IF;
    CASE f[6]
        WHEN 'policy' THEN
            IF f[7]::integer NOT BETWEEN coalesce(state.days,1) AND 36500 THEN RETURN false; END IF;
        WHEN 'hold' THEN
            IF f[7]<>'-' THEN RETURN false; END IF;
        WHEN 'release' THEN
            IF NOT f[7]=ANY(state.holds) THEN RETURN false; END IF;
        WHEN 'expire' THEN
            IF state.days IS NULL OR cardinality(state.holds)>0 OR f[7]::integer NOT BETWEEN 1 AND 128
              OR EXISTS (SELECT FROM audit_control WHERE environment_id=env AND ordinal>=f[9]::bigint)
              OR NOT EXISTS (SELECT FROM audit_feed a WHERE a.project_id=p AND a.ordinal=f[9]::bigint
                    AND a.fields[6]='witness-pulse' AND f[10]=encode(sha256(convert_to(
                       'envarin.poc/audit-v1|'||array_to_string(a.fields,'|'),'UTF8')),'hex'))
            THEN RETURN false; END IF;
            cutoff := (least(issued,floor(extract(epoch FROM clock_timestamp()))::bigint)-state.days::bigint*86400)*1000000;
        ELSE RETURN false;
    END CASE;

    INSERT INTO audit_control VALUES(request_id,p,env,pos,f);
    IF f[6]='expire' THEN
        FOR item IN
            SELECT i.ordinal,i.source_id,i.previous,a.fields[4]::bigint AS micros,
                encode(sha256(convert_to('envarin.poc/audit-v1|'||array_to_string(a.fields,'|'),'UTF8')),'hex') AS link
            FROM audit_index i JOIN audit_feed a USING(project_id,ordinal)
            WHERE i.project_id=p AND i.environment_id=env AND i.revision IS NULL
              AND i.ordinal<=f[9]::bigint AND a.fields[4]::bigint<=cutoff
            ORDER BY i.ordinal LIMIT 128
        LOOP
            manifest := manifest || item.ordinal || ':' || item.micros || ':' || item.previous || ':' || item.link || '|';
            n := n+1;
            UPDATE audit_index SET source_id=NULL,expired_by=request_id,original_time=item.micros,
                original_link=item.link WHERE project_id=p AND ordinal=item.ordinal;
            DELETE FROM administration_event WHERE sequence=item.source_id;
            IF NOT FOUND THEN RAISE EXCEPTION 'Missing audit source'; END IF;
        END LOOP;
        IF n<>f[7]::integer OR encode(sha256(convert_to(manifest,'UTF8')),'hex')<>f[12] THEN
            RAISE EXCEPTION 'Audit manifest mismatch' USING ERRCODE='P0011';
        END IF;
    END IF;
    UPDATE audit_cursor SET height=pos,
        root=encode(sha256(convert_to('envarin.poc/control-v1|'||pos||'|'||prev||'|'||array_to_string(f,'|'),'UTF8')),'hex')
        WHERE project_id=p;
    RETURN true;
EXCEPTION WHEN SQLSTATE 'P0011' THEN
    -- The exception block rolls back every mutation, including the control.
    RETURN false;
END $$;
REVOKE ALL ON FUNCTION audit_decide(jsonb) FROM PUBLIC;
