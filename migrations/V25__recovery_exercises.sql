-- Pre-migration requests have no witnessed start. Require fresh approvals.
UPDATE project SET recovery_request=NULL WHERE recovery_request IS NOT NULL;

-- Only scheduling metadata persists here. A due request has exactly the
-- same lifetime and quorum checks as an interactive request.
ALTER TABLE project ADD COLUMN recovery_schedule jsonb;

-- Use the permanent, project-scoped administration feed. Route a copy of
-- the record through the existing project branch. audit_feed joins the
-- original immutable row by sequence and commits its real action and target.
CREATE OR REPLACE FUNCTION audit_on_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE routing administration_event;
BEGIN
    routing := NEW;
    IF NEW.action LIKE 'recovery-%' THEN
        IF NEW.subject !~ '^[a-f0-9]{64}$' OR NEW.membership_id IS NOT NULL OR NEW.device_id IS NOT NULL THEN
            RAISE EXCEPTION 'Invalid recovery commitment';
        END IF;
        routing.action := 'create-project';
        routing.resource_id := NEW.issuer::uuid;
    END IF;
    PERFORM audit_append(routing);
    RETURN NULL;
END $$;

CREATE FUNCTION recovery_record() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE
    receipt jsonb := NEW.recovery_exercise;
    request jsonb := NEW.recovery_request;
    event text;
    target uuid := NEW.id;
    payload text;
BEGIN
    IF NEW.continuity IS DISTINCT FROM OLD.continuity THEN
        event := CASE WHEN NEW.continuity IS NULL THEN 'recovery-consumed' ELSE 'recovery-covered' END;
        payload := coalesce(NEW.continuity,OLD.continuity)::text;
    ELSIF receipt IS DISTINCT FROM OLD.recovery_exercise AND receipt IS NOT NULL THEN
        event := 'recovery-exercised';
        target := (receipt->>'nonce')::uuid;
        payload := concat_ws('|','envarin.poc/exercise-evidence-v1',NEW.id,target,receipt->>'successor',
            receipt->>'expires',receipt#>>'{proof,ed25519}',receipt#>>'{proof,ml_dsa_65}');
    ELSIF request IS DISTINCT FROM OLD.recovery_request AND request IS NOT NULL THEN
        target := (request->>'nonce')::uuid;
        event := CASE WHEN request->>'nonce'=OLD.recovery_request->>'nonce' THEN 'recovery-vote'
                      WHEN request->>'kind'='exercise' THEN 'recovery-exercise-request'
                      WHEN request->>'kind'='restore' THEN 'recovery-restore-request'
                      ELSE 'recovery-replace-request' END;
        payload := request::text;
    ELSIF NEW.recovery_schedule IS DISTINCT FROM OLD.recovery_schedule THEN
        event := 'recovery-schedule';
        payload := coalesce(NEW.recovery_schedule::text,'off');
    ELSE
        RETURN NULL;
    END IF;
    INSERT INTO administration_event(issuer,subject,action,resource_id)
        VALUES(NEW.id::text,encode(sha256(convert_to(payload,'UTF8')),'hex'),event,target);
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION recovery_record() FROM PUBLIC;
CREATE TRIGGER project_recovery AFTER UPDATE OF continuity,recovery_request,recovery_exercise,recovery_schedule
    ON project FOR EACH ROW EXECUTE FUNCTION recovery_record();

-- Re-anchor projects enrolled on V24 without rewriting their earlier history.
INSERT INTO administration_event(issuer,subject,action,resource_id)
    SELECT id::text,encode(sha256(convert_to(continuity::text,'UTF8')),'hex'),'recovery-covered',id
    FROM project WHERE continuity IS NOT NULL;
INSERT INTO administration_event(issuer,subject,action,resource_id)
    SELECT id::text,encode(sha256(convert_to(id::text,'UTF8')),'hex'),'recovery-consumed',id
    FROM project WHERE recovery_required AND continuity IS NULL;

CREATE FUNCTION recovery_sweep(scope uuid) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE
    tick bigint := floor(extract(epoch FROM clock_timestamp()));
    opened integer;
BEGIN
    WITH due AS (
        SELECT id FROM project
        WHERE (scope IS NULL OR id=scope) AND archived_at IS NULL AND continuity IS NOT NULL
            AND (recovery_schedule->>'due')::bigint <= tick
            AND coalesce((recovery_schedule->>'retry')::bigint,0) <= tick
            AND coalesce((recovery_request->>'expires')::bigint,0) <= tick
        ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED
    )
    UPDATE project p SET recovery_request=jsonb_build_object('nonce',gen_random_uuid(),'kind','exercise',
        'expires',(tick+900)::text,'votes','{}'::jsonb),
        recovery_schedule=p.recovery_schedule || jsonb_build_object('retry',tick+86400)
        FROM due WHERE due.id=p.id;
    GET DIAGNOSTICS opened = ROW_COUNT;
    RETURN opened;
END $$;
REVOKE ALL ON FUNCTION recovery_sweep(uuid) FROM PUBLIC;
