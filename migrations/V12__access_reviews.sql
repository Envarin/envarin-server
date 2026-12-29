-- Stable review identities outlive individual grants, revisions and CI renewals.
ALTER TABLE project_invite ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE agent_job ADD COLUMN retired_at timestamptz;
CREATE INDEX retired_jobs ON agent_job(environment_id,id) WHERE retired_at IS NOT NULL;

CREATE FUNCTION review_key(iss text, principal uuid, relationship text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
    SELECT encode(sha256(convert_to(jsonb_build_array(iss,principal,relationship)::text,'UTF8')),'hex')
$$;

-- The history also supplies the first observation time. No mutable "last
-- reviewed" field that could be reset when a grant is reissued.
CREATE VIEW review_routes AS
SELECT i.environment_id,k.category,k.target,i.created_at,
       i.state<>'revoked' AND i.expires_at>statement_timestamp() AS live,
       'invite'::text AS kind,i.id,i.subject,i.organization_id::text AS relationship,
       NULL::uuid AS set_id,NULL::integer AS revision,i.state AS rights,
       i.expires_at, i.device, i.provision AS packet
FROM project_invite i JOIN project_environment e ON e.id=i.environment_id
JOIN project p ON p.id=e.project_id
CROSS JOIN LATERAL (VALUES
    ('user',review_key(i.issuer,i.subject,i.organization_id::text)),
    ('organization',NULLIF(i.organization_id,p.organization_id)::text)
) k(category,target) WHERE k.target IS NOT NULL
UNION ALL
SELECT environment_id,'service',review_key(issuer,subject,client_id),created_at,
       revoked_at IS NULL AND expires_at>statement_timestamp(),'release',id,subject,client_id,
       set_id,revision,'consume',expires_at,NULL,packet FROM config_release
UNION ALL
SELECT environment_id,'service',review_key(issuer,subject,client_id),created_at,
       revoked_at IS NULL AND expires_at>statement_timestamp(),'pipeline',id,subject,client_id,
       set_id,revision,'schema',expires_at,NULL,packet FROM schema_pipeline
UNION ALL
SELECT j.environment_id,'service',review_key(j.issuer,k.principal,k.client),r.created_at,
       j.retired_at IS NULL AND j.expires_at>statement_timestamp(),k.kind,j.id,k.principal,k.client,
       j.set_id,j.revision,j.packet->'context'->>13,j.expires_at,NULL,j.packet
FROM agent_job j JOIN config_revision r USING(set_id,revision)
CROSS JOIN LATERAL (VALUES ('agent',j.subject,j.client_id),
    ('delegate',CASE WHEN j.machine IS NOT NULL THEN (j.packet->'context'->>7)::uuid END,
        j.packet->'context'->>6)) k(kind,principal,client) WHERE k.principal IS NOT NULL;

CREATE TABLE access_review (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES project(id),
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    ordinal bigint NOT NULL,
    previous text NOT NULL,
    recorded_us bigint NOT NULL,
    category text NOT NULL CHECK (category IN ('organization','user','service')),
    target text NOT NULL,
    action text NOT NULL CHECK (action IN ('schedule','confirm','suspend','reinstate','remind','escalate','automatic')),
    mode text NOT NULL CHECK (mode IN ('advisory','mandatory','enforced')),
    period_seconds integer NOT NULL CHECK (period_seconds BETWEEN 1 AND 315360000),
    grace_seconds integer NOT NULL CHECK (grace_seconds BETWEEN 0 AND 315360000),
    actor uuid REFERENCES member_device(id),
    proof jsonb,
    snapshot jsonb NOT NULL,
    CHECK ((actor IS NULL) = (action IN ('remind','escalate','automatic'))),
    CHECK ((actor IS NULL) = (proof IS NULL)),
    CHECK ((target='-') = (action='schedule')),
    UNIQUE(project_id,ordinal)
);
CREATE INDEX review_lookup ON access_review(environment_id,category,target,ordinal DESC);

-- Recompute the commitment on every witness scan, including the owner's
-- original signature and exact grant inventory. These are permanent controls.
CREATE VIEW review_feed AS
SELECT a.project_id,a.ordinal,ARRAY[a.project_id::text,a.ordinal::text,a.previous,a.recorded_us::text,
    encode(sha256(convert_to(coalesce(a.actor::text,'scheduler'),'UTF8')),'hex'),
    'access-review',a.id::text,a.environment_id::text,'-','0','-','-',
    encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex'),'-'] AS fields
FROM access_review a;
CREATE OR REPLACE VIEW audit_stream AS
    SELECT project_id,ordinal,fields FROM audit_feed
    UNION ALL SELECT project_id,ordinal,fields FROM audit_control
    UNION ALL SELECT project_id,ordinal,
        ARRAY['expired',project_id::text,ordinal::text,previous,original_time::text,
            environment_id::text,original_link,expired_by::text]
        FROM audit_index WHERE expired_by IS NOT NULL
    UNION ALL SELECT project_id,ordinal,fields FROM review_feed;

CREATE VIEW review_state AS
WITH subjects AS (
    SELECT environment_id,category,target,min(created_at) AS started,bool_or(live) AS active
    FROM review_routes GROUP BY 1,2,3
    UNION ALL
    SELECT e.id,c.category,'-',NULL,false FROM project_environment e
    CROSS JOIN (VALUES ('organization'),('user'),('service')) c(category)
), settings AS (
    SELECT DISTINCT ON (environment_id,category) environment_id,category,id,mode,period_seconds,grace_seconds,
        min(recorded_us) OVER (PARTITION BY environment_id,category) AS enabled
    FROM access_review WHERE action='schedule' ORDER BY environment_id,category,ordinal DESC
), deadlines AS (
    SELECT s.*,p.id AS policy,p.mode,p.period_seconds,p.grace_seconds,d.id AS decision,d.action,
        CASE WHEN s.target<>'-' THEN greatest(extract(epoch FROM s.started)*1000000,p.enabled,d.recorded_us)::bigint
            + p.period_seconds::bigint*1000000 END AS due_us
    FROM subjects s LEFT JOIN settings p USING(environment_id,category)
    LEFT JOIN LATERAL (SELECT id,action,recorded_us FROM access_review a
        WHERE a.environment_id=s.environment_id AND a.category=s.category AND a.target=s.target
          AND a.action IN ('confirm','suspend','reinstate','automatic') ORDER BY ordinal DESC LIMIT 1) d ON true
)
SELECT *, CASE
    WHEN target='-' THEN 'policy'
    WHEN action IN ('automatic','suspend') THEN 'suspended'
    WHEN mode IS NULL THEN 'unscheduled'
    WHEN due_us>extract(epoch FROM statement_timestamp())*1000000 THEN 'current'
    WHEN mode='advisory' OR due_us+grace_seconds::bigint*1000000>extract(epoch FROM statement_timestamp())*1000000 THEN 'due'
    WHEN mode='mandatory' THEN 'escalated'
    ELSE 'overdue' END AS status
FROM deadlines;

CREATE FUNCTION review_allowed(env uuid, cat text, who text) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT NOT EXISTS (SELECT FROM review_state WHERE environment_id=env AND category=cat
                       AND target=who AND status IN ('suspended','overdue'))
$$;
CREATE FUNCTION invite_allowed(i project_invite) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT review_allowed(i.environment_id,'user',review_key(i.issuer,i.subject,i.organization_id::text))
        AND review_allowed(i.environment_id,'organization',i.organization_id::text)
$$;
CREATE FUNCTION service_allowed(env uuid,iss text,principal uuid,client text) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT review_allowed(env,'service',review_key(iss,principal,client))
$$;
CREATE FUNCTION job_allowed(j agent_job) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT j.retired_at IS NULL AND service_allowed(j.environment_id,j.issuer,j.subject,j.client_id)
       AND (j.machine IS NULL OR service_allowed(j.environment_id,j.issuer,
          (j.packet->'context'->>7)::uuid,j.packet->'context'->>6))
$$;
CREATE FUNCTION pipeline_allowed(g schema_pipeline) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT service_allowed(g.environment_id,g.issuer,g.subject,g.client_id) AND
       (g.authority IS NULL OR EXISTS (SELECT FROM agent_job j WHERE j.receipt=g.authority AND job_allowed(j)))
$$;

-- Only opaque routing data and commitments, never the envelopes themselves.
CREATE FUNCTION review_envelope(packet jsonb) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT encode(sha256(convert_to(coalesce(packet#>>'{envelope,encapsulation}',
        packet->>'envelope'),'UTF8')),'hex')
$$;
CREATE INDEX review_retirements ON access_review USING gin(snapshot jsonb_path_ops)
    WHERE action IN ('automatic','suspend');

CREATE VIEW review_inventory AS
SELECT r.environment_id,r.category,r.target,r.kind,r.id,r.subject,r.relationship,r.set_id,r.revision,
       r.rights,r.device,extract(epoch FROM r.expires_at)::bigint AS expires,
       encode(sha256(convert_to(r.packet::text,'UTF8')),'hex') AS commitment,review_envelope(r.packet) AS envelope
FROM review_routes r WHERE live
UNION ALL
SELECT r.environment_id,r.category,r.target,'grant',g.id,r.subject,r.relationship,g.set_id,g.revision,
       g.rights,r.device,extract(epoch FROM r.expires_at)::bigint,
       encode(sha256(convert_to(g.packet::text,'UTF8')),'hex'),review_envelope(g.packet)
FROM review_routes r JOIN config_grant g ON g.invitation=r.id
WHERE r.kind='invite' AND r.live AND g.revoked_at IS NULL
UNION ALL
SELECT r.environment_id,r.category,r.target,'reviewer',v.id,r.subject,r.relationship,NULL,NULL,
       'approve',r.device,extract(epoch FROM r.expires_at)::bigint,
       encode(sha256(convert_to(v.mandate::text,'UTF8')),'hex'),NULL
FROM review_routes r JOIN change_reviewer v ON v.invitation=r.id
WHERE r.kind='invite' AND r.live AND v.removed_at IS NULL
UNION ALL
SELECT j.environment_id,'service',review_key(j.issuer,j.subject,j.client_id),'delegated-pipeline',
       g.id,g.subject,g.client_id,g.set_id,g.revision,'schema',NULL,extract(epoch FROM g.expires_at)::bigint,
       encode(sha256(convert_to(g.packet::text,'UTF8')),'hex'),review_envelope(g.packet)
FROM agent_job j JOIN schema_pipeline g ON g.authority=j.receipt
WHERE j.retired_at IS NULL AND g.revoked_at IS NULL;

CREATE VIEW review_queue AS
SELECT s.*,b.snapshot,encode(sha256(convert_to(b.snapshot::text,'UTF8')),'hex') AS stamp
FROM review_state s CROSS JOIN LATERAL (
    SELECT jsonb_build_object('environment',s.environment_id,'category',s.category,'target',s.target,
        'mode',s.mode,'period_seconds',s.period_seconds,'grace_seconds',s.grace_seconds,
        'policy',s.policy,'decision',s.decision,'due_us',s.due_us,
        'bindings',coalesce(jsonb_agg(to_jsonb(i) ORDER BY i.kind,i.id,i.set_id,i.revision),'[]'::jsonb)) AS snapshot
    FROM review_inventory i WHERE i.environment_id=s.environment_id AND i.category=s.category AND i.target=s.target
) b WHERE s.active OR s.status IN ('policy','suspended','overdue');

-- Serialize new grants and retirements. A retired Agent binding cannot
-- reappear in a later revision, even after the principal is reinstated.
CREATE FUNCTION review_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE env uuid; pin text;
BEGIN
    IF TG_TABLE_NAME IN ('config_grant','change_reviewer') THEN
        SELECT environment_id INTO STRICT env FROM project_invite WHERE id=NEW.invitation;
    ELSE env:=NEW.environment_id; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(env::text,12));
    IF TG_TABLE_NAME='project_invite' THEN
        IF NEW.provision IS NOT NULL THEN pin:=review_envelope(NEW.provision); END IF;
    ELSIF TG_OP='INSERT' AND TG_TABLE_NAME<>'change_reviewer' THEN
        pin:=review_envelope(NEW.packet);
    END IF;
    IF pin IS NOT NULL AND EXISTS (SELECT FROM access_review WHERE environment_id=env
        AND action IN ('automatic','suspend')
        AND snapshot @> jsonb_build_object('bindings',jsonb_build_array(jsonb_build_object('envelope',pin))))
    THEN RETURN NULL; END IF;
    IF TG_OP='UPDATE' THEN RETURN NEW; END IF;
    CASE TG_TABLE_NAME
        WHEN 'project_invite' THEN IF invite_allowed(NEW) THEN RETURN NEW; END IF;
        WHEN 'config_grant','change_reviewer' THEN
            IF EXISTS (SELECT FROM project_invite i WHERE i.id=NEW.invitation
                AND i.state='active' AND invite_allowed(i)) THEN RETURN NEW; END IF;
        WHEN 'agent_job' THEN
            IF job_allowed(NEW) AND NOT EXISTS (SELECT FROM agent_job WHERE environment_id=env
                AND id=NEW.id AND retired_at IS NOT NULL) THEN RETURN NEW; END IF;
        WHEN 'schema_pipeline' THEN IF pipeline_allowed(NEW) THEN RETURN NEW; END IF;
        WHEN 'config_release' THEN
            IF service_allowed(env,NEW.issuer,NEW.subject,NEW.client_id) THEN RETURN NEW; END IF;
    END CASE;
    -- The API treats zero inserted rows as a conflicting authorization.
    RETURN NULL;
END $$;
CREATE TRIGGER review_guard BEFORE INSERT OR UPDATE ON project_invite FOR EACH ROW EXECUTE FUNCTION review_guard();
CREATE TRIGGER review_guard BEFORE INSERT OR UPDATE ON config_grant FOR EACH ROW EXECUTE FUNCTION review_guard();
CREATE TRIGGER review_guard BEFORE INSERT OR UPDATE ON change_reviewer FOR EACH ROW EXECUTE FUNCTION review_guard();
CREATE TRIGGER review_guard BEFORE INSERT OR UPDATE ON config_release FOR EACH ROW EXECUTE FUNCTION review_guard();
CREATE TRIGGER review_guard BEFORE INSERT OR UPDATE ON schema_pipeline FOR EACH ROW EXECUTE FUNCTION review_guard();
CREATE TRIGGER review_guard BEFORE INSERT ON agent_job FOR EACH ROW EXECUTE FUNCTION review_guard();

-- Fields: domain, environment, category, target, action, snapshot stamp,
-- mode, interval, grace, reason UUID, request UUID, issue time in seconds.
CREATE FUNCTION review_record(env uuid,cat text,who text,op text,actor_id uuid,doc jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE
    q review_queue%ROWTYPE;
    p uuid;
    pos bigint;
    prev text;
    frame text[];
    f jsonb:=doc->'fields';
    event_id uuid:=gen_random_uuid();
    invite_ids uuid[];
    jobs uuid[];
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(env::text,12));
    SELECT e.project_id INTO STRICT p FROM project_environment e JOIN project t ON t.id=e.project_id
        WHERE e.id=env AND t.archived_at IS NULL;
    SELECT * INTO q FROM review_queue WHERE environment_id=env AND category=cat AND target=who;
    IF NOT FOUND THEN RETURN false; END IF;
    IF actor_id IS NULL THEN
        IF op IS DISTINCT FROM (CASE q.status WHEN 'due' THEN 'remind' WHEN 'escalated' THEN 'escalate'
            WHEN 'overdue' THEN 'automatic' ELSE '-' END) OR op='-' OR EXISTS
            (SELECT FROM access_review a WHERE a.environment_id=env AND a.category=cat AND a.target=who
                AND a.action=op AND a.snapshot->'policy'=q.snapshot->'policy'
                AND a.snapshot->'decision'=q.snapshot->'decision') THEN RETURN false; END IF;
    ELSE
        event_id:=(f->>10)::uuid;
        IF q.stamp IS DISTINCT FROM f->>5 OR abs(extract(epoch FROM clock_timestamp())-(f->>11)::bigint)>300
           OR EXISTS (SELECT FROM access_review WHERE id=event_id) THEN RETURN false; END IF;
        IF op='schedule' THEN
            IF who<>'-' OR EXISTS (SELECT FROM review_state WHERE environment_id=env AND category=cat
                AND active AND status='overdue') THEN RETURN false; END IF;
            q.mode:=f->>6;
            q.period_seconds:=(f->>7)::integer;
            q.grace_seconds:=(f->>8)::integer;
        ELSIF who='-' OR q.mode IS NULL OR q.status='overdue'
             OR (op='reinstate')<>(q.status='suspended') OR op NOT IN ('confirm','suspend','reinstate')
        THEN RETURN false; END IF;
    END IF;
    IF op IN ('automatic','suspend') THEN
        SELECT array_agg((b->>'id')::uuid) FILTER (WHERE b->>'kind'='invite'),
               array_agg((b->>'id')::uuid) FILTER (WHERE b->>'kind' IN ('agent','delegate'))
            INTO invite_ids,jobs FROM jsonb_array_elements(q.snapshot->'bindings') b;
        UPDATE project_invite SET state='revoked',provision=NULL WHERE id=ANY(invite_ids);
        UPDATE config_grant SET revoked_at=clock_timestamp() WHERE invitation=ANY(invite_ids) AND revoked_at IS NULL;
        UPDATE change_reviewer SET removed_at=clock_timestamp() WHERE invitation=ANY(invite_ids) AND removed_at IS NULL;
        UPDATE agent_job SET retired_at=clock_timestamp() WHERE environment_id=env AND id=ANY(jobs) AND retired_at IS NULL;
        UPDATE config_release SET revoked_at=clock_timestamp() WHERE environment_id=env AND revoked_at IS NULL
            AND cat='service' AND review_key(issuer,subject,client_id)=who;
        UPDATE schema_pipeline SET revoked_at=clock_timestamp() WHERE environment_id=env AND revoked_at IS NULL
            AND cat='service' AND (review_key(issuer,subject,client_id)=who OR authority IN
                (SELECT receipt FROM agent_job WHERE environment_id=env AND id=ANY(jobs)));
    END IF;
    SELECT height+1,root INTO STRICT pos,prev FROM audit_cursor WHERE project_id=p FOR UPDATE;
    INSERT INTO access_review VALUES(event_id,p,env,pos,prev,(extract(epoch FROM clock_timestamp())*1000000)::bigint,
        cat,who,op,q.mode,q.period_seconds,q.grace_seconds,actor_id,doc,q.snapshot);
    SELECT fields INTO STRICT frame FROM review_feed WHERE project_id=p AND ordinal=pos;
    UPDATE audit_cursor SET height=pos,
        root=encode(sha256(convert_to('envarin.poc/audit-v1|'||array_to_string(frame,'|'),'UTF8')),'hex')
        WHERE project_id=p;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION review_record(uuid,text,text,text,uuid,jsonb) FROM PUBLIC;

CREATE FUNCTION review_decide(actor_id uuid,doc jsonb) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
    SELECT review_record((f->>1)::uuid,f->>2,f->>3,f->>4,actor_id,doc)
    FROM (SELECT doc->'fields' AS f) d WHERE actor_id IS NOT NULL
$$;
REVOKE ALL ON FUNCTION review_decide(uuid,jsonb) FROM PUBLIC;

CREATE FUNCTION review_sweep(scope uuid) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE item record; n integer:=0;
BEGIN
    FOR item IN SELECT s.environment_id,s.category,s.target,
        CASE s.status WHEN 'due' THEN 'remind' WHEN 'escalated' THEN 'escalate' ELSE 'automatic' END AS op
        FROM review_state s JOIN project_environment e ON e.id=s.environment_id JOIN project p ON p.id=e.project_id
        WHERE p.archived_at IS NULL AND (scope IS NULL OR e.id=scope) AND (s.active OR s.status='overdue')
          AND s.status IN ('due','escalated','overdue')
        ORDER BY e.project_id,e.id,s.category,s.target
    LOOP
        IF review_record(item.environment_id,item.category,item.target,item.op,NULL,NULL) THEN n:=n+1; END IF;
    END LOOP;
    RETURN n;
END $$;
REVOKE ALL ON FUNCTION review_sweep(uuid) FROM PUBLIC;
