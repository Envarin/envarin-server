-- A witness only sees one project's public routing fields and commitments.
ALTER TABLE administration_event ADD COLUMN audit_nonce uuid UNIQUE,
    ADD CHECK ((action='witness-pulse') = (audit_nonce IS NOT NULL));
CREATE TABLE audit_reader (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES project(id),
    issuer text NOT NULL,
    client_id text NOT NULL,
    subject uuid NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '30 days',
    revoked_at timestamptz
);
CREATE UNIQUE INDEX one_audit_reader ON audit_reader(project_id,issuer,client_id,subject)
    WHERE revoked_at IS NULL;

CREATE TABLE audit_cursor (
    project_id uuid PRIMARY KEY REFERENCES project(id),
    height bigint NOT NULL DEFAULT 0,
    root text NOT NULL DEFAULT 'initial'
);
CREATE TABLE audit_index (
    project_id uuid NOT NULL REFERENCES project(id),
    ordinal bigint NOT NULL,
    source_id bigint NOT NULL UNIQUE REFERENCES administration_event(sequence),
    environment_id uuid,
    set_id uuid,
    revision integer,
    previous text NOT NULL,
    policy_version bigint UNIQUE REFERENCES change_policy(version),
    PRIMARY KEY (project_id, ordinal)
);
CREATE INDEX audit_revisions ON audit_index(set_id,revision) WHERE revision IS NOT NULL;

-- Read the original rows again on every scan. A cached leaf would conceal
-- changes to the underlying administration event or encrypted revision.
CREATE VIEW audit_feed AS
SELECT i.project_id, i.ordinal,
    ARRAY[i.project_id::text, i.ordinal::text, i.previous,
        ((extract(epoch FROM e.happened_at)*1000000)::bigint)::text,
        encode(sha256(convert_to(jsonb_build_array(i.project_id,e.issuer,e.subject,
            e.membership_id,e.device_id)::text,'UTF8')),'hex'),
        e.action, e.resource_id::text, coalesce(i.environment_id::text,'-'),
        coalesce(i.set_id::text,'-'), coalesce(i.revision::text,'0'),
        coalesce(r.packet->'context'->>4,'-'), coalesce(r.digest,'-'),
        encode(sha256(convert_to(jsonb_build_array(e.sequence,r.packet,c.digest,c.stamp,
            c.requirements,c.body,v.signature,v.invitation,v.decision,
            cp.version,cp.environment_id,cp.set_id,cp.actor,cp.mode,cp.approvals,cp.internal_min,
            rel.packet,rel.receipt,ci.packet,ci.receipt,submission.packet,submission.candidate,
            g.packet,g.rights,x.revision,x.format,reader.issuer,reader.client_id,reader.subject
            )::text,'UTF8')),'hex'), coalesce(e.audit_nonce::text,'-')
    ] AS fields
FROM audit_index i JOIN administration_event e ON e.sequence=i.source_id
LEFT JOIN config_revision r ON r.set_id=i.set_id AND r.revision=i.revision
LEFT JOIN config_change c ON c.id=e.resource_id AND c.project_id=i.project_id
    AND e.action IN ('change-published','change-submitted','change-committed','change-cancelled','change-approve','change-reject')
LEFT JOIN change_vote v ON v.change_id=c.id AND v.issuer=e.issuer AND v.subject::text=e.subject
    AND v.environment_id=i.environment_id AND e.action IN ('change-approve','change-reject')
LEFT JOIN change_policy cp ON cp.version=i.policy_version
LEFT JOIN config_release rel ON rel.id=e.resource_id AND rel.set_id=i.set_id AND e.action='release-published'
LEFT JOIN schema_pipeline ci ON ci.id=e.resource_id AND ci.set_id=i.set_id
    AND e.action IN ('schema-authorized','agent-ci-refresh')
LEFT JOIN schema_submission submission ON submission.id=e.resource_id AND e.action='schema-submitted'
LEFT JOIN config_grant g ON g.id=e.resource_id AND g.set_id=i.set_id AND e.action='config-share'
LEFT JOIN config_export x ON x.id=e.resource_id AND x.set_id=i.set_id AND e.action='export-reported'
LEFT JOIN audit_reader reader ON reader.id=e.resource_id AND reader.project_id=i.project_id
    AND e.action IN ('witness-added','witness-revoked');

CREATE FUNCTION audit_append(ev administration_event) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    p uuid;
    env uuid;
    s uuid;
    rev integer;
    policy_id bigint;
    resource uuid := ev.resource_id;
    pos bigint;
    prev text;
    frame text[];
BEGIN
    CASE
        WHEN ev.action IN ('register','create-organization','suspend-member','invite-member','cancel-join','join') THEN
            RETURN; -- No project exists for these organization-level records.
        WHEN ev.action IN ('create-project','archive-project') THEN p := resource;
        WHEN ev.action IN ('create-environment','seed') THEN env := resource;
        WHEN ev.action='change-policy' THEN
            env := resource;
            SELECT cp.version, cp.set_id INTO STRICT policy_id,s FROM change_policy cp
            WHERE cp.environment_id=env AND cp.actor=ev.device_id
              AND NOT EXISTS (SELECT 1 FROM audit_index a WHERE a.policy_version=cp.version)
            ORDER BY cp.version LIMIT 1;
        WHEN ev.action IN ('accept','invite','revoke','verify','approve','provision','ack','config-unshare','reviewer-added','reviewer-removed') THEN
            SELECT environment_id INTO STRICT env FROM project_invite WHERE id=resource;
        WHEN ev.action IN ('change-approve','change-reject') THEN
            SELECT target INTO STRICT s FROM config_change WHERE id=resource;
            SELECT environment_id INTO STRICT env FROM change_vote
                WHERE change_id=resource AND issuer=ev.issuer AND subject::text=ev.subject
                  AND decision=substr(ev.action,8) ORDER BY decided_at DESC LIMIT 1;
        WHEN ev.action IN ('change-committed','change-published','change-submitted','change-cancelled') THEN
            SELECT target INTO STRICT s FROM config_change WHERE id=resource;
        WHEN ev.action IN ('config-revision','config-open','config-read','config-export','config-config.write','config-secret.write') THEN
            s := resource;
        WHEN ev.action='config-share' THEN
            SELECT g.set_id,i.environment_id INTO STRICT s,env FROM config_grant g JOIN project_invite i ON i.id=g.invitation WHERE g.id=resource;
        WHEN ev.action IN ('config-propose','config-apply','config-reject') THEN
            SELECT g.set_id,i.environment_id INTO STRICT s,env FROM config_proposal a
                JOIN config_grant g ON g.id=a.grant_id JOIN project_invite i ON i.id=g.invitation WHERE a.id=resource;
        WHEN ev.action='export-reported' THEN
            SELECT set_id,environment_id INTO STRICT s,env FROM config_export WHERE id=resource;
        WHEN ev.action IN ('release-published','release-withdrawn','release-retrieved','release-report') THEN
            SELECT set_id,environment_id INTO STRICT s,env FROM config_release WHERE id=resource;
        WHEN ev.action IN ('schema-authorized','schema-revoked','schema-baseline','agent-ci-refresh') THEN
            SELECT set_id,environment_id INTO STRICT s,env FROM schema_pipeline WHERE id=resource;
        WHEN ev.action IN ('schema-submitted','schema-inspected') THEN
            SELECT g.set_id,g.environment_id INTO STRICT s,env FROM schema_pipeline g JOIN schema_submission b
                ON g.id=b.pipeline_id WHERE b.id=resource;
        WHEN ev.action IN ('agent-validated','agent-preview') THEN
            SELECT set_id,environment_id INTO STRICT s,env FROM agent_job WHERE id=resource
              AND issuer=ev.issuer AND subject::text=ev.subject ORDER BY revision DESC LIMIT 1;
        WHEN ev.action IN ('witness-added','witness-revoked','witness-pulse') THEN
            SELECT project_id INTO STRICT p FROM audit_reader WHERE id=resource;
        ELSE RAISE EXCEPTION 'Missing audit scope';
    END CASE;
    IF s IS NOT NULL THEN SELECT project_id INTO STRICT p FROM config_set WHERE id=s;
    ELSIF env IS NOT NULL THEN SELECT project_id INTO STRICT p FROM project_environment WHERE id=env;
    END IF;
    INSERT INTO audit_cursor(project_id) VALUES (p) ON CONFLICT DO NOTHING;
    SELECT height+1,root INTO STRICT pos,prev FROM audit_cursor WHERE project_id=p FOR UPDATE;
    IF ev.action='config-revision' THEN
        SELECT coalesce(max(revision),0)+1 INTO rev FROM audit_index WHERE set_id=s;
        PERFORM 1 FROM config_revision WHERE set_id=s AND revision=rev;
        IF NOT FOUND THEN RAISE EXCEPTION 'Missing revision'; END IF;
    END IF;
    INSERT INTO audit_index VALUES(p,pos,ev.sequence,env,s,rev,prev,policy_id);
    SELECT fields INTO STRICT frame FROM audit_feed WHERE project_id=p AND ordinal=pos;
    UPDATE audit_cursor SET height=pos,
        root=encode(sha256(convert_to('envarin.poc/audit-v1|'||array_to_string(frame,'|'),'UTF8')),'hex')
        WHERE project_id=p;
END $$;
REVOKE ALL ON FUNCTION audit_append(administration_event) FROM PUBLIC;

-- An upgrade can only anchor the history still present at migration time.
DO $$
DECLARE ev administration_event;
BEGIN
    LOCK TABLE administration_event IN SHARE ROW EXCLUSIVE MODE;
    FOR ev IN SELECT * FROM administration_event ORDER BY sequence LOOP
        PERFORM audit_append(ev);
    END LOOP;
END $$;

CREATE FUNCTION audit_on_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM audit_append(NEW);
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION audit_on_event() FROM PUBLIC;
CREATE TRIGGER project_audit AFTER INSERT ON administration_event
    FOR EACH ROW EXECUTE FUNCTION audit_on_event();
