-- Legacy and owner exports have no supplier grant. Never infer one at upgrade.
ALTER TABLE config_export ADD COLUMN grant_id uuid REFERENCES config_grant(id),
    ADD COLUMN confirmation jsonb, ADD COLUMN confirmed_at timestamptz,
    ADD CONSTRAINT deployment_evidence CHECK (
        (confirmation IS NULL AND confirmed_at IS NULL) OR
        (grant_id IS NOT NULL AND confirmation IS NOT NULL AND confirmed_at IS NOT NULL)
    );
CREATE INDEX export_by_grant ON config_export(grant_id,reported_at DESC);
CREATE INDEX export_by_scope ON config_export(set_id,environment_id,revision,reported_at DESC);

-- Each export can be confirmed once. Only the API validates the device signature.
CREATE FUNCTION confirm_deployment(receipt uuid, grant_key uuid, device uuid, proof jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
BEGIN
    UPDATE config_export SET confirmation=proof,confirmed_at=clock_timestamp()
    WHERE id=receipt AND grant_id=grant_key AND device_id=device AND confirmation IS NULL;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION confirm_deployment(uuid,uuid,uuid,jsonb) FROM PUBLIC;

-- Retain the V10 frame for existing records. The export commitment stays
-- unchanged when its separate, environment-scoped confirmation is recorded.
CREATE OR REPLACE VIEW audit_feed AS
SELECT i.project_id, i.ordinal,
    ARRAY[i.project_id::text, i.ordinal::text, i.previous,
        ((extract(epoch FROM e.happened_at)*1000000)::bigint)::text,
        encode(sha256(convert_to(jsonb_build_array(i.project_id,e.issuer,e.subject,
            e.membership_id,e.device_id)::text,'UTF8')),'hex'),
        e.action, e.resource_id::text, coalesce(i.environment_id::text,'-'),
        coalesce(i.set_id::text,'-'), coalesce(i.revision::text,'0'),
        coalesce(r.packet->'context'->>4,'-'), coalesce(r.digest,'-'),
        encode(sha256(convert_to((jsonb_build_array(e.sequence,r.packet,c.digest,c.stamp,
            c.requirements,c.body,v.signature,v.invitation,v.decision,
            cp.version,cp.environment_id,cp.set_id,cp.actor,cp.mode,cp.approvals,cp.internal_min,
            rel.packet,rel.receipt,ci.packet,ci.receipt,submission.packet,submission.candidate,
            g.packet,g.rights,x.revision,x.format,reader.issuer,reader.client_id,reader.subject
            ) || CASE
                WHEN e.action='deployment-confirmed' THEN jsonb_build_array(
                  x.grant_id,x.device_id,x.confirmation,extract(epoch FROM x.confirmed_at))
                WHEN e.action='export-reported' AND x.grant_id IS NOT NULL THEN
                  jsonb_build_array(x.grant_id,x.device_id,extract(epoch FROM x.reported_at))
                ELSE '[]'::jsonb END)::text,'UTF8')),'hex'), coalesce(e.audit_nonce::text,'-')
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
LEFT JOIN config_export x ON x.id=e.resource_id AND x.set_id=i.set_id AND e.action IN ('export-reported','deployment-confirmed')
LEFT JOIN audit_reader reader ON reader.id=e.resource_id AND reader.project_id=i.project_id
    AND e.action IN ('witness-added','witness-revoked');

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
    ELSIF NEW.action='deployment-confirmed' THEN
        PERFORM 1 FROM config_export WHERE id=NEW.resource_id AND device_id=NEW.device_id
            AND confirmed_at IS NOT NULL;
        IF NOT FOUND THEN RAISE EXCEPTION 'Missing deployment confirmation'; END IF;
        routing.action := 'export-reported';
    END IF;
    PERFORM audit_append(routing);
    RETURN NULL;
END $$;
