-- Keep the existing scheduler API and ledger. No additional mutable queue.
CREATE FUNCTION fleet_step(plan_id uuid,expected uuid,permit jsonb) RETURNS integer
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
    IF expected IS NOT NULL AND r.head<>expected THEN RETURN 0; END IF;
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
        -- A scheduled tick may pause or complete a governed plan, never release it.
        -- The API validates the signatures. Recheck the live head, bounds and
        -- expiration inside the same lock as the per-device appends.
        IF EXISTS (SELECT FROM fleet_event WHERE id=plan_id AND evidence ? 'governance') THEN
            IF expected IS NULL OR permit IS NULL OR
                (permit->'report'->>3=expected::text AND permit->'report'->>4=r.released::text
                 AND permit->'report'->>5=through::text AND permit->'plan'=r.policy
                 AND clock_timestamp()<to_timestamp((permit->'report'->>7)::bigint)) IS NOT TRUE
            THEN RETURN 0; END IF;
            actor:=jsonb_build_object('actor','customer-controller','authorization',permit);
        ELSIF permit IS NOT NULL THEN RETURN 0;
        END IF;
        BEGIN
            FOR i IN r.released..(through-1) LOOP
                IF NOT trust_append((r.stages->i)||jsonb_build_object('actor',r.signer,
                    'reason','stage','fleet',plan_id),'active') THEN
                    RAISE EXCEPTION 'Stale fleet stage' USING ERRCODE='P1701';
                END IF;
            END LOOP;
            PERFORM fleet_record(r.environment_id,gen_random_uuid(),plan_id,'wave',through,
                CASE WHEN r.released=0 THEN 'canary' ELSE 'batch' END,actor);
            RETURN CASE WHEN permit IS NULL THEN 1 ELSE 2 END;
        EXCEPTION WHEN SQLSTATE 'P1701' THEN why:='stage-conflict';
        END;
    END IF;
    PERFORM fleet_record(r.environment_id,gen_random_uuid(),plan_id,'pause',r.released,why,actor);
    RETURN 1;
END $$;
REVOKE ALL ON FUNCTION fleet_step(uuid,uuid,jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION fleet_tick(plan_id uuid) RETURNS integer
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
    SELECT fleet_step(plan_id,NULL,NULL)
$$;
