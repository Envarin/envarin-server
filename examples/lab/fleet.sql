-- Run only against an isolated, fully migrated lab database. Synthetic rows
-- model successful quote checks. The integration lab tests the real proofs.
BEGIN;
DO $$
DECLARE
    org uuid:=gen_random_uuid(); member uuid:=gen_random_uuid(); owner_id uuid:=gen_random_uuid();
    project_id_ uuid:=gen_random_uuid(); env uuid:=gen_random_uuid(); plan uuid:=gen_random_uuid();
    target uuid; policy uuid; stage uuid; resource uuid:=gen_random_uuid(); next_id uuid;
    now_s bigint:=extract(epoch FROM clock_timestamp())::bigint;
    fields jsonb; stages jsonb:='[]'; auth jsonb; record_id uuid;
BEGIN
    INSERT INTO organization(id,display_name) VALUES(org,'fleet');
    INSERT INTO membership(id,issuer,subject,organization_id,display_name,root_pin,expires_at)
        VALUES(member,'fixture','fixture',org,'owner',repeat('x',44),now()+interval '1 day');
    INSERT INTO member_device(id,membership_id,fingerprint,classical_pin,pq_pin,encryption_pin,evidence)
        VALUES(owner_id,member,'fleet-owner','c','q','k','{}');
    INSERT INTO organization_owner VALUES(org,member);
    INSERT INTO project(id,organization_id,name) VALUES(project_id_,org,'fleet');
    INSERT INTO audit_cursor(project_id) VALUES(project_id_);
    INSERT INTO project_environment(id,project_id,name,owner_device) VALUES(env,project_id_,'fleet',owner_id);
    FOR i IN 1..3 LOOP
        target:=gen_random_uuid(); policy:=gen_random_uuid(); stage:=gen_random_uuid();
        fields:=jsonb_build_array(project_id_,env,target,policy,'initial','client',gen_random_uuid(),
            'pin'||i,'ak'||i,'7','old','45','workload','0','verifier');
        IF NOT trust_append(jsonb_build_object('actor','fleet-owner','fields',fields),'active')
            THEN RAISE EXCEPTION 'fixture enrollment'; END IF;
        fields:=jsonb_set(jsonb_set(fields,'{3}',to_jsonb(stage)),'{4}',to_jsonb(policy))
            ||jsonb_build_array('new',(now_s-1)::text,(now_s+3600)::text);
        stages:=stages||jsonb_build_object('fields',fields);
    END LOOP;
    auth:=jsonb_build_object('actor','fleet-owner','stages',stages,'fields',jsonb_build_array(
        project_id_,env,plan,'rollout','group','baseline','1','2','5','60',(now_s-1)::text,(now_s+3600)::text));
    IF NOT fleet_record(env,plan,plan,'rollout',0,'owner',auth) THEN RAISE EXCEPTION 'fixture plan'; END IF;
    UPDATE fleet_event SET evidence=evidence||'{"governance":[]}'::jsonb WHERE id=plan;
    IF fleet_tick(plan)<>0 OR fleet_step(plan,gen_random_uuid(),'{}')<>0 OR fleet_step(plan,plan,'{}')<>0
        THEN RAISE EXCEPTION 'unapproved wave'; END IF;
    UPDATE fleet_event SET evidence=evidence-'governance' WHERE id=plan;
    PERFORM fleet_tick(plan);
    SELECT head INTO STRICT record_id FROM fleet_current WHERE rollout=plan AND released=1 AND reason='canary';
    UPDATE fleet_event SET recorded_us=recorded_us-61000000 WHERE id=record_id;
    PERFORM fleet_tick(plan);
    IF NOT EXISTS (SELECT FROM fleet_current WHERE rollout=plan AND action='pause' AND reason='promotion-timeout'
        AND released=1) OR fleet_tick(plan)<>0 THEN RAISE EXCEPTION 'silent canary did not hold'; END IF;
    PERFORM fleet_record(env,gen_random_uuid(),plan,'resume',1,'owner',auth);
    FOR i IN 0..2 LOOP
        fields:=stages->i->'fields'; stage:=(fields->>3)::uuid; next_id:=gen_random_uuid();
        INSERT INTO quote_challenge(nonce,policy,release_id,operation,session_hash,expires_at)
            VALUES('fixture'||i,stage,resource,'fetch','s',clock_timestamp()+interval '30 seconds');
        fields:=jsonb_set(jsonb_set(jsonb_set(fields-17-16-15,'{10}',fields->15),'{4}',fields->3),'{3}',to_jsonb(next_id));
        IF NOT trust_append(jsonb_build_object('fields',fields,'reason','promote','actor','fixture',
            'release',resource,'evidence',jsonb_build_object('nonce','fixture'||i)),'active')
            THEN RAISE EXCEPTION 'fixture promotion'; END IF;
        INSERT INTO trust_seen(policy) VALUES(next_id);
        IF fleet_tick(plan)<>0 THEN RAISE EXCEPTION 'advanced without observation period'; END IF;
        UPDATE workload_trust SET recorded_us=recorded_us-6000000 WHERE id=next_id;
        PERFORM fleet_tick(plan);
        IF i=0 AND NOT EXISTS (SELECT FROM fleet_current WHERE rollout=plan AND released=3 AND action='wave')
            THEN RAISE EXCEPTION 'healthy canary did not release next batch'; END IF;
    END LOOP;
    IF NOT EXISTS (SELECT FROM fleet_current WHERE rollout=plan AND action='complete') OR fleet_tick(plan)<>0
        THEN RAISE EXCEPTION 'missing terminal completion'; END IF;
END $$;
ROLLBACK;
