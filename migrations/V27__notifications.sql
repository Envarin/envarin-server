-- Device-scoped preferences and acknowledgements contain no event bodies.
-- Regenerate the feed from current authorizations on every read and dispatch.
CREATE TABLE notification_preferences (
    membership_id uuid NOT NULL, device_id uuid NOT NULL,
    topics text NOT NULL, lead_days integer NOT NULL CHECK (lead_days IN (1,7,14,30)),
    email uuid, webhook uuid,
    PRIMARY KEY (membership_id,device_id),
    FOREIGN KEY (membership_id,device_id) REFERENCES member_device(membership_id,id)
);
CREATE TABLE notification_state (
    membership_id uuid NOT NULL, device_id uuid NOT NULL,
    notice text NOT NULL CHECK (notice ~ '^[0-9a-f]{64}$'),
    seen boolean NOT NULL, wake timestamptz, updated timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (membership_id,device_id,notice),
    FOREIGN KEY (membership_id,device_id) REFERENCES member_device(membership_id,id)
);
-- An operator-provisioned route has a short availability lease. Replacing
-- its binding requires new consent. No destination or credential lives here.
CREATE TABLE notification_channel (
    membership_id uuid NOT NULL, device_id uuid NOT NULL,
    channel text NOT NULL CHECK (channel IN ('email','webhook')),
    binding uuid NOT NULL, live_until timestamptz NOT NULL,
    PRIMARY KEY (membership_id,device_id,channel),
    FOREIGN KEY (membership_id,device_id) REFERENCES member_device(membership_id,id)
);

CREATE VIEW notification_inbox AS
WITH devices AS (
    SELECT d.id,d.membership_id,m.issuer,m.subject,m.organization_id,m.expires_at
    FROM member_device d JOIN membership m ON m.id=d.membership_id
    LEFT JOIN organization o ON o.id=m.organization_id
    WHERE d.revoked_at IS NULL AND m.suspended_at IS NULL AND m.expires_at>now()
        AND o.suspended_at IS NULL
), scopes AS (
    SELECT e.id env,e.owner_device owner_id,p.id project_id,p.organization_id,
        p.name project,e.name environment,holder.expires_at holder_limit
    FROM project_environment e JOIN project p ON p.id=e.project_id
    JOIN organization_owner o USING(organization_id)
    JOIN devices holder ON holder.id=e.owner_device AND holder.membership_id=o.membership_id
    WHERE p.archived_at IS NULL
), routes AS (
    SELECT i.id invite,i.device,i.issuer,i.subject,s.env,s.owner_id,s.project_id,
        least(i.expires_at,d.expires_at,s.holder_limit) deadline
    FROM project_invite i JOIN scopes s ON s.env=i.environment_id
    JOIN devices d ON d.id=i.device AND d.membership_id=i.recipient AND d.issuer=i.issuer
        AND d.subject=i.subject::text AND d.organization_id IS NOT DISTINCT FROM i.organization_id
    WHERE i.state='active' AND i.expires_at>now() AND invite_allowed(i)
), current_grants AS (
    SELECT r.*,g.set_id,g.revision,g.rights,g.id grant_id
    FROM routes r JOIN config_grant g ON g.invitation=r.invite
    JOIN config_set s ON s.id=g.set_id AND s.project_id=r.project_id AND s.holder=r.owner_id
    LEFT JOIN distribution_event de ON de.grant_id=g.id
    WHERE g.revoked_at IS NULL AND g.revision=s.head
        AND (de.packet->'context'->>12) IS DISTINCT FROM 'review'
), pending AS (
    SELECT c.id,c.target,c.author,c.project_id,c.created_at,c.body,c.requirements,c.proposal
    FROM config_change c JOIN config_set s ON s.id=c.target AND s.project_id=c.project_id AND s.holder=c.author
    WHERE c.state='pending'
), rules AS (
    SELECT c.id,c.target,c.author,e.env,c.created_at,
        (v.total>=(rule.value->>'approvals')::int AND v.inside>=(rule.value->>'internal')::int) ready
    FROM pending c CROSS JOIN LATERAL jsonb_each(c.requirements) rule
    JOIN scopes e ON e.env=rule.key::uuid AND e.owner_id=c.author AND e.project_id=c.project_id
    CROSS JOIN LATERAL (
        SELECT count(*) total,count(*) FILTER (WHERE i.organization_id=e.organization_id) inside
        FROM change_vote w JOIN project_invite i ON i.id=w.invitation
        WHERE w.change_id=c.id AND w.environment_id=e.env AND w.decision='approve'
    ) v WHERE (rule.value->>'approvals')::int>0
), confirmed AS (
    SELECT DISTINCT ON (x.set_id,x.environment_id) x.* FROM config_export x
    WHERE confirmed_at IS NOT NULL ORDER BY set_id,environment_id,confirmed_at DESC,id
), services AS (
    SELECT 'workload' kind,r.id,r.environment_id,r.set_id,r.revision,r.expires_at
    FROM config_release r WHERE revoked_at IS NULL AND expires_at>now()
        AND service_allowed(environment_id,issuer,subject,client_id)
        AND trust_allowed(environment_id,target_id,client_id,subject,packet->'context'->>5)
    UNION ALL SELECT 'pipeline',id,environment_id,set_id,revision,expires_at
    FROM schema_pipeline g WHERE revoked_at IS NULL AND expires_at>now() AND pipeline_allowed(g)
    UNION ALL SELECT 'agent',id,environment_id,set_id,revision,expires_at
    FROM agent_job j WHERE expires_at>now() AND job_allowed(j)
), events(device_id,env,topic,kind,ref,invite,set_id,revision,stamp,deadline) AS (
    SELECT r.owner_id,r.env,'proposals','proposal',p.id,r.invite,r.set_id,r.revision,p.created_at,NULL::timestamptz
    FROM current_grants r JOIN config_proposal p ON p.grant_id=r.grant_id
    WHERE p.state='pending' AND NOT EXISTS (SELECT FROM pending c WHERE c.proposal=p.id)
    UNION ALL
    SELECT r.device,r.env,'proposals',p.state,p.id,r.invite,s.id,g.revision,p.created_at,NULL
    FROM routes r JOIN config_grant g ON g.invitation=r.invite JOIN config_proposal p ON p.grant_id=g.id
    JOIN config_set s ON s.id=g.set_id AND s.holder=r.owner_id AND s.project_id=r.project_id
    WHERE p.state IN ('applied','rejected') AND p.created_at>now()-interval '30 days'
    UNION ALL
    SELECT r.device,r.env,'approvals','review',c.id,r.invite,c.target,NULL,c.created_at,NULL
    FROM routes r JOIN change_reviewer cr ON cr.invitation=r.invite AND cr.removed_at IS NULL
    JOIN pending c ON c.project_id=r.project_id AND c.author=r.owner_id
    WHERE c.body->'governance'->'notes'->r.invite::text->'context'->>7=cr.code
        AND NOT EXISTS (SELECT FROM change_vote v WHERE v.change_id=c.id AND v.environment_id=r.env
                        AND v.issuer=r.issuer AND v.subject=r.subject)
    UNION ALL
    SELECT author,env,'approvals',CASE WHEN ready THEN 'publish' ELSE 'waiting' END,id,NULL,target,NULL,created_at,NULL
    FROM rules r WHERE NOT ready OR NOT EXISTS (SELECT FROM rules other WHERE other.id=r.id AND NOT other.ready)
    UNION ALL
    SELECT r.device,r.env,'publication','published',r.grant_id,r.invite,r.set_id,r.revision,v.created_at,NULL
    FROM current_grants r JOIN config_revision v ON v.set_id=r.set_id AND v.revision=r.revision
    WHERE string_to_array(r.rights,',') && ARRAY['config.read','secret.read','secret.name']
    UNION ALL
    SELECT dest.id,r.env,'access',CASE WHEN dest.id=r.device THEN 'received' ELSE 'shared' END,
           r.invite,r.invite,NULL,NULL,NULL,r.deadline
    FROM routes r CROSS JOIN LATERAL (VALUES (r.device),(r.owner_id)) dest(id)
    UNION ALL
    SELECT e.owner_id,e.env,'access',v.kind,v.id,NULL,s.id,v.revision,NULL,v.expires_at
    FROM services v JOIN scopes e ON e.env=v.environment_id
    JOIN config_set s ON s.id=v.set_id AND s.holder=e.owner_id AND s.project_id=e.project_id AND s.head=v.revision
    UNION ALL
    SELECT e.owner_id,e.env,'deployment',CASE WHEN x.revision<s.head THEN 'outdated' ELSE 'confirmed' END,
           x.id,NULL,s.id,x.revision,x.confirmed_at,NULL
    FROM confirmed x JOIN scopes e ON e.env=x.environment_id
    JOIN config_set s ON s.id=x.set_id AND s.holder=e.owner_id AND s.project_id=e.project_id
    UNION ALL
    SELECT r.device,r.env,'deployment','confirm',x.id,r.invite,r.set_id,r.revision,x.reported_at,NULL
    FROM current_grants r CROSS JOIN LATERAL (
        SELECT id,reported_at,confirmed_at FROM config_export
        WHERE grant_id=r.grant_id AND device_id=r.device AND set_id=r.set_id
            AND environment_id=r.env AND revision=r.revision ORDER BY reported_at DESC,id LIMIT 1
    ) x WHERE x.confirmed_at IS NULL AND 'deployment.confirm'=ANY(string_to_array(r.rights,','))
    UNION ALL
    SELECT e.owner_id,e.env,'deployment','release',r.id,NULL,r.set_id,r.revision,r.created_at,NULL
    FROM config_release r JOIN scopes e ON e.env=r.environment_id
    JOIN config_set s ON s.id=r.set_id AND s.holder=e.owner_id AND s.project_id=e.project_id
    WHERE r.revoked_at IS NULL AND r.revision<s.head
    UNION ALL
    SELECT e.owner_id,e.env,'checks','verify',r.id,NULL,r.set_id,r.revision,w.received_at,NULL
    FROM config_release r JOIN scopes e ON e.env=r.environment_id
    JOIN config_set s ON s.id=r.set_id AND s.holder=e.owner_id AND s.project_id=e.project_id AND s.head=r.revision
    CROSS JOIN LATERAL (SELECT max(o.received_at) received_at FROM report_challenge c
        JOIN workload_report o ON o.nonce=c.nonce WHERE c.release_id=r.id AND c.mode='environment') w
    WHERE r.revoked_at IS NULL AND r.expires_at>now() AND w.received_at>now()-interval '5 minutes'
), visible AS (
    SELECT d.membership_id,a.*,s.project_id,s.project,s.environment,
        encode(sha256(convert_to(jsonb_build_array(a.kind,a.ref,a.env,a.invite,a.set_id,a.revision,
            extract(epoch FROM a.deadline),CASE WHEN a.kind='verify' THEN extract(epoch FROM a.stamp) END)::text,'UTF8')),'hex') notice
    FROM events a JOIN devices d ON d.id=a.device_id JOIN scopes s ON s.env=a.env
    LEFT JOIN notification_preferences p ON p.device_id=a.device_id AND p.membership_id=d.membership_id
    WHERE (p.topics IS NULL OR a.topic=ANY(string_to_array(p.topics,',')))
        AND (a.deadline IS NULL OR a.deadline<=now()+make_interval(days=>coalesce(p.lead_days,7)))
)
SELECT v.*,coalesce(n.seen,false) seen,n.wake,person.display_name AS recipient_name
FROM visible v LEFT JOIN notification_state n USING(membership_id,device_id,notice)
LEFT JOIN project_invite i ON i.id=v.invite AND v.kind IN ('shared','proposal')
LEFT JOIN membership person ON person.id=i.recipient;

-- Minimal interface for optional delivery. No project names, event bodies,
-- action links, approval content, recipient addresses or secrets.
CREATE VIEW notification_dispatch AS
SELECT i.membership_id,i.device_id,i.notice,i.topic,c.channel,c.binding,i.wake
FROM notification_inbox i JOIN notification_preferences p USING(membership_id,device_id)
JOIN notification_channel c USING(membership_id,device_id)
WHERE NOT i.seen AND (i.wake IS NULL OR i.wake<=now()) AND c.live_until>now()
    AND i.topic<>'checks'
    AND c.binding=CASE c.channel WHEN 'email' THEN p.email ELSE p.webhook END;
