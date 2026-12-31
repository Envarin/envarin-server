package io.envarin.server;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.ws.rs.ClientErrorException;
import java.util.ArrayList;
import java.util.Map;
import java.util.UUID;

/** Routing metadata for one owner device. Titles and workload results stay encrypted. */
final class OwnerDashboard {
    private OwnerDashboard() {}
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String SCOPE = """
            WITH scope AS (SELECT ?::uuid AS project, ?::uuid AS device),
            sets AS (SELECT s.* FROM config_set s,scope WHERE s.project_id=scope.project AND s.holder=scope.device),
            envs AS (SELECT e.* FROM project_environment e,scope
                     WHERE e.project_id=scope.project AND e.owner_device=scope.device)
            """;

    static Map<String,Object> read(AdminDb db, UUID project, UUID device) throws Exception {
        var environments = db.rows(SCOPE + "SELECT id,name FROM envs ORDER BY name,id LIMIT 257",project,device);
        var revisions = db.rows(SCOPE + """
                SELECT s.id,s.head,r.packet::text AS packet FROM sets s
                JOIN config_revision r ON r.set_id=s.id AND r.revision=s.head ORDER BY s.id LIMIT 65
                """,project,device);
        if (environments.size()>256 || revisions.size()>64) throw new ClientErrorException(413);
        var heads = new ArrayList<Map<String,Object>>();
        for (var row : revisions) {
            heads.add(Map.of("set",row.get("id"),"project",project,"revision",row.get("head"),
                    "packet",JSON.readTree((String)row.get("packet"))));
        }
        var outside = db.one(SCOPE + """
                SELECT EXISTS(SELECT FROM config_set s,scope WHERE s.project_id=scope.project AND s.holder<>scope.device)
                    OR EXISTS(SELECT FROM project_environment e,scope
                              WHERE e.project_id=scope.project AND e.owner_device<>scope.device) AS partial
                """,project,device);
        var proposals = db.rows(SCOPE + """
                SELECT p.id,p.kind,g.set_id,g.revision,i.environment_id,g.invitation,
                    g.revision<>s.head OR g.revoked_at IS NOT NULL OR i.state<>'active'
                      OR i.expires_at<=clock_timestamp() OR NOT invite_allowed(i) AS stale,
                    floor(extract(epoch FROM p.created_at))::bigint AS created
                FROM config_proposal p JOIN config_grant g ON g.id=p.grant_id JOIN sets s ON s.id=g.set_id
                JOIN project_invite i ON i.id=g.invitation JOIN envs e ON e.id=i.environment_id
                WHERE p.state='pending' AND NOT EXISTS (
                    SELECT FROM config_change c WHERE c.proposal=p.id AND c.state='pending')
                ORDER BY p.created_at,p.id
                """,project,device);
        // Keep one row per approval rule. The client groups these by change ID,
        // including changes waiting for publication after the last vote.
        var approvals = db.rows(SCOPE + """
                SELECT c.id,c.target AS set_id,c.proposal,e.id AS environment_id,
                    (rule.value->>'approvals')::int AS required,(rule.value->>'internal')::int AS internal_required,
                    votes.approved,votes.internal_approved,floor(extract(epoch FROM c.created_at))::bigint AS created
                FROM config_change c JOIN sets s ON c.target=s.id AND c.author=s.holder AND c.project_id=s.project_id
                JOIN project p ON p.id=s.project_id
                CROSS JOIN LATERAL jsonb_each(c.requirements) rule
                JOIN envs e ON e.id=rule.key::uuid
                CROSS JOIN LATERAL (
                    SELECT count(*)::int AS approved,
                        count(*) FILTER (WHERE i.organization_id=p.organization_id)::int AS internal_approved
                    FROM change_vote v JOIN project_invite i ON i.id=v.invitation
                    WHERE v.change_id=c.id AND v.environment_id=e.id AND v.decision='approve'
                ) votes
                WHERE c.state='pending' AND (rule.value->>'approvals')::int>0 ORDER BY c.created_at,c.id,e.name
                """,project,device);
        var deliveries = db.rows(SCOPE + """
                SELECT DISTINCT ON (x.set_id,x.environment_id) x.set_id,x.environment_id,x.revision,
                    floor(extract(epoch FROM x.confirmed_at))::bigint AS confirmed
                FROM config_export x JOIN sets s ON s.id=x.set_id JOIN envs e ON e.id=x.environment_id
                ORDER BY x.set_id,x.environment_id,x.confirmed_at DESC NULLS LAST,x.reported_at DESC,x.id
                """,project,device);
        var releases = db.rows(SCOPE + """
                SELECT r.id,r.set_id,r.environment_id,r.target_id,r.revision,r.client_id,r.subject,
                    r.packet->'context'->>5 AS pin,coalesce(r.packet->'context'->>11,'unavailable') AS readiness,
                    floor(extract(epoch FROM r.expires_at))::bigint AS expires,
                    r.revision=s.head AND r.expires_at>clock_timestamp()
                      AND service_allowed(r.environment_id,r.issuer,r.subject,r.client_id)
                      AND trust_allowed(r.environment_id,r.target_id,r.client_id,r.subject,r.packet->'context'->>5) AS current
                FROM config_release r JOIN sets s ON s.id=r.set_id JOIN envs e ON e.id=r.environment_id
                WHERE r.revoked_at IS NULL ORDER BY r.created_at DESC
                """,project,device);
        var services = db.rows(SCOPE + """
                SELECT 'CI' AS kind,g.set_id,g.environment_id,g.client_id,
                    floor(extract(epoch FROM g.expires_at))::bigint AS expires
                FROM schema_pipeline g JOIN sets s ON s.id=g.set_id JOIN envs e ON e.id=g.environment_id
                WHERE g.revoked_at IS NULL AND g.expires_at>now() AND pipeline_allowed(g)
                UNION ALL
                SELECT 'Agent',j.set_id,j.environment_id,j.client_id,floor(extract(epoch FROM j.expires_at))::bigint
                FROM agent_job j JOIN sets s ON s.id=j.set_id AND s.head=j.revision JOIN envs e ON e.id=j.environment_id
                WHERE j.expires_at>now() AND job_allowed(j)
                """,project,device);
        var active = db.rows(SCOPE + """
                SELECT i.id,i.environment_id FROM project_invite i JOIN envs e ON e.id=i.environment_id
                WHERE i.state='active' AND i.expires_at>now() AND invite_allowed(i)
                """,project,device);
        return Map.ofEntries(Map.entry("project",project),Map.entry("device",device),
                Map.entry("partial",outside.get("partial")),Map.entry("environments",environments),
                Map.entry("heads",heads),Map.entry("proposals",proposals),Map.entry("approvals",approvals),
                Map.entry("deliveries",deliveries),Map.entry("releases",releases),
                Map.entry("services",services),Map.entry("active",active));
    }
}
