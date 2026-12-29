package io.envarin.server;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.ws.rs.ClientErrorException;
import java.util.ArrayList;
import java.util.Map;
import java.util.UUID;

/** A read-only observation, scoped to one owner relationship and device. */
final class CryptoInventory {
    private static final ObjectMapper JSON = new ObjectMapper();
    private CryptoInventory() {}

    static Map<String,Object> read(AdminDb db, UUID project, UUID device) throws Exception {
        var owner = db.one("""
                SELECT fingerprint AS pin, floor(extract(epoch FROM enrolled_at))::bigint AS enrolled
                FROM member_device WHERE id=? AND revoked_at IS NULL
                """, device);
        var outside = db.one("""
                SELECT (SELECT count(*) FROM config_set WHERE project_id=? AND holder<>?) AS sets,
                       (SELECT count(*) FROM project_environment WHERE project_id=? AND owner_device<>?) AS environments
                """,project,device,project,device);
        var environments = db.rows("""
                SELECT id FROM project_environment WHERE project_id=? AND owner_device=? ORDER BY id LIMIT 257
                """,project,device);
        var revisions = db.rows("""
                SELECT s.id,s.head,s.digest,r.packet::text AS packet,
                       floor(extract(epoch FROM r.created_at))::bigint AS created,
                       (SELECT count(*) FROM config_revision h WHERE h.set_id=s.id AND h.revision<s.head
                        AND h.packet->'context'->>5 LIKE '%:cc1') AS prior_chacha
                FROM config_set s LEFT JOIN config_revision r ON r.set_id=s.id AND r.revision=s.head
                WHERE s.project_id=? AND s.holder=? ORDER BY s.id LIMIT 65
                """,project,device);
        if (environments.size()>256 || revisions.size()>64) throw new ClientErrorException(413);
        var heads = new ArrayList<Map<String,Object>>();
        for (var row : revisions) {
            var raw = (String)row.remove("packet");
            if (raw == null) throw new ClientErrorException(409);
            heads.add(Map.of("set",row.get("id"),"project",project,"revision",row.get("head"),
                    "packet",JSON.readTree(raw)));
        }
        // Keep outstanding stale and expired records visible. Revoked grants
        // and superseded Agent jobs are outside the current inventory.
        var bindings = db.rows("""
                WITH owned AS (
                    SELECT s.id,s.head FROM config_set s WHERE s.project_id=? AND s.holder=?
                ), routes AS (
                    SELECT i.environment_id,g.set_id,g.revision,'recipient' AS role,d.fingerprint AS pin,
                           d.enrolled_at,LEAST(i.expires_at,m.expires_at) AS expires_at,
                           d.revoked_at IS NOT NULL OR m.suspended_at IS NOT NULL OR o.suspended_at IS NOT NULL
                             OR i.state<>'active' OR NOT invite_allowed(i) AS disabled
                    FROM config_grant g JOIN project_invite i ON i.id=g.invitation
                    JOIN member_device d ON d.id=i.device JOIN membership m ON m.id=d.membership_id
                    LEFT JOIN organization o ON o.id=m.organization_id WHERE g.revoked_at IS NULL
                    UNION ALL
                    SELECT environment_id,set_id,revision,'workload',packet->'context'->>5,NULL,expires_at,
                           NOT service_allowed(environment_id,issuer,subject,client_id)
                    FROM config_release WHERE revoked_at IS NULL
                    UNION ALL
                    SELECT environment_id,set_id,revision,'ci',packet->'context'->>5,NULL,expires_at,NOT pipeline_allowed(g)
                    FROM schema_pipeline g WHERE revoked_at IS NULL
                    UNION ALL
                    SELECT a.environment_id,a.set_id,a.revision,'agent',a.packet->'context'->>10,NULL,a.expires_at,NOT job_allowed(a)
                    FROM agent_job a JOIN owned s ON a.set_id=s.id AND a.revision=s.head
                )
                SELECT b.environment_id,b.set_id,b.revision,b.role,b.pin,b.disabled,
                       floor(extract(epoch FROM b.enrolled_at))::bigint AS enrolled,
                       floor(extract(epoch FROM b.expires_at))::bigint AS expires
                FROM routes b JOIN owned s ON s.id=b.set_id JOIN project_environment e ON e.id=b.environment_id
                WHERE e.project_id=? AND e.owner_device=?
                ORDER BY b.environment_id,b.set_id,b.role,b.pin,b.revision LIMIT 4097
                """,project,device,project,device);
        if (bindings.size()>4096) throw new ClientErrorException(413);
        return Map.of("project",project,"owner",owner,"outside",outside,"bindings",bindings,
                "environments",environments.stream().map(e -> e.get("id")).toList(),
                "heads",heads,"revisions",revisions);
    }
}
