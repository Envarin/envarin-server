package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import java.time.Instant;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.*;

@RequestScoped
class WorkloadTrust {
    static final ObjectMapper JSON = new ObjectMapper();
    private static final String VERSION = "envarin.poc/config-v1";
    private static final SecureRandom RANDOM = new SecureRandom();
    @Inject AdminDb db;
    @Inject org.eclipse.microprofile.jwt.JsonWebToken token;

    private static void allow(boolean ok) {
        if (!ok) throw new ForbiddenException();
    }

    private static String random() {
        var bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    private static String hash(String text) {
        return MemberProof.digest(text.getBytes(StandardCharsets.UTF_8));
    }

    private String session() {
        return hash(token.getRawToken());
    }

    private void append(ObjectNode doc, String state) throws Exception {
        if (!Boolean.TRUE.equals(db.one("SELECT trust_append(?::jsonb,?) AS ok",doc.toString(),state).get("ok")))
            throw new ClientErrorException(409);
    }

    void owner(AdminDb.Actor actor, UUID project, UUID env) throws Exception {
        db.one("SELECT id FROM project_environment WHERE id=? AND project_id=? AND owner_device=? FOR UPDATE",
                env,project,actor.device());
    }

    Object list(UUID env) throws Exception {
        return db.rows("""
            SELECT id,target_id,state,kind,evidence->'fields'->>7 AS pin,deadline::text AS deadline,
                evidence->'fields'->>5 AS client,ordinal, evidence->>'reason' AS reason,
                evidence->'fields'->>10 AS digest, evidence->'fields'->>15 AS candidate,
                evidence->'fields'->>16 AS starts, evidence->'fields'->>17 AS retires
            FROM trust_current WHERE environment_id=? ORDER BY target_id
            """,env);
    }

    // A monitor suspension or attested promotion creates a new state ID.
    // Return the latest owner authorization for these keys separately from
    // service telemetry. Never return raw quotes, proof challenges or tickets.
    Object inventory(UUID env) throws Exception {
        var rows = db.rows("""
            SELECT t.id,t.target_id,t.state,t.ordinal,t.evidence->>'reason' AS reason,
                   t.evidence->'fields'->>10 AS digest,
                   floor(extract(epoch FROM t.deadline))::bigint AS deadline,
                   floor(extract(epoch FROM s.observed_at))::bigint AS seen,
                   floor(extract(epoch FROM statement_timestamp()))::bigint AS checked,
                   a.fields::text AS fields,a.proof::text AS proof,
                   m.health::text AS health, history.items::text AS history
            FROM trust_current t
            LEFT JOIN LATERAL (
                SELECT h.evidence->'fields' AS fields,h.evidence->'proof' AS proof
                FROM workload_trust h
                WHERE h.environment_id=t.environment_id AND h.target_id=t.target_id
                  AND h.ordinal<=t.ordinal AND h.evidence->'proof' IS NOT NULL
                  AND h.evidence->'fields'->>7=t.evidence->'fields'->>7
                ORDER BY h.ordinal DESC LIMIT 1
            ) a ON true
            LEFT JOIN trust_seen s ON s.policy=CASE WHEN t.state='suspended'
                THEN (t.evidence->'fields'->>4)::uuid ELSE t.id END
            LEFT JOIN trust_monitor m ON m.policy=s.policy
            LEFT JOIN LATERAL (
                SELECT jsonb_agg(jsonb_build_object('at',us/1000000,'result',result,'policy',id)
                                 ORDER BY us DESC,ordinal DESC,position) AS items
                FROM (
                    SELECT h.id,h.ordinal,h.recorded_us AS us,0 AS position,
                           coalesce(h.evidence->>'reason',CASE WHEN h.evidence->'fields'->>4='initial'
                               THEN 'enrolled' ELSE 'replaced' END) AS result
                    FROM workload_trust h WHERE h.environment_id=t.environment_id AND h.target_id=t.target_id
                    UNION ALL
                    SELECT h.id,h.ordinal,(e.item->>0)::bigint,e.n,e.item->>1
                    FROM workload_trust h JOIN trust_monitor r ON r.policy=h.id
                    CROSS JOIN LATERAL jsonb_array_elements(r.events) WITH ORDINALITY AS e(item,n)
                    WHERE h.environment_id=t.environment_id AND h.target_id=t.target_id
                    ORDER BY us DESC,ordinal DESC,position LIMIT 24
                ) recent
            ) history ON true
            WHERE t.environment_id=? ORDER BY t.target_id
            """,env);
        for (var row : rows) {
            for (String key : List.of("fields","proof","history","health"))
                if (row.get(key)!=null) row.put(key,JSON.readTree((String)row.get(key)));
        }
        return rows;
    }

    Object enroll(AdminDb.Actor actor, UUID project, UUID env, byte[] raw) throws Exception {
        var doc = ConfigPacket.parse(raw, 16384);
        var f = doc.path("fields");
        allow(doc.isObject() && doc.size()==2 && f.isArray() && (f.size()==12 || f.size()==15 || f.size()==18));
        List<String> fields = new ArrayList<>();
        for (var item:f) {
            allow(item.isTextual() && item.textValue().length()<=1024);
            fields.add(item.textValue());
        }
        // project, environment, target, ID, predecessor, client, subject, device pin,
        // restricted AK SPKI, SHA-256 selection, expected composite, freshness seconds.
        allow(project.toString().equals(fields.get(0)) && env.toString().equals(fields.get(1)));
        for (int i : new int[]{2,3,6}) AdminDb.id(fields.get(i));
        if (!fields.get(4).equals("initial")) AdminDb.id(fields.get(4));
        String kind = f.path(12).asText("workload");
        allow(Set.of("workload","agent","ci","witness").contains(kind));
        if (f.size()>=15) {
            allow(fields.get(13).matches("0|[1-9][0-9]{1,5}"));
            int silence = Integer.parseInt(fields.get(13));
            allow(silence==0 || (silence>=30 && silence<=604800));
        }
        if (f.size()==18) {
            if (!db.rows("""
                SELECT 1 FROM fleet_members m JOIN fleet_current r USING(rollout)
                WHERE m.environment_id=? AND m.target_id=?
                AND (r.action NOT IN ('cancel','complete') OR m.stage->'fields'->>3=?) LIMIT 1
                """,env,AdminDb.id(fields.get(2)),fields.get(3)).isEmpty()) throw new ClientErrorException(409);
            allow(IndependentProof.required(f) && !"initial".equals(fields.get(4))
                && fields.get(15).matches("[0-9a-f]{64}") && !fields.get(15).equals(fields.get(10))
                && fields.get(16).matches("[1-9][0-9]{9}") && fields.get(17).matches("[1-9][0-9]{9}"));
            long start = Long.parseLong(fields.get(16)), end = Long.parseLong(fields.get(17));
            long now = Instant.now().getEpochSecond();
            allow(start < end && end > now && end-start<=7*86400 && start<=now+30*86400);
        }
        if ("witness".equals(kind)) db.one("SELECT id FROM project WHERE id=? FOR UPDATE",project);
        if (!db.rows("""
                SELECT id FROM trust_current WHERE (environment_id=? AND target_id=? AND kind<>?)
                OR (kind=? AND kind<>'workload' AND project_id=? AND (kind='witness' OR environment_id=?)
                   AND (environment_id,target_id)<>(?,?) AND evidence->'fields'->>5=? AND evidence->'fields'->>6=?)
                """,env,AdminDb.id(fields.get(2)),kind,kind,project,env,env,AdminDb.id(fields.get(2)),
                fields.get(5),fields.get(6)).isEmpty()) throw new ClientErrorException(409);
        var member = db.one("SELECT fingerprint,evidence::text AS public FROM member_device WHERE id=?",actor.device());
        var signing = JSON.readTree((String)member.get("public")).get("signing");
        try {
            allow(fields.get(5).matches("[a-zA-Z0-9._-]{1,100}") && TpmQuote.binary(fields.get(7)).length==32
                    && fields.get(10).matches("[0-9a-f]{64}") && fields.get(11).matches("[1-9][0-9]{1,2}"));
            int ttl = Integer.parseInt(fields.get(11));
            allow(ttl >= 15 && ttl <= 120);
            if (IndependentProof.required(f)) IndependentProof.key(fields.get(14));
            TpmQuote.key(fields.get(8));
            TpmQuote.selection(fields.get(9));
            MemberProof.verify(signing,doc.path("proof"),JSON.writeValueAsBytes(List.of(VERSION,"workload-trust",fields)));
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            throw new ForbiddenException();
        }
        if (f.size()==18) ((ObjectNode)doc).put("reason","stage");
        append(((ObjectNode)doc).put("actor",(String)member.get("fingerprint")),"active");
        return Map.of("id",fields.get(3));
    }

    // Existing service resources supply the live grant and public contact. The
    // witness grant has no contact, so the owner pin binds its presented key.
    Map<String,Object> machine(String kind, UUID scope, String contact, String binding) {
        var row = new HashMap<String,Object>();
        row.put("kind",kind);
        row.put(kind.equals("witness") ? "project_id" : "environment_id",scope);
        row.put("client_id",token.getClaim("azp"));
        row.put("subject",token.getSubject());
        row.put("receipt",hash(kind+"|"+scope+"|"+binding));
        row.put("workload",contact);
        return row;
    }

    private JsonNode policy(Map<String,Object> row) throws Exception {
        String kind=(String)row.getOrDefault("kind","workload");
        boolean witness=kind.equals("witness");
        Object scope=row.get(witness?"project_id":"environment_id");
        if (witness) db.one("SELECT id FROM project WHERE id=? FOR SHARE",scope);
        else db.one("SELECT id FROM project_environment WHERE id=? FOR UPDATE",scope);
        String where=witness?"project_id=?":"environment_id=?";
        if (db.rows("SELECT 1 FROM trust_current WHERE "+where+" AND kind=? LIMIT 1",scope,kind).isEmpty()) return null;
        String query="SELECT id,environment_id FROM trust_current WHERE "+where+" AND kind=? ";
        var current = kind.equals("workload")
                ? db.one(query+"AND target_id=?",scope,kind,row.get("target_id"))
                : db.one(query+"AND evidence->'fields'->>5=? AND evidence->'fields'->>6=?",
                    scope,kind,row.get("client_id"),row.get("subject").toString());
        if (witness) db.one("SELECT id FROM project_environment WHERE id=? FOR UPDATE",current.get("environment_id"));
        var live=db.one("""
                SELECT evidence::text AS data FROM trust_current WHERE id=? AND state='active'
                    AND (deadline IS NULL OR deadline>clock_timestamp())
                """,current.get("id"));
        var f = JSON.readTree((String)live.get("data")).get("fields");
        allow(f.get(5).asText().equals(row.get("client_id")) && f.get(6).asText().equals(row.get("subject").toString()));
        if (!witness) allow(f.get(7).asText().equals(MemberProof.contactPin(JSON.readTree((String)row.get("workload")))));
        return f;
    }

    private String session(Map<String,Object> row) {
        return hash(session()+"|"+row.get("receipt"));
    }

    void check(UUID id, Map<String,Object> release, String operation, String ticket) throws Exception {
        var f = policy(release);
        if (f==null) {
            allow(ticket==null);
            return;
        }
        allow(ticket!=null && ticket.matches("[0-9a-f]{64}"));
        db.one("""
            DELETE FROM quote_challenge WHERE ticket_hash=? AND session_hash=? AND policy=? AND release_id=?
            AND operation=? AND expires_at>clock_timestamp() RETURNING nonce
            """,hash(ticket),session(release),AdminDb.id(f.get(3).asText()),id,operation);
    }

    Object begin(UUID id, Map<String,Object> release, String operation) throws Exception {
        var f = policy(release);
        allow(f!=null && (release.containsKey("kind") ?
                operation!=null && operation.matches("(GET|POST) /v1/[a-z0-9/-]{1,300}") :
                Set.of("fetch","challenge","report").contains(operation)));
        var nonce = random();
        db.one("""
            WITH expired AS (DELETE FROM quote_challenge WHERE expires_at<=clock_timestamp() RETURNING 1)
            SELECT count(*) FROM expired
            """);
        // New requests cannot evict other live challenges for the same deployment.
        if (!Boolean.TRUE.equals(db.one("SELECT count(*)<128 AS ok FROM quote_challenge WHERE release_id=?",id).get("ok")))
            throw new ClientErrorException(429);
        db.update("""
            INSERT INTO quote_challenge(nonce,policy,release_id,operation,session_hash,expires_at)
            VALUES(?,?,?,?,?,clock_timestamp()+?*interval '1 second')
            """,nonce,AdminDb.id(f.get(3).asText()),id,operation,session(release),f.get(11).asInt());
        return Map.of("nonce",nonce,"pcrs",f.get(9).asText(),"receipt",release.get("receipt"),
                "independent",IndependentProof.required(f),"health",IndependentProof.required(f));
    }

    private void observe(UUID policy, String result, JsonNode health) throws Exception {
        db.update("""
            INSERT INTO trust_monitor(policy,events,health)
            VALUES (?,jsonb_build_array(jsonb_build_array(
                floor(extract(epoch FROM clock_timestamp())*1000000)::bigint,?::text)),?::jsonb)
            ON CONFLICT(policy) DO UPDATE SET
                events=(excluded.events || trust_monitor.events) - 24,
                health=coalesce(excluded.health,trust_monitor.health)
            """,policy,result,health==null ? null : health.toString());
    }

    Response finish(UUID id, Map<String,Object> release, byte[] raw) throws Exception {
        var f = policy(release);
        allow(f!=null);
        var doc = ConfigPacket.parse(raw,16384);
        String nonce = doc.path("nonce").asText("");
        allow(nonce.matches("[0-9a-f]{64}") && doc.isObject() && doc.size()<=(doc.has("health") ? 7 : 6));
        var policy = AdminDb.id(f.get(3).asText());
        db.one("""
            SELECT nonce FROM quote_challenge WHERE nonce=? AND policy=? AND release_id=? AND session_hash=?
            AND expires_at>clock_timestamp() AND ticket_hash IS NULL FOR UPDATE
            """,nonce,policy,id,session(release));
        boolean matches, verified, promote;
        try {
            byte[] quote = TpmQuote.binary(doc.path("quote").asText(""));
            var device = release.get("workload")==null ? doc.path("contact") : JSON.readTree((String)release.get("workload"));
            allow(f.get(7).asText().equals(MemberProof.contactPin(device)));
            MemberProof.verify(device.get("signing"),doc.path("proof"),JSON.writeValueAsBytes(
                    List.of(VERSION,"workload-quote",nonce,release.get("receipt"),MemberProof.digest(quote))));
            String measured = TpmQuote.measurement(TpmQuote.key(f.get(8).asText()),nonce,f.get(9).asText(),
                    quote,TpmQuote.binary(doc.path("signature").asText("")));
            promote = f.size()==18 && measured.equals(f.get(15).asText())
                    && Instant.now().getEpochSecond()>=f.get(16).asLong();
            matches = promote || measured.equals(f.get(10).asText());
            ArrayNode effective = f.deepCopy();
            effective.set(10,JSON.getNodeFactory().textNode(measured));
            verified = !matches || IndependentProof.verify(effective,doc,(String)release.get("receipt"),MemberProof.digest(quote));
            if (matches && verified && doc.has("health")) {
                String baseline = f.get(3).asText();
                var current = db.one("SELECT evidence->>'reason' AS reason FROM workload_trust WHERE id=?",policy);
                if ("promote".equals(current.get("reason"))) baseline = f.get(4).asText();
                verified = IndependentProof.health(effective,doc,baseline,Instant.now().getEpochSecond());
            }
        } catch (GeneralSecurityException | RuntimeException e) {
            observe(policy,"invalid",null);
            db.update("DELETE FROM quote_challenge WHERE nonce=?",nonce);
            return Response.status(403).build();
        }
        if (!verified) {
            observe(policy,"unconfirmed",null);
            db.update("DELETE FROM quote_challenge WHERE nonce=?",nonce);
            return Response.status(403).build();
        }
        if (!matches) {
            ((ObjectNode)doc).remove("health");
            db.update("DELETE FROM quote_challenge WHERE nonce=? AND expires_at>clock_timestamp()",nonce);
            var event = JSON.createObjectNode().put("actor",f.get(7).asText()).put("release",id.toString());
            var fields = event.putArray("fields");
            for (var field : f) fields.add(field);
            fields.set(3,JSON.getNodeFactory().textNode(UUID.randomUUID().toString()));
            fields.set(4,f.get(3));
            event.put("reason","measurement");
            event.set("evidence",doc);
            append(event,"suspended");
            // Return normally so the denial and suspension commit together.
            return Response.status(403).build();
        }
        if (promote) {
            // Commit the verified boot and retarget just this live challenge.
            // Every outstanding ticket for the earlier policy stays invalid.
            UUID next = UUID.randomUUID();
            var event = JSON.createObjectNode().put("actor",f.get(7).asText())
                    .put("reason","promote").put("release",id.toString());
            var fields = event.putArray("fields");
            for (int i=0;i<15;i++) fields.add(f.get(i));
            fields.set(3,JSON.getNodeFactory().textNode(next.toString()));
            fields.set(4,f.get(3));
            fields.set(10,f.get(15));
            event.set("evidence",doc);
            append(event,"active");
            policy=next;
        }
        // Preserve the last successful proof even for sporadic devices
        // with no mandatory silence window. Fleet decisions require it.
        db.update("""
            INSERT INTO trust_seen(policy) SELECT id FROM trust_current WHERE id=?
                AND (deadline IS NULL OR deadline>clock_timestamp())
            ON CONFLICT(policy) DO UPDATE SET observed_at=clock_timestamp()
            """,policy);
        observe(policy,doc.has("health") ? "monitored" : IndependentProof.required(f) ? "independent" : "local",
                doc.get("health"));
        var ticket = random();
        db.update("UPDATE quote_challenge SET ticket_hash=? WHERE nonce=? AND expires_at>clock_timestamp()",
                hash(ticket),nonce);
        return Response.ok(Map.of("ticket",ticket)).header("Cache-Control","no-store").build();
    }
}
