package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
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
            SELECT DISTINCT ON (target_id) id,target_id,state,evidence->'fields'->>7 AS pin,
                evidence->'fields'->>5 AS client,ordinal
            FROM workload_trust WHERE environment_id=? ORDER BY target_id,ordinal DESC
            """,env);
    }

    Object enroll(AdminDb.Actor actor, UUID project, UUID env, byte[] raw) throws Exception {
        var doc = ConfigPacket.parse(raw, 16384);
        var f = doc.path("fields");
        allow(doc.isObject() && doc.size()==2 && f.isArray() && f.size()==12);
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
        var member = db.one("SELECT fingerprint,evidence::text AS public FROM member_device WHERE id=?",actor.device());
        var signing = JSON.readTree((String)member.get("public")).get("signing");
        try {
            allow(fields.get(5).matches("[a-zA-Z0-9._-]{1,100}") && TpmQuote.binary(fields.get(7)).length==32
                    && fields.get(10).matches("[0-9a-f]{64}") && fields.get(11).matches("[1-9][0-9]{1,2}"));
            int ttl = Integer.parseInt(fields.get(11));
            allow(ttl >= 15 && ttl <= 120);
            TpmQuote.key(fields.get(8));
            TpmQuote.selection(fields.get(9));
            MemberProof.verify(signing,doc.path("proof"),JSON.writeValueAsBytes(List.of(VERSION,"workload-trust",fields)));
        } catch (IllegalArgumentException | GeneralSecurityException e) {
            throw new ForbiddenException();
        }
        append(((ObjectNode)doc).put("actor",(String)member.get("fingerprint")),"active");
        return Map.of("id",fields.get(3));
    }

    // Lock the environment across the live release check and use of its trust state.
    private JsonNode policy(Map<String,Object> release) throws Exception {
        Object env = release.get("environment_id");
        db.one("SELECT id FROM project_environment WHERE id=? FOR UPDATE",env);
        if (db.rows("SELECT 1 FROM workload_trust WHERE environment_id=? LIMIT 1",env).isEmpty()) return null;
        var row = db.one("""
            SELECT state,evidence::text AS data FROM workload_trust
            WHERE environment_id=? AND target_id=? ORDER BY ordinal DESC LIMIT 1
            """,env,release.get("target_id"));
        var f = JSON.readTree((String)row.get("data")).get("fields");
        allow("active".equals(row.get("state")) && f.get(5).asText().equals(release.get("client_id"))
                && f.get(6).asText().equals(release.get("subject").toString())
                && f.get(7).asText().equals(MemberProof.contactPin(JSON.readTree((String)release.get("workload")))));
        return f;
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
            """,hash(ticket),session(),AdminDb.id(f.get(3).asText()),id,operation);
    }

    Object begin(UUID id, Map<String,Object> release, String operation) throws Exception {
        var f = policy(release);
        allow(f!=null && Set.of("fetch","challenge","report").contains(operation));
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
            """,nonce,AdminDb.id(f.get(3).asText()),id,operation,session(),f.get(11).asInt());
        return Map.of("nonce",nonce,"pcrs",f.get(9).asText(),"receipt",release.get("receipt"));
    }

    Response finish(UUID id, Map<String,Object> release, byte[] raw) throws Exception {
        var f = policy(release);
        allow(f!=null);
        var doc = ConfigPacket.parse(raw,16384);
        String nonce = doc.path("nonce").asText("");
        allow(nonce.matches("[0-9a-f]{64}") && doc.size()==4);
        var policy = AdminDb.id(f.get(3).asText());
        db.one("""
            SELECT nonce FROM quote_challenge WHERE nonce=? AND policy=? AND release_id=? AND session_hash=?
            AND expires_at>clock_timestamp() AND ticket_hash IS NULL FOR UPDATE
            """,nonce,policy,id,session());
        boolean matches;
        try {
            byte[] quote = TpmQuote.binary(doc.path("quote").asText(""));
            var device = JSON.readTree((String)release.get("workload"));
            MemberProof.verify(device.get("signing"),doc.path("proof"),JSON.writeValueAsBytes(
                    List.of(VERSION,"workload-quote",nonce,release.get("receipt"),MemberProof.digest(quote))));
            matches = TpmQuote.matches(TpmQuote.key(f.get(8).asText()),nonce,f.get(9).asText(),
                    f.get(10).asText(),quote,TpmQuote.binary(doc.path("signature").asText("")));
        } catch (GeneralSecurityException | RuntimeException e) {
            db.update("DELETE FROM quote_challenge WHERE nonce=?",nonce);
            return Response.status(403).build();
        }
        if (!matches) {
            db.update("DELETE FROM quote_challenge WHERE nonce=? AND expires_at>clock_timestamp()",nonce);
            var event = JSON.createObjectNode().put("actor",f.get(7).asText()).put("release",id.toString());
            var fields = event.putArray("fields");
            for (var field : f) fields.add(field);
            fields.set(3,JSON.getNodeFactory().textNode(UUID.randomUUID().toString()));
            fields.set(4,f.get(3));
            event.set("evidence",doc);
            append(event,"suspended");
            // Return normally so the denial and suspension commit together.
            return Response.status(403).build();
        }
        var ticket = random();
        db.update("UPDATE quote_challenge SET ticket_hash=? WHERE nonce=? AND expires_at>clock_timestamp()",
                hash(ticket),nonce);
        return Response.ok(Map.of("ticket",ticket)).header("Cache-Control","no-store").build();
    }
}
