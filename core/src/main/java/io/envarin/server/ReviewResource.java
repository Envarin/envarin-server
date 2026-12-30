package io.envarin.server;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;

import java.util.*;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

@Path("/v1/access-reviews/{environment}")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn=Exception.class)
public class ReviewResource {
    @Inject AdminDb db;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;
    @PathParam("environment") UUID env;
    private static final ObjectMapper JSON = new ObjectMapper();

    private static Response reply(Object data) {
        return Response.ok(data).header("Cache-Control","no-store").build();
    }

    private Map<String,Object> owner() throws Exception {
        var actor=db.actor(selected);
        return db.one("""
                SELECT d.id,d.evidence::text AS evidence FROM project_environment e
                JOIN project p ON p.id=e.project_id JOIN organization_owner o USING(organization_id)
                JOIN member_device d ON d.id=e.owner_device
                WHERE e.id=? AND d.id=? AND o.membership_id=? AND p.archived_at IS NULL
                FOR SHARE OF p,d
                """,env,actor.device(),actor.membership());
    }

    @GET
    public Response queue() throws Exception {
        owner();
        var rows=db.rows("""
                SELECT q.category,q.target,q.mode,q.period_seconds,q.grace_seconds,q.status,q.stamp,q.snapshot::text,
                    CASE q.category WHEN 'service' THEN q.snapshot->'bindings'->0->>'relationship'
                    WHEN 'organization' THEN org.display_name ELSE person.display_name END AS display_name
                FROM review_queue q
                LEFT JOIN organization org ON q.category='organization' AND org.id::text=q.target
                LEFT JOIN LATERAL (
                    SELECT m.display_name FROM project_invite i JOIN membership m ON i.recipient=m.id
                    WHERE q.category='user' AND i.environment_id=q.environment_id
                      AND review_key(i.issuer,i.subject,i.organization_id::text)=q.target
                    ORDER BY i.created_at DESC LIMIT 1
                ) person ON true
                WHERE q.environment_id=? ORDER BY q.category,q.target
                """,env);
        // Preserve the exact bytes hashed by PostgreSQL for client-side verification.
        return reply(rows);
    }

    @GET @Path("history/{after}")
    public Response history(@PathParam("after") long after) throws Exception {
        owner();
        var rows=db.rows("""
                SELECT to_jsonb(a)::text AS event FROM access_review a
                WHERE environment_id=? AND ordinal>? ORDER BY ordinal LIMIT 50
                """,env,after);
        var events=JSON.createArrayNode();
        for (var row:rows) events.add(JSON.readTree((String)row.get("event")));
        return reply(events);
    }

    /** Newest first for the owner dashboard. Keep the CLI's full forward feed
     * independent and avoid returning full signatures and inventories here. */
    @GET @Path("recent/{before}")
    public Response recent(@PathParam("before") long before) throws Exception {
        owner();
        if (before < 0) throw new BadRequestException();
        return reply(db.rows("""
                SELECT id,ordinal,environment_id,category,target,action,recorded_us,actor,
                    mode,period_seconds,grace_seconds,proof->'fields'->>9 AS reason,
                    jsonb_array_length(snapshot->'bindings') AS bindings,
                    (SELECT count(*) FROM jsonb_array_elements(snapshot->'bindings') b
                        WHERE b->>'kind'='grant') AS grants,
                    (SELECT count(DISTINCT b->>'envelope') FROM jsonb_array_elements(snapshot->'bindings') b)
                        AS envelopes
                FROM access_review WHERE environment_id=? AND ordinal < ?
                ORDER BY ordinal DESC LIMIT 50
                """,env,before == 0 ? Long.MAX_VALUE : before));
    }

    @POST @Path("sweep")
    public Response sweep() throws Exception {
        owner();
        return reply(db.one("SELECT review_sweep(?) AS recorded",env));
    }

    private static int seconds(String value) {
        if (!value.matches("0|[1-9][0-9]{0,8}") || Integer.parseInt(value)>315360000)
            throw new BadRequestException();
        return Integer.parseInt(value);
    }

    @POST @Consumes(APPLICATION_JSON)
    public Response decide(byte[] raw) throws Exception {
        var device=owner();
        var doc=ConfigPacket.parse(raw,16384);
        var fields=doc.path("fields");
        if (!doc.isObject() || doc.size()!=2 || !fields.isArray() || fields.size()!=12)
            throw new BadRequestException();
        var f=new ArrayList<String>();
        for (var field:fields) {
            if (!field.isTextual()) throw new BadRequestException();
            f.add(field.textValue());
        }
        if (!f.getFirst().equals("envarin.poc/access-review-v1") || !f.get(1).equals(env.toString())
                || !Set.of("user","organization","service").contains(f.get(2))
                || !f.get(5).matches("[a-f0-9]{64}") || !f.get(11).matches("[1-9][0-9]{9}"))
            throw new BadRequestException();
        AdminDb.id(f.get(9));
        AdminDb.id(f.get(10));
        if ("schedule".equals(f.get(4))) {
            if (!"-".equals(f.get(3)) || !Set.of("advisory","mandatory","enforced").contains(f.get(6))
                    || seconds(f.get(7))==0) throw new BadRequestException();
            seconds(f.get(8));
        } else {
            if (!Set.of("confirm","suspend","reinstate").contains(f.get(4))
                    || !f.subList(6,9).equals(List.of("-","-","-"))) throw new BadRequestException();
            if ("organization".equals(f.get(2))) AdminDb.id(f.get(3));
            else if (!f.get(3).matches("[a-f0-9]{64}")) throw new BadRequestException();
        }
        var key=JSON.readTree((String)device.get("evidence")).path("signing");
        try {
            MemberProof.verify(key,doc.path("signature"),JSON.writeValueAsBytes(f));
        } catch (IllegalArgumentException ex) {
            throw new ForbiddenException();
        }
        if (!Boolean.TRUE.equals(db.one("SELECT review_decide(?,?::jsonb) AS ok",
                device.get("id"),doc.toString()).get("ok"))) throw new ClientErrorException(409);
        return reply(Map.of("id",f.get(10)));
    }
}
