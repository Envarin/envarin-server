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
                SELECT category,target,mode,period_seconds,grace_seconds,status,stamp,snapshot::text
                FROM review_queue WHERE environment_id=? ORDER BY category,target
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
