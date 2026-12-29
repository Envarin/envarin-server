package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;
import org.eclipse.microprofile.jwt.JsonWebToken;

import java.util.*;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

/** Project-scoped metadata only. The independent signing key stays with the customer. */
@Path("/v1/audit/{project}")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn=Exception.class)
public class AuditResource {
    @Inject AdminDb db;
    @Inject JsonWebToken token;
    @PathParam("project") UUID project;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;
    private static final ObjectMapper JSON = new ObjectMapper();

    private static Response reply(Object data) {
        return Response.ok(data).header("Cache-Control","no-store").build();
    }

    private AdminDb.Actor owner() throws Exception {
        var actor=db.actor(selected);
        var row=db.one("SELECT organization_id FROM project WHERE id=?",project);
        db.owner(actor,(UUID)row.get("organization_id"));
        return actor;
    }

    private Map<String,Object> head() throws Exception {
        return db.one("SELECT height,root FROM audit_cursor WHERE project_id=?",project);
    }

    public record Reader(String client, UUID subject) {}

    @POST @Path("readers") @Consumes(APPLICATION_JSON)
    public Response add(Reader input) throws Exception {
        var actor=owner();
        if (input==null || input.client()==null || input.subject()==null ||
                !input.client().matches("[a-zA-Z0-9._-]{1,100}") || MemberAccess.CLIENT.equals(input.client()))
            throw new BadRequestException();
        var id=UUID.randomUUID();
        db.update("""
                INSERT INTO audit_reader(id,project_id,issuer,client_id,subject)
                VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING
                """,id,project,token.getIssuer(),input.client(),input.subject());
        db.event(actor,"witness-added",id);
        return reply(Map.of("reader",id,"anchor",head()));
    }

    @DELETE @Path("readers/{id}")
    public void revoke(@PathParam("id") UUID id) throws Exception {
        var actor=owner();
        db.update("""
                UPDATE audit_reader SET revoked_at=clock_timestamp()
                WHERE id=? AND project_id=? AND revoked_at IS NULL
                """,id,project);
        db.event(actor,"witness-revoked",id);
    }

    @GET @Path("head")
    public Response inspect() throws Exception {
        owner();
        return reply(Map.of("anchor",head(),"readers",db.rows("""
                SELECT id,client_id,subject,expires_at::text AS expires FROM audit_reader
                WHERE project_id=? AND revoked_at IS NULL ORDER BY id
                """,project)));
    }

    private UUID reader() throws Exception {
        if (!(token.getClaim("scope") instanceof String scope)
                || !Arrays.asList(scope.split(" ")).contains("envarin.audit")) throw new ForbiddenException();
        return (UUID)db.one("""
                SELECT a.id FROM audit_reader a JOIN project p ON p.id=a.project_id
                JOIN organization o ON o.id=p.organization_id
                WHERE a.project_id=? AND a.issuer=? AND a.client_id=? AND a.subject::text=?
                  AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp() AND o.suspended_at IS NULL
                FOR SHARE OF a,o
                """,project,token.getIssuer(),(String)token.getClaim("azp"),token.getSubject()).get("id");
    }

    @POST @Path("pulse/{nonce}")
    public Response pulse(@PathParam("nonce") UUID nonce) throws Exception {
        UUID id=reader();
        db.update("""
                INSERT INTO administration_event(issuer,subject,action,resource_id,audit_nonce)
                VALUES (?,?,'witness-pulse',?,?) ON CONFLICT DO NOTHING
                """,token.getIssuer(),token.getSubject(),id,nonce);
        return reply(head());
    }

    @GET @Path("events/{after}/{through}")
    public Response page(@PathParam("after") long after,@PathParam("through") long through) throws Exception {
        reader();
        var tip=head();
        long height=(long)tip.get("height");
        if (after<0 || through<0 || through>height || (after>0 && after>=through))
            throw new BadRequestException();
        if (through==0) through=height;
        var rows=new ArrayList<JsonNode>();
        for (var row:db.rows("""
                SELECT array_to_json(fields)::text AS frame FROM audit_feed
                WHERE project_id=? AND ordinal>? AND ordinal<=? ORDER BY ordinal LIMIT 128
                """,project,after,through)) {
            rows.add(JSON.readTree((String)row.get("frame")));
        }
        return reply(Map.of("head",tip,"events",rows));
    }
}
