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
                !input.client().matches("[a-zA-Z0-9._-]{1,100}") || MemberAccess.interactiveClient(input.client()))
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

    private JsonNode authority(UUID env) throws Exception {
        var actor=owner();
        var row=db.one("""
                SELECT d.evidence::text AS contact FROM project_environment e
                JOIN member_device d ON d.id=e.owner_device
                WHERE e.project_id=? AND e.id=? AND e.owner_device=?
                """,project,env,actor.device());
        return JSON.readTree((String)row.get("contact"));
    }

    private Map<String,Object> retention(UUID env) throws Exception {
        var state=db.one("""
                SELECT previous,days,array_to_json(holds)::text AS holds,expired
                FROM audit_retention WHERE project_id=? AND environment_id=?
                """,project,env);
        state.put("holds",JSON.readTree((String)state.get("holds")));
        return state;
    }

    @GET @Path("retention/{env}")
    public Response inspectRetention(@PathParam("env") UUID env) throws Exception {
        authority(env);
        return reply(retention(env));
    }

    @POST @Path("retention/{env}") @Consumes(APPLICATION_JSON)
    public Response decide(@PathParam("env") UUID env, byte[] raw) throws Exception {
        var contact=authority(env);
        var doc=ConfigPacket.parse(raw,16384);
        var fields=doc.path("fields");
        if (doc.size()!=1 || !fields.isArray() || fields.size()!=17) throw new BadRequestException();
        for (var field:fields)
            if (!field.isTextual() || !field.textValue().matches("[a-zA-Z0-9+./=_-]{1,4500}"))
                throw new BadRequestException();
        var f=new ArrayList<String>();
        fields.forEach(node -> f.add(node.textValue()));
        if (!"envarin.poc/retention-v1".equals(f.get(0)) || !project.toString().equals(f.get(1))
                || !env.toString().equals(f.get(2)) || !f.get(7).matches("[1-9][0-9]{0,10}"))
            throw new BadRequestException();
        if (!f.get(3).equals("-")) AdminDb.id(f.get(3));
        AdminDb.id(f.get(4));
        switch (f.get(5)) {
            case "policy" -> {
                if (!f.get(6).matches("[1-9][0-9]{0,4}")) throw new BadRequestException();
            }
            case "hold" -> {
                if (!f.get(6).equals("-")) throw new BadRequestException();
            }
            case "release" -> AdminDb.id(f.get(6));
            case "expire" -> {
                if (!f.get(6).matches("[1-9][0-9]{0,2}") || !f.get(8).matches("[1-9][0-9]{0,8}")
                        || !f.get(9).matches("[0-9a-f]{64}") || !f.get(10).matches("[A-Za-z0-9+/]{43}=")
                        || !f.get(11).matches("[0-9a-f]{64}")) throw new BadRequestException();
            }
            default -> throw new BadRequestException();
        }
        var key=contact.path("signing");
        if (!f.get(12).equals(key.path("ed25519").textValue())
                || !f.get(13).equals(key.path("ml_dsa_65").textValue())
                || !f.get(14).equals(contact.path("encryption").textValue())) throw new ForbiddenException();
        try {
            var signatures=JSON.createObjectNode().put("ed25519",f.get(15)).put("ml_dsa_65",f.get(16));
            MemberProof.verify(key,signatures,JSON.writeValueAsBytes(f.subList(0,15)));
        } catch (IllegalArgumentException ex) {
            throw new ForbiddenException();
        }
        if (!Boolean.TRUE.equals(db.one("SELECT audit_decide(?::jsonb) AS ok",fields.toString()).get("ok")))
            throw new ClientErrorException(409);
        return reply(retention(env));
    }

    @Inject WorkloadTrust trust;
    @HeaderParam("X-Envarin-Ticket") String ticket;
    @jakarta.ws.rs.core.Context jakarta.ws.rs.core.UriInfo uri;
    @jakarta.ws.rs.core.Context jakarta.ws.rs.core.Request method;

    private Map<String,Object> identity(UUID row) {
        return trust.machine("witness",project,null,row.toString());
    }

    private UUID reader() throws Exception {
        var row = grant();
        trust.check(row,identity(row),
                method.getMethod()+" "+uri.getRequestUri().getRawPath(),ticket);
        return row;
    }

    @POST @Path("attest/start") @Consumes(APPLICATION_JSON)
    public Response start(byte[] raw) throws Exception {
        var row = grant();
        var operation = ConfigPacket.parse(raw,512).path("operation").asText("");
        return reply(trust.begin(row,identity(row),operation));
    }

    @POST @Path("attest") @Consumes(APPLICATION_JSON)
    public Response finish(byte[] raw) throws Exception {
        var row = grant();
        return trust.finish(row,identity(row),raw);
    }

    private UUID grant() throws Exception {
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
        return frames(after,through);
    }

    @GET @Path("history/{after}/{through}")
    public Response history(@PathParam("after") long after,@PathParam("through") long through) throws Exception {
        owner();
        return frames(after,through);
    }

    private Response frames(long after,long through) throws Exception {
        var tip=head();
        long height=(long)tip.get("height");
        if (after<0 || through<0 || through>height || (after>0 && after>=through))
            throw new BadRequestException();
        if (through==0) through=height;
        var rows=new ArrayList<JsonNode>();
        for (var row:db.rows("""
                SELECT array_to_json(fields)::text AS frame FROM audit_stream
                WHERE project_id=? AND ordinal>? AND ordinal<=? ORDER BY ordinal LIMIT 32
                """,project,after,through)) {
            rows.add(JSON.readTree((String)row.get("frame")));
        }
        return reply(Map.of("head",tip,"events",rows));
    }
}
