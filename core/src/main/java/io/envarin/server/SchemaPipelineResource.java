package io.envarin.server;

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

/** Machine submissions can never advance a configuration head. The holder
 * reviews the encrypted candidate and uses the existing governed batch API. */
@Path("/v1/ci/sets/{set}")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn = Exception.class)
public class SchemaPipelineResource {
    @Inject AdminDb db;
    @Inject JsonWebToken token;
    @Inject ConfigResource sets;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;
    @PathParam("set") UUID setId;
    private static final ObjectMapper JSON = new ObjectMapper();

    private static Response reply(Object data) {
        return Response.ok(data).header("Cache-Control", "no-store").build();
    }

    private static void allow(boolean ok) {
        if (!ok) throw new ForbiddenException();
    }

    @POST @Path("grants") @Consumes(APPLICATION_JSON)
    public Response authorize(byte[] raw) throws Exception {
        var actor = db.actor(selected);
        var set = sets.owned(setId, actor);
        var device = db.one("SELECT fingerprint,evidence::text AS public FROM member_device WHERE id=?", actor.device());
        var key = JSON.readTree((String)device.get("public")).get("signing");
        var doc = ConfigPacket.parse(raw);
        if (!doc.isObject() || doc.size() != 2) throw new BadRequestException();
        var machine = doc.path("machine");
        var pin = MemberProof.contactPin(machine);
        var packet = ConfigPacket.verify(JSON.writeValueAsBytes(doc.path("packet")), "ci-grant", 10, key);
        var c = packet.context();
        allow(c.get(0).equals(set.project().toString()) && c.get(1).equals(setId.toString())
                && c.get(4).equals(device.get("fingerprint")) && c.get(5).equals(pin) && !c.get(4).equals(pin));
        if (!c.get(2).equals(Integer.toString(set.revision())) || !set.digest().equals(c.get(9)))
            throw new ClientErrorException(409);
        UUID env = AdminDb.id(c.get(3)), subject = AdminDb.id(c.get(7)), grant = AdminDb.id(c.get(8));
        String client = c.get(6);
        allow(client.matches("[a-zA-Z0-9._-]{1,100}") && !MemberAccess.interactiveClient(client));
        db.one("SELECT id FROM project_environment WHERE id=? AND project_id=? AND owner_device=?",
                env, set.project(), actor.device());
        if (!db.rows("""
                SELECT id FROM agent_job WHERE set_id=? AND revision=? AND environment_id=?
                  AND packet->'context'->>6=? AND packet->'context'->>7=? AND expires_at>clock_timestamp()
                """,setId,set.revision(),env,client,subject.toString()).isEmpty()) throw new ClientErrorException(409);
        db.rows("""
                UPDATE schema_pipeline SET revoked_at=clock_timestamp()
                WHERE set_id=? AND environment_id=? AND issuer=? AND client_id=? AND subject=?
                  AND revoked_at IS NULL RETURNING id
                """, setId,env,token.getIssuer(),client,subject);
        db.update("""
                INSERT INTO schema_pipeline(id,set_id,revision,environment_id,issuer,client_id,subject,machine,packet,receipt)
                VALUES (?,?,?,?,?,?,?,?::jsonb,?::jsonb,?) ON CONFLICT DO NOTHING
                """, grant,setId,set.revision(),env,token.getIssuer(),client,subject,
                machine.toString(),packet.json(),packet.digest());
        db.event(actor,"schema-authorized",grant);
        return reply(Map.of("grant",grant,"receipt",packet.digest()));
    }

    @DELETE @Path("grants/{grant}")
    public void revoke(@PathParam("grant") UUID grant) throws Exception {
        var actor = db.actor(selected);
        sets.owned(setId, actor);
        db.update("""
                UPDATE schema_pipeline SET revoked_at=clock_timestamp()
                WHERE id=? AND set_id=? AND revoked_at IS NULL AND authority IS NULL
                """,grant,setId);
        db.event(actor,"schema-revoked",grant);
    }

    @GET @Path("grants")
    public Response grants() throws Exception {
        var set = sets.owned(setId, db.actor(selected));
        return reply(db.rows("""
                SELECT g.id,g.environment_id,g.client_id,g.subject,g.revision,g.expires_at::text AS expires,j.id AS binding,
                    g.revision=? AND g.revoked_at IS NULL AND pipeline_allowed(g) AND g.expires_at>clock_timestamp() AS current
                FROM schema_pipeline g LEFT JOIN agent_job j ON g.authority=j.receipt
                WHERE g.set_id=? ORDER BY g.created_at DESC LIMIT 100
                """,set.revision(),setId));
    }

    // Recheck the grant and lock the head on both fetch and submit. A rotation
    // between those requests must invalidate the build even at the same revision.
    @Inject WorkloadTrust trust;
    @HeaderParam("X-Envarin-Ticket") String ticket;
    @jakarta.ws.rs.core.Context jakarta.ws.rs.core.UriInfo uri;
    @jakarta.ws.rs.core.Context jakarta.ws.rs.core.Request method;

    private Map<String,Object> identity(UUID env, Map<String,Object> row) {
        return trust.machine("ci",env,(String)row.get("machine"),(String)row.get("receipt"));
    }

    private Map<String,Object> active(UUID env) throws Exception {
        var row = grant(env);
        trust.check((UUID)row.get("id"),identity(env, row),
                method.getMethod()+" "+uri.getRequestUri().getRawPath(),ticket);
        return row;
    }

    @POST @Path("environments/{env}/attest/start") @Consumes(APPLICATION_JSON)
    public Response start(@PathParam("env") UUID env, byte[] raw) throws Exception {
        var row = grant(env);
        var operation = ConfigPacket.parse(raw,512).path("operation").asText("");
        return reply(trust.begin((UUID)row.get("id"),identity(env, row),operation));
    }

    @POST @Path("environments/{env}/attest") @Consumes(APPLICATION_JSON)
    public Response finish(@PathParam("env") UUID env, byte[] raw) throws Exception {
        var row = grant(env);
        return trust.finish((UUID)row.get("id"),identity(env, row),raw);
    }

    private Map<String,Object> grant(UUID env) throws Exception {
        allow(token.getClaim("scope") instanceof String scope
                && Arrays.asList(scope.split(" ")).contains("envarin.schema"));
        return db.one("""
                SELECT d.evidence::text AS public,g.machine::text AS machine,g.packet::text AS baseline,g.receipt,g.id,
                    j.agent::text AS agent,j.packet::text AS mandate
                FROM schema_pipeline g LEFT JOIN agent_job j ON g.authority=j.receipt JOIN config_set s ON s.id=g.set_id
                JOIN project p ON p.id=s.project_id JOIN organization o ON o.id=p.organization_id
                JOIN organization_owner a ON a.organization_id=o.id
                JOIN membership m ON m.id=a.membership_id
                JOIN member_device d ON d.id=s.holder AND d.membership_id=m.id
                WHERE g.set_id=? AND g.environment_id=? AND g.issuer=? AND g.subject::text=? AND g.client_id=?
                  AND g.revision=s.head AND g.expires_at>clock_timestamp() AND g.revoked_at IS NULL AND pipeline_allowed(g)
                  AND m.suspended_at IS NULL AND m.expires_at>clock_timestamp() AND d.revoked_at IS NULL
                  AND o.suspended_at IS NULL AND p.archived_at IS NULL
                FOR SHARE OF s,g,p,m,o,d
                """,setId,env,token.getIssuer(),token.getSubject(),(String)token.getClaim("azp"));
    }

    private static Map<String,Object> material(Map<String,Object> row) throws Exception {
        var key = JSON.readTree((String)row.get("public"));
        var result = new HashMap<String,Object>(Map.of("owner",Map.of("signing",key.get("signing"),"encryption",key.get("encryption")),
                "machine",JSON.readTree((String)row.get("machine")),
                "packet",JSON.readTree((String)row.get("baseline"))));
        if (row.get("agent")!=null) result.put("authority",Map.of("agent",JSON.readTree((String)row.get("agent")),
                "packet",JSON.readTree((String)row.get("mandate"))));
        return result;
    }

    @GET @Path("environments/{env}")
    public Response baseline(@PathParam("env") UUID env) throws Exception {
        var grant = active(env);
        db.event(null,"schema-baseline",(UUID)grant.get("id"));
        return reply(material(grant));
    }

    @POST @Path("environments/{env}") @Consumes(APPLICATION_JSON)
    public Response submit(@PathParam("env") UUID env, byte[] raw) throws Exception {
        var grant = active(env);
        var key = JSON.readTree((String)grant.get("machine")).get("signing");
        ConfigPacket candidate = null;
        if (grant.get("agent") != null) {
            var pair = ConfigPacket.parse(raw,160000);
            if (!pair.isObject() || pair.size()!=2) throw new BadRequestException();
            candidate = ConfigPacket.verify(JSON.writeValueAsBytes(pair.path("candidate")),"agent-candidate",3,key);
            raw = JSON.writeValueAsBytes(pair.path("packet"));
        }
        var packet = ConfigPacket.verify(raw,"ci-submission",4,key);
        var c = packet.context();
        if (!c.get(0).equals(grant.get("id").toString()) || !c.get(1).equals(grant.get("receipt")))
            throw new ClientErrorException(409);
        UUID id = AdminDb.id(c.get(2));
        if (!c.get(3).matches("[0-9a-f]{40}|[0-9a-f]{64}")) throw new BadRequestException();
        if (candidate!=null)
            allow(candidate.context().equals(List.of(c.get(1),c.get(2),packet.digest())));
        db.update("""
                INSERT INTO schema_submission(id,pipeline_id,build,packet,receipt,candidate,candidate_receipt)
                VALUES (?,?,?,?::jsonb,?,?::jsonb,?) ON CONFLICT DO NOTHING
                """,id,grant.get("id"),c.get(3),packet.json(),packet.digest(),
                candidate==null?null:candidate.json(),candidate==null?null:candidate.digest());
        db.event(null,"schema-submitted",id);
        return reply(Map.of("submission",id,"receipt",packet.digest()));
    }

    @GET @Path("submissions")
    public Response submissions() throws Exception {
        var set = sets.owned(setId,db.actor(selected));
        return reply(db.rows("""
                SELECT b.id,b.build,b.receipt,b.received_at::text AS received,g.revision,g.environment_id,g.client_id,
                    g.revision=? AND g.revoked_at IS NULL AND pipeline_allowed(g) AND g.expires_at>clock_timestamp() AS current
                FROM schema_submission b JOIN schema_pipeline g ON g.id=b.pipeline_id
                WHERE g.set_id=? ORDER BY b.received_at DESC LIMIT 100
                """,set.revision(),setId));
    }

    @GET @Path("submissions/{id}")
    public Response review(@PathParam("id") UUID id) throws Exception {
        var actor = db.actor(selected);
        var set = sets.owned(setId, actor);
        var row = db.one("""
                SELECT d.evidence::text AS public,g.machine::text AS machine,g.packet::text AS baseline,b.packet::text AS candidate,b.preview::text,
                    j.agent::text AS agent,j.packet::text AS mandate
                FROM schema_submission b JOIN schema_pipeline g ON g.id=b.pipeline_id
                LEFT JOIN agent_job j ON g.authority=j.receipt
                JOIN member_device d ON d.id=?
                WHERE b.id=? AND g.set_id=? AND g.revision=? AND g.revoked_at IS NULL AND pipeline_allowed(g) AND g.expires_at>clock_timestamp()
                """,actor.device(),id,setId,set.revision());
        db.event(actor,"schema-inspected",id);
        return reply(Map.of("grant",material(row),"packet",JSON.readTree((String)row.get("candidate")),
                "preview",JSON.readTree(Objects.toString(row.get("preview"),"null"))));
    }
}
