package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;

import java.util.*;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

/** Separates human publication, machine retrieval and optional encrypted observations. */
@Path("/v1/releases")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn = Exception.class)
public class ReleaseResource {
    @Inject AdminDb db;
    @Inject org.eclipse.microprofile.jwt.JsonWebToken token;
    @Inject ConfigResource sets;
    @Inject WorkloadTrust trust;
    @HeaderParam("X-Envarin-Ticket") String ticket;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;
    private static final ObjectMapper JSON = new ObjectMapper();

    private static Response reply(Object data) {
        return Response.ok(data).header("Cache-Control", "no-store").build();
    }

    private static void allow(boolean ok) {
        if (!ok) throw new ForbiddenException();
    }

    @GET @Path("sets/{set}/trust/{env}")
    public Response trustList(@PathParam("set") UUID setId, @PathParam("env") UUID env) throws Exception {
        var actor = db.actor(selected);
        trust.owner(actor,sets.owned(setId,actor).project(),env);
        return reply(trust.list(env));
    }

    @GET @Path("sets/{set}/trust/{env}/inventory")
    public Response trustInventory(@PathParam("set") UUID setId, @PathParam("env") UUID env) throws Exception {
        var actor = db.actor(selected);
        trust.owner(actor,sets.owned(setId,actor).project(),env);
        return reply(trust.inventory(env));
    }

    @POST @Path("sets/{set}/trust/{env}") @Consumes(APPLICATION_JSON)
    public Response trustDevice(@PathParam("set") UUID setId, @PathParam("env") UUID env, byte[] raw) throws Exception {
        var actor = db.actor(selected);
        var project = sets.owned(setId,actor).project();
        trust.owner(actor,project,env);
        return reply(trust.enroll(actor,project,env,raw));
    }

    @POST @Path("sets/{set}") @Consumes(APPLICATION_JSON)
    public Response publish(@PathParam("set") UUID setId, byte[] raw) throws Exception {
        var actor = db.actor(selected);
        var set = sets.owned(setId, actor);
        var device = db.one("SELECT fingerprint,evidence::text AS public FROM member_device WHERE id=?", actor.device());
        var key = JSON.readTree((String)device.get("public")).get("signing");
        var doc = ConfigPacket.parse(raw);
        if (!doc.isObject() || doc.size() != 2) throw new BadRequestException();
        var workload = doc.path("workload");
        var pin = MemberProof.contactPin(workload);
        var packet = ConfigPacket.verify(JSON.writeValueAsBytes(doc.path("packet")), "release", 12, key);
        var c = packet.context();
        allow(c.get(0).equals(set.project().toString()) && c.get(1).equals(setId.toString())
                && c.get(4).equals(device.get("fingerprint")) && c.get(5).equals(pin) && !c.get(4).equals(pin));
        // The authorized holder validates locally. Require its signed decision
        // for exactly the encrypted revision locked above, including the policy.
        if (!c.get(2).equals(Integer.toString(set.revision())) || !set.digest().equals(c.get(10)))
            throw new ClientErrorException(409);
        if (!Set.of("validated", "unconfigured").contains(c.get(11))) throw new BadRequestException();
        UUID env = AdminDb.id(c.get(3)), target = AdminDb.id(c.get(6)), subject = AdminDb.id(c.get(8));
        UUID release = AdminDb.id(c.get(9));
        String client = c.get(7);
        allow(client.matches("[a-zA-Z0-9._-]{1,100}") && !MemberAccess.interactiveClient(client));
        db.one("SELECT id FROM project_environment WHERE id=? AND project_id=? AND owner_device=? FOR UPDATE",
                env, set.project(), actor.device());
        allow(Boolean.TRUE.equals(db.one("SELECT trust_allowed(?,?,?,?,?) AS ok",env,target,client,subject,pin).get("ok")));
        if (!db.rows("""
                SELECT id FROM agent_job j WHERE set_id=? AND revision=? AND environment_id=?
                  AND j.packet->'context'->>13<>'redistribute' AND (NOT job_allowed(j) OR governance_proof IS NULL OR expires_at<=clock_timestamp() OR checked_at IS NULL OR checked_at<=clock_timestamp()-interval '7 days')
                """,setId,set.revision(),env).isEmpty()) throw new ClientErrorException(409);
        db.rows("""
                UPDATE config_release SET revoked_at=clock_timestamp()
                WHERE set_id=? AND environment_id=? AND target_id=? AND revoked_at IS NULL RETURNING id
                """, setId, env, target);
        db.update("""
                INSERT INTO config_release(id,set_id,revision,environment_id,target_id,issuer,client_id,subject,
                    workload,packet,receipt) VALUES (?,?,?,?,?,?,?,?,?::jsonb,?::jsonb,?) ON CONFLICT DO NOTHING
                """, release,setId,set.revision(),env,target,token.getIssuer(),client,subject,
                workload.toString(),packet.json(),packet.digest());
        db.event(actor, "release-published", release);
        return reply(Map.of("release", release, "receipt", packet.digest()));
    }

    @GET @Path("sets/{set}")
    public Response list(@PathParam("set") UUID setId) throws Exception {
        var set = sets.owned(setId, db.actor(selected));
        return reply(db.rows("""
                SELECT id,environment_id,target_id,revision,client_id,subject,packet->'context'->>5 AS pin,
                    created_at::text AS created,expires_at::text AS expires,revoked_at IS NOT NULL AS withdrawn,
                    coalesce(packet->'context'->>11,'unavailable') AS readiness,
                    revision=? AND revoked_at IS NULL AND expires_at>clock_timestamp()
                        AND service_allowed(r.environment_id,r.issuer,r.subject,r.client_id)
                        AND trust_allowed(r.environment_id,r.target_id,r.client_id,r.subject,r.packet->'context'->>5) AS current
                FROM config_release r WHERE set_id=? ORDER BY created_at DESC
                """, set.revision(),setId));
    }

    @DELETE @Path("sets/{set}/{release}")
    public void withdraw(@PathParam("set") UUID setId, @PathParam("release") UUID release) throws Exception {
        var actor = db.actor(selected);
        sets.owned(setId, actor);
        db.update("""
                UPDATE config_release SET revoked_at=clock_timestamp()
                WHERE id=? AND set_id=? AND revoked_at IS NULL
                """, release,setId);
        db.event(actor, "release-withdrawn", release);
    }

    private static Map<String,Object> material(Map<String,Object> row) throws Exception {
        var key = JSON.readTree((String)row.get("public"));
        return Map.of("owner", Map.of("signing",key.get("signing"),"encryption",key.get("encryption")),
                "workload", JSON.readTree((String)row.get("workload")),
                "packet", JSON.readTree((String)row.get("packet")));
    }

    // Workload tokens are deliberately outside the interactive membership flow.
    private Map<String,Object> live(UUID id) throws Exception {
        allow(token.getClaim("scope") instanceof String scope
                && Arrays.asList(scope.split(" ")).contains("envarin.consume"));
        return db.one("""
                SELECT d.evidence::text AS public,r.workload::text AS workload,r.packet::text AS packet,r.receipt,
                       r.environment_id,r.target_id,r.client_id,r.subject
                FROM config_release r JOIN config_set s ON s.id=r.set_id
                JOIN project p ON p.id=s.project_id JOIN organization o ON o.id=p.organization_id
                JOIN organization_owner a ON a.organization_id=o.id
                JOIN membership m ON m.id=a.membership_id
                JOIN member_device d ON d.id=s.holder AND d.membership_id=m.id
                WHERE r.id=? AND r.issuer=? AND r.subject::text=? AND r.client_id=?
                  AND service_allowed(r.environment_id,r.issuer,r.subject,r.client_id) AND r.revision=s.head AND r.expires_at>clock_timestamp() AND r.revoked_at IS NULL
                  AND m.suspended_at IS NULL AND m.expires_at>clock_timestamp() AND d.revoked_at IS NULL
                  AND o.suspended_at IS NULL AND p.archived_at IS NULL
                FOR SHARE OF s,r,p,m,o,d
                """, id,token.getIssuer(),token.getSubject(),(String)token.getClaim("azp"));
    }

    @POST @Path("{release}/attest/{operation}")
    public Response start(@PathParam("release") UUID id,@PathParam("operation") String operation) throws Exception {
        return reply(trust.begin(id,live(id),operation));
    }

    @POST @Path("{release}/attest") @Consumes(APPLICATION_JSON)
    public Response attest(@PathParam("release") UUID id,byte[] raw) throws Exception {
        return trust.finish(id,live(id),raw);
    }

    @GET @Path("{release}")
    public Response fetch(@PathParam("release") UUID id) throws Exception {
        var row = live(id);
        trust.check(id,row,"fetch",ticket);
        db.event(null, "release-retrieved", id);
        return reply(material(row));
    }

    /** A local bundle replaces only the packet download. Keep the same live
     * authorization, attestation and audit requirements as a normal fetch. */
    @GET @Path("{release}/contacts")
    public Response contacts(@PathParam("release") UUID id) throws Exception {
        var row = live(id);
        trust.check(id,row,"fetch",ticket);
        var release = material(row);
        db.event(null,"release-retrieved",id);
        return reply(Map.of("owner",release.get("owner"),"workload",release.get("workload"),
                "receipt",row.get("receipt")));
    }

    @POST @Path("{release}/challenges/{instance}/{mode}")
    public Response challenge(@PathParam("release") UUID id, @PathParam("instance") UUID instance,
                              @PathParam("mode") String mode) throws Exception {
        trust.check(id,live(id),"challenge",ticket);
        allow(Set.of("exit","environment").contains(mode));
        UUID nonce = UUID.randomUUID();
        db.update("INSERT INTO report_challenge(nonce,release_id,instance_id,mode) VALUES (?,?,?,?)",
                nonce,id,instance,mode);
        return reply(Map.of("nonce",nonce));
    }

    @POST @Path("{release}/reports") @Consumes(APPLICATION_JSON)
    public Response report(@PathParam("release") UUID id, byte[] raw) throws Exception {
        var row = live(id);
        trust.check(id,row,"report",ticket);
        var workload = JSON.readTree((String)row.get("workload"));
        var report = ConfigPacket.verify(raw,"report",6,workload.get("signing"));
        var c = report.context();
        allow(c.get(0).equals(id.toString()) && c.get(1).equals(row.get("receipt")));
        if (!c.get(5).matches("[0-9]{10}")) throw new BadRequestException();
        // One insert consumes the nonce. Simultaneous replays cannot both succeed.
        db.update("""
                INSERT INTO workload_report(nonce,packet)
                SELECT nonce,?::jsonb FROM report_challenge
                WHERE nonce=? AND release_id=? AND instance_id=? AND mode=?
                  AND issued_at>clock_timestamp()-interval '5 minutes'
                  AND to_timestamp(?) BETWEEN date_trunc('second',issued_at) AND clock_timestamp()+interval '5 seconds'
                ON CONFLICT DO NOTHING
                """, report.json(),AdminDb.id(c.get(4)),id,AdminDb.id(c.get(2)),c.get(3),Long.parseLong(c.get(5)));
        db.event(null, "release-report", id);
        return reply(Map.of("accepted",true));
    }

    @GET @Path("sets/{set}/{release}")
    public Response evidence(@PathParam("set") UUID setId, @PathParam("release") UUID id) throws Exception {
        var set = sets.owned(setId, db.actor(selected));
        var row = db.one("""
                SELECT d.evidence::text AS public,r.workload::text AS workload,r.packet::text AS packet,
                    r.revision=? AND r.revoked_at IS NULL AND r.expires_at>clock_timestamp()
                        AND service_allowed(r.environment_id,r.issuer,r.subject,r.client_id)
                        AND trust_allowed(r.environment_id,r.target_id,r.client_id,r.subject,r.packet->'context'->>5) AS current
                FROM config_release r JOIN member_device d ON d.id=? WHERE r.id=? AND r.set_id=?
                """,set.revision(),set.holder(),id,setId);
        var reports = new ArrayList<JsonNode>();
        for (var item : db.rows("""
                SELECT w.packet::text AS packet FROM workload_report w JOIN report_challenge c USING(nonce)
                WHERE c.release_id=? ORDER BY w.received_at DESC LIMIT 20
                """,id)) reports.add(JSON.readTree((String)item.get("packet")));
        return reply(Map.of("release",material(row),"reports",reports,"current",row.get("current")));
    }
}
