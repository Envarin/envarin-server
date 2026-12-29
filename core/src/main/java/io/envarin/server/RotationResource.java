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

/** Only the customer device can open a checkpoint or evaluate encrypted reports. */
@Path("/v1/rotations/{set}/{environment}/{binding}")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn=Exception.class)
public class RotationResource {
    @Inject AdminDb db;
    @Inject ConfigResource sets;
    @Inject org.eclipse.microprofile.jwt.JsonWebToken token;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;
    @PathParam("set") UUID set;
    @PathParam("environment") UUID env;
    @PathParam("binding") UUID binding;
    private static final ObjectMapper JSON=new ObjectMapper();

    private static Response reply(Object data) {
        return Response.ok(data).header("Cache-Control","no-store").build();
    }

    private static void current(boolean valid) {
        if (!valid) throw new ClientErrorException(409);
    }

    private UUID authorize(AdminDb.Actor actor) throws Exception {
        var row=db.one("""
                SELECT e.project_id FROM project_environment e JOIN config_set s ON s.project_id=e.project_id
                WHERE e.id=? AND s.id=? AND e.owner_device=? AND s.holder=e.owner_device
                """,env,set,actor.device());
        var project=(UUID)row.get("project_id");
        sets.lockGraph(project,actor.device());
        sets.owned(set,actor);
        return project;
    }

    private JsonNode latest() throws Exception {
        var rows=db.rows("""
                SELECT packet::text,receipt FROM secret_rotation
                WHERE environment_id=? AND set_id=? AND binding=? ORDER BY ordinal DESC LIMIT 1
                """,env,set,binding);
        var result=JSON.createObjectNode();
        if (!rows.isEmpty()) {
            var row=rows.getFirst();
            result.put("receipt",(String)row.get("receipt"));
            result.set("packet",JSON.readTree((String)row.get("packet")));
        }
        return result;
    }

    @GET
    public Response read() throws Exception {
        authorize(db.actor(selected));
        return reply(latest());
    }

    static boolean transition(String from,String to) {
        return switch (from) {
            case "initial","verified" -> to.equals("preparing");
            case "preparing" -> Set.of("approval","deploying").contains(to);
            case "approval" -> to.equals("deploying");
            case "deploying" -> Set.of("deploying","retiring").contains(to);
            case "retiring" -> Set.of("retiring","verified").contains(to);
            default -> false;
        };
    }

    @POST @Consumes(APPLICATION_JSON)
    public Response append(byte[] raw) throws Exception {
        var actor=db.actor(selected);
        var project=authorize(actor);
        var device=db.one("SELECT fingerprint,evidence::text AS public FROM member_device WHERE id=?",actor.device());
        var key=JSON.readTree((String)device.get("public")).path("signing");
        var doc=ConfigPacket.parse(raw,128*1024);
        var gate=doc.path("gate");
        if (!doc.isObject() || doc.size()!=2 || !gate.isArray()) throw new BadRequestException();
        var signed=ConfigPacket.verify(JSON.writeValueAsBytes(doc.path("packet")),"secret-rotation",10,key);
        var c=signed.context();
        if (!c.subList(0,5).equals(List.of(project.toString(),set.toString(),env.toString(),
                device.get("fingerprint"),binding.toString()))) throw new ForbiddenException();
        if (!c.get(5).matches("[1-9][0-9]{0,9}")) throw new BadRequestException();
        AdminDb.id(c.get(8));
        var last=latest();
        var old=last.path("packet").path("context");
        var phase=c.get(7);
        current(c.get(6).equals(last.path("receipt").asText("initial"))
                && transition(old.path(7).asText("initial"),phase)
                && phase.equals("preparing") != c.get(8).equals(old.path(8).asText()));
        if (phase.equals("preparing") || phase.equals("retiring")) {
            current(gate.size()==2 && c.get(9).equals(MemberProof.digest(JSON.writeValueAsBytes(gate))));
            // The local graph walk must have included every current owner head.
            // A new dependent set, even an unchanged source, invalidates the plan.
            var graph=new TreeMap<String,String>();
            for (var row:db.rows("SELECT id,digest FROM config_set WHERE project_id=? AND holder=?",
                    project,actor.device()))
                graph.put(row.get("id").toString(),(String)row.get("digest"));
            current(MemberProof.digest(JSON.writeValueAsBytes(graph)).equals(gate.path(0).textValue()));
            var routes=gate.path(1);
            current(routes.isArray() && !routes.isEmpty() && routes.size()<=32);
            if (phase.equals("retiring")) verifyRollout(actor,project,routes);
            else preflight(actor,project,routes);
        } else current(gate.isEmpty() && c.get(9).equals("-"));
        current(Boolean.TRUE.equals(db.one("SELECT rotation_append(?::jsonb,?) AS ok",
                signed.json(),signed.digest()).get("ok")));
        return reply(Map.of("receipt",signed.digest()));
    }

    // Reject omitted deployments before any provider change. Existing
    // unwithdrawn targets and observed instances must be explicitly covered.
    private void preflight(AdminDb.Actor actor, UUID project, JsonNode routes) throws Exception {
        var targets=new HashMap<UUID,Map<UUID,Set<UUID>>>();
        for (var route:routes) {
            if (!route.isArray() || route.size()!=5 || !route.path(4).isArray()) throw new BadRequestException();
            var id=AdminDb.id(route.path(0).textValue());
            var target=AdminDb.id(route.path(1).textValue());
            current(sets.owned(id,actor).project().equals(project));
            var instances=new HashSet<UUID>();
            for (var instance:route.path(4)) current(instances.add(AdminDb.id(instance.textValue())));
            current(!instances.isEmpty() && instances.size()<=20);
            current(targets.computeIfAbsent(id,k->new HashMap<>()).put(target,instances)==null);
            current(Boolean.TRUE.equals(db.one("SELECT service_allowed(?,?,?,?) AS ok",env,token.getIssuer(),
                    AdminDb.id(route.path(3).textValue()),route.path(2).textValue()).get("ok")));
        }
        current(targets.containsKey(set));
        for (var entry:targets.entrySet()) {
            for (var row:db.rows("""
                    SELECT r.target_id, c.instance_id FROM config_release r
                    LEFT JOIN (report_challenge c JOIN workload_report w USING(nonce))
                      ON c.release_id=r.id AND c.mode='environment'
                    WHERE r.set_id=? AND r.environment_id=? AND r.revoked_at IS NULL
                    """,entry.getKey(),env)) {
                var known=entry.getValue().get(row.get("target_id"));
                current(known!=null && (row.get("instance_id")==null || known.contains(row.get("instance_id"))));
            }
        }
    }

    // Recheck the latest nonces under the same set locks as release publication.
    // The signed gate contains routing data only. The client verified the results.
    private void verifyRollout(AdminDb.Actor actor, UUID project, JsonNode gate) throws Exception {
        var targets=new HashMap<UUID,Set<UUID>>();
        for (var item:gate) {
            if (!item.isArray() || item.size()!=7 || !item.path(6).isArray()) throw new BadRequestException();
            var id=AdminDb.id(item.path(0).textValue());
            var target=AdminDb.id(item.path(3).textValue());
            var release=AdminDb.id(item.path(4).textValue());
            current(targets.computeIfAbsent(id,k->new HashSet<>()).add(target));
            var head=sets.owned(id,actor);
            current(head.project().equals(project) && Integer.toString(head.revision()).equals(item.path(1).textValue())
                    && head.digest().equals(item.path(2).textValue()));
            current(!db.rows("""
                    SELECT id FROM config_release WHERE id=? AND set_id=? AND revision=? AND environment_id=?
                      AND target_id=? AND receipt=? AND expires_at>clock_timestamp() AND revoked_at IS NULL
                      AND service_allowed(environment_id,issuer,subject,client_id) FOR SHARE
                    """,release,id,head.revision(),env,target,item.path(5).textValue()).isEmpty());
            var required=new HashMap<UUID,UUID>();
            for (var pair:item.path(6)) {
                if (!pair.isArray() || pair.size()!=2) throw new BadRequestException();
                current(required.put(AdminDb.id(pair.path(0).textValue()),AdminDb.id(pair.path(1).textValue()))==null);
            }
            current(!required.isEmpty() && required.size()<=20);
            var observed=new HashMap<UUID,UUID>();
            for (var row:db.rows("""
                    SELECT DISTINCT ON (c.instance_id) c.instance_id,c.nonce,
                        c.issued_at>clock_timestamp()-interval '5 minutes' AS fresh
                    FROM report_challenge c JOIN workload_report w USING(nonce)
                    WHERE c.release_id=? AND c.mode='environment'
                    ORDER BY c.instance_id,w.received_at DESC,c.nonce DESC
                    """,release)) {
                current(Boolean.TRUE.equals(row.get("fresh")));
                observed.put((UUID)row.get("instance_id"),(UUID)row.get("nonce"));
            }
            current(required.equals(observed));
        }
        current(targets.containsKey(set));
        for (var entry:targets.entrySet()) {
            for (var row:db.rows("""
                    SELECT target_id FROM config_release WHERE set_id=? AND environment_id=? AND revoked_at IS NULL
                    """,entry.getKey(),env))
                current(entry.getValue().contains(row.get("target_id")));
        }
    }
}
