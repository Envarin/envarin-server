package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;
import org.eclipse.microprofile.jwt.JsonWebToken;

import java.util.*;

import static io.envarin.server.ChangeControl.*;
import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

@Path("/v1/changes")
@RequestScoped
@Authenticated
@Produces(APPLICATION_JSON)
@Transactional(rollbackOn=Exception.class)
public class ChangeResource {
    @Inject AdminDb db;
    @Inject ConfigResource sets;
    @Inject ChangeControl control;
    @Inject ProvisionResource invitations;
    @Inject JsonWebToken token;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;

    private static Response reply(Object data) {
        return Response.ok(data).header("Cache-Control","no-store").build();
    }

    private UUID manage(UUID env,AdminDb.Actor actor) throws Exception {
        var row=db.one("""
                SELECT p.id FROM project_environment e JOIN project p ON p.id=e.project_id
                JOIN organization_owner o USING(organization_id)
                WHERE e.id=? AND e.owner_device=? AND o.membership_id=? AND p.archived_at IS NULL
                FOR SHARE OF p
                """,env,actor.device(),actor.membership());
        UUID project=(UUID)row.get("id");
        sets.lockGraph(project,actor.device());
        return project;
    }

    public record Policy(String mode, Integer approvals, Integer internal, UUID set) {}

    @PUT @Path("policy/{env}") @Consumes(APPLICATION_JSON)
    public Response configure(@PathParam("env") UUID env,Policy p) throws Exception {
        var actor=db.actor(selected);
        var project=manage(env,actor);
        if (p==null || p.mode()==null || p.approvals()==null || p.internal()==null
                || !Set.of("immediate","commit","approval").contains(p.mode())
                || p.approvals()<0 || p.approvals()>12 || p.internal()<0 || p.internal()>p.approvals()
                || "approval".equals(p.mode())!=(p.approvals()>0)) throw new BadRequestException();
        if (p.set()!=null) db.one("SELECT id FROM config_set WHERE id=? AND project_id=? AND holder=?",
                p.set(),project,actor.device());
        var result=db.one("""
                INSERT INTO change_policy(environment_id,set_id,mode,approvals,internal_min,actor)
                VALUES (?,?,?,?,?,?) RETURNING version,mode,approvals,internal_min
                """,env,p.set(),p.mode(),p.approvals(),p.internal(),actor.device());
        control.invalidate(project,actor.device());
        db.event(actor,"change-policy",env);
        return reply(result);
    }

    @GET @Path("policy/{env}")
    public Response policy(@PathParam("env") UUID env) throws Exception {
        var project=manage(env,db.actor(selected));
        var reviewers=db.rows("""
                SELECT r.invitation,i.recipient,i.device,i.state,i.expires_at::text AS expires
                FROM change_reviewer r JOIN project_invite i ON i.id=r.invitation
                WHERE i.environment_id=? AND r.removed_at IS NULL AND invite_allowed(i)
                """,env);
        return reply(Map.of("baseline","immediate","reviewers",reviewers,"policies",
                control.policies(project).stream().filter(p->env.equals(p.get("environment_id"))).toList()));
    }

    private UUID manageInvite(UUID invitation,AdminDb.Actor actor) throws Exception {
        var row=db.one("SELECT environment_id FROM project_invite WHERE id=?",invitation);
        return manage((UUID)row.get("environment_id"),actor);
    }

    @PUT @Path("reviewers/{invite}") @Consumes(APPLICATION_JSON)
    public void add(@PathParam("invite") UUID invite,JsonNode body) throws Exception {
        var actor=db.actor(selected);
        var project=manageInvite(invite,actor);
        var ctx=invitations.context(invite,actor);
        allow(ctx.holder() && "active".equals(ctx.state()));
        if (body==null || body.size()!=1) throw new BadRequestException();
        var mandate=body.path("signature");
        verify(((JsonNode)ctx.data().get("owner")).get("signing"),mandate,"change-reviewer",ctx.code());
        db.update("""
                INSERT INTO change_reviewer(id,invitation,code,mandate)
                VALUES (?,?,?,?::jsonb) ON CONFLICT DO NOTHING
                """,UUID.randomUUID(),invite,ctx.code(),mandate.toString());
        control.invalidate(project,actor.device());
        db.event(actor,"reviewer-added",invite);
    }

    @DELETE @Path("reviewers/{invite}")
    public void remove(@PathParam("invite") UUID invite) throws Exception {
        var actor=db.actor(selected);
        var project=manageInvite(invite,actor);
        db.update("UPDATE change_reviewer SET removed_at=clock_timestamp() WHERE invitation=? AND removed_at IS NULL",invite);
        control.invalidate(project,actor.device());
        db.event(actor,"reviewer-removed",invite);
    }

    @GET @Path("sets/{set}")
    public Response changes(@PathParam("set") UUID set) throws Exception {
        var actor=db.actor(selected);
        sets.owned(set,actor);
        return reply(db.rows("""
                SELECT id,target,state,created_at::text AS created,body->'updates'->?->'context'->>2 AS revision
                FROM config_change WHERE author=? AND jsonb_exists(body->'updates',?)
                ORDER BY created_at DESC LIMIT 100
                """,set.toString(),actor.device(),set.toString()));
    }

    @DELETE @Path("sets/{set}/{id}")
    public void cancel(@PathParam("set") UUID set,@PathParam("id") UUID id) throws Exception {
        var actor=db.actor(selected);
        db.one("SELECT id FROM config_set WHERE id=? AND holder=?",set,actor.device());
        db.update("""
                UPDATE config_change SET state='cancelled'
                WHERE id=? AND target=? AND author=? AND state='pending'
                """,id,set,actor.device());
        db.event(actor,"change-cancelled",id);
    }

    @GET @Path("sets/{set}/{id}")
    public Response inspect(@PathParam("set") UUID set,@PathParam("id") UUID id) throws Exception {
        var actor=db.actor(selected);
        sets.owned(set,actor);
        return details(id,"owner",actor.device(),set);
    }

    private ProvisionResource.Context reviewer(UUID invite,AdminDb.Actor actor) throws Exception {
        var ctx=invitations.context(invite,actor);
        allow(!ctx.holder() && "active".equals(ctx.state()));
        db.one("SELECT id FROM change_reviewer WHERE invitation=? AND code=? AND removed_at IS NULL",
                invite,ctx.code());
        return ctx;
    }

    @GET @Path("reviews/{invite}")
    public Response reviews(@PathParam("invite") UUID invite) throws Exception {
        reviewer(invite,db.actor(selected));
        return reply(db.rows("""
                SELECT c.id,c.target,c.created_at::text AS created,v.decision
                FROM config_change c JOIN project_invite i ON i.id=?
                LEFT JOIN change_vote v ON v.change_id=c.id AND v.environment_id=i.environment_id
                    AND v.issuer=i.issuer AND v.subject=i.subject
                WHERE c.state='pending' AND jsonb_exists(c.body->'governance'->'notes',?)
                ORDER BY c.created_at DESC
                """,invite,invite.toString()));
    }

    @GET @Path("reviews/{invite}/{id}")
    public Response review(@PathParam("invite") UUID invite,@PathParam("id") UUID id) throws Exception {
        reviewer(invite,db.actor(selected));
        return details(id,invite.toString(),null,null);
    }

    private Response details(UUID id,String slot,UUID owner,UUID set) throws Exception {
        var row=db.one("SELECT author,state,body::text AS body,requirements::text AS rules FROM config_change WHERE id=?",id);
        if (owner!=null) allow(owner.equals(row.get("author")));
        else current("pending".equals(row.get("state")));
        JsonNode body=JSON.readTree((String)row.get("body"));
        if (owner!=null) allow(body.path("updates").has(set.toString()));
        var packet=body.path("governance").path("notes").path(slot);
        allow(packet.isObject());
        var revisions=new TreeMap<String,String>();
        body.get("updates").properties().forEach(e->revisions.put(e.getKey(),e.getValue().path("context").path(2).asText()));
        var counts=db.rows("""
                SELECT v.environment_id,v.decision,count(*) AS total,
                       count(*) FILTER (WHERE i.organization_id=p.organization_id) AS internal
                FROM change_vote v JOIN project_invite i ON i.id=v.invitation
                JOIN project_environment e ON e.id=v.environment_id JOIN project p ON p.id=e.project_id
                WHERE v.change_id=? GROUP BY v.environment_id,v.decision
                """,id);
        // A second invitation or device for the same person cannot cast another vote.
        var voted=owner==null && !db.rows("""
                SELECT 1 FROM change_vote v JOIN project_invite i ON i.environment_id=v.environment_id
                    AND i.issuer=v.issuer AND i.subject=v.subject WHERE i.id=? AND v.change_id=?
                """,UUID.fromString(slot),id).isEmpty();
        return reply(Map.of("packet",packet,"state",row.get("state"),"requirements",JSON.readTree((String)row.get("rules")),
                "votes",counts,"revisions",revisions,"delegated",body.has("agents"),"voted",voted));
    }

    @POST @Path("reviews/{invite}/{id}/{decision}") @Consumes(APPLICATION_JSON)
    public Response vote(@PathParam("invite") UUID invite,@PathParam("id") UUID id,
                         @PathParam("decision") String decision,JsonNode vote) throws Exception {
        if (!Set.of("approve","reject").contains(decision) || vote==null || vote.size()!=1) throw new BadRequestException();
        var actor=db.actor(selected);
        var row=db.one("""
                SELECT state,body->'governance'->'notes'->? AS note FROM config_change WHERE id=? FOR UPDATE
                """,invite.toString(),id);
        var ctx=reviewer(invite,actor);
        current("pending".equals(row.get("state")));
        allow(row.get("note")!=null);
        var signing=((JsonNode)ctx.data().get("owner")).get("signing");
        var packet=ConfigPacket.verify(row.get("note").toString().getBytes(java.nio.charset.StandardCharsets.UTF_8),
                "change-note",8,signing);
        allow(packet.context().get(7).equals(ctx.code()) && packet.context().getFirst().equals(id.toString()));
        var signature=vote.path("signature");
        verify(((JsonNode)ctx.data().get("recipient")).get("signing"),signature,"change-vote",packet.digest(),decision);
        // The invitation binds the issuer, subject, relationship, environment and exact enrolled device.
        db.update("""
                INSERT INTO change_vote(change_id,environment_id,issuer,subject,invitation,decision,signature)
                SELECT ?,environment_id,issuer,subject,id,?,?::jsonb FROM project_invite
                WHERE id=? AND issuer=? AND subject::text=? ON CONFLICT DO NOTHING
                """,id,decision,signature.toString(),invite,token.getIssuer(),token.getSubject());
        if ("reject".equals(decision)) db.update("UPDATE config_change SET state='rejected' WHERE id=?",id);
        db.event(actor,"change-"+decision,id);
        return reply(Map.of("change",id,"decision",decision));
    }
}
