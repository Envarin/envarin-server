package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.Set;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

@Path("/v1/sets")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn = Exception.class)
public class ConfigResource {
    @Inject AdminDb db;
    @Inject ProvisionResource invitations;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;
    private static final ObjectMapper JSON = new ObjectMapper();

    record SetInfo(UUID id, UUID project, UUID holder, int revision, String digest) {}
    private record Access(ProvisionResource.Context context, UUID invitation) {
        JsonNode key(String role) {
            return ((JsonNode) context.data().get(role)).get("signing");
        }
    }

    private static Response reply(Object data) {
        return Response.ok(data).header("Cache-Control", "no-store").build();
    }

    private static void allow(boolean condition) {
        if (!condition) throw new ForbiddenException();
    }

    private static void current(boolean condition) {
        if (!condition) throw new ClientErrorException(409);
    }

    // One lock orders edits, view replacements, revocations and proposal decisions.
    private SetInfo lock(UUID id) throws Exception {
        var row = db.one("""
                SELECT s.project_id,s.holder,s.head,s.digest FROM config_set s JOIN project p ON p.id=s.project_id
                WHERE s.id=? AND p.archived_at IS NULL FOR UPDATE OF s FOR SHARE OF p
                """, id);
        return new SetInfo(id,(UUID)row.get("project_id"),(UUID)row.get("holder"),
                (int)row.get("head"),(String)row.get("digest"));
    }

    private void owner(AdminDb.Actor actor, UUID project) throws Exception {
        db.one("""
                SELECT p.id FROM project p JOIN organization_owner o USING(organization_id)
                WHERE p.id=? AND o.membership_id=? AND p.archived_at IS NULL FOR SHARE OF p
                """,project,actor.membership());
    }

    SetInfo owned(UUID id, AdminDb.Actor actor) throws Exception {
        var set = lock(id);
        allow(set.holder().equals(actor.device()));
        owner(actor,set.project());
        return set;
    }

    private Access access(SetInfo set, UUID invitation, AdminDb.Actor actor, boolean owner) throws Exception {
        var context = invitations.context(invitation,actor);
        allow(context.holder()==owner && context.state().equals("active"));
        db.one("""
                SELECT e.id FROM project_invite i JOIN project_environment e ON e.id=i.environment_id
                WHERE i.id=? AND e.project_id=? AND e.owner_device=?
                """,invitation,set.project(),set.holder());
        return new Access(context,invitation);
    }

    private void write(SetInfo set, AdminDb.Actor actor, byte[] input, String source) throws Exception {
        var device = db.one("SELECT fingerprint,evidence::text AS public FROM member_device WHERE id=?",actor.device());
        var key = JSON.readTree((String)device.get("public")).get("signing");
        var packet = ConfigPacket.verify(input,"revision",6,key);
        int next = Math.addExact(set.revision(),1);
        var c = packet.context();
        allow(c.get(0).equals(set.project().toString()) && c.get(1).equals(set.id().toString())
                && c.get(3).equals(device.get("fingerprint")) && c.get(5).equals(source));
        current(c.get(2).equals(Integer.toString(next)) && c.get(4).equals(set.digest()));
        if (next==1) {
            db.update("INSERT INTO config_set VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING",
                    set.id(),set.project(),actor.device(),next,packet.digest());
        } else {
            db.update("UPDATE config_set SET head=?,digest=? WHERE id=? AND head=?",
                    next,packet.digest(),set.id(),set.revision());
        }
        db.update("INSERT INTO config_revision(set_id,revision,packet,digest) VALUES (?,?,?::jsonb,?)",
                set.id(),next,packet.json(),packet.digest());
        db.event(actor,"config-revision",set.id());
    }

    @POST @Path("projects/{project}/{set}") @Consumes(APPLICATION_JSON)
    public Response create(@PathParam("project") UUID project,@PathParam("set") UUID id,byte[] input) throws Exception {
        var actor = db.actor(selected);
        owner(actor,project);
        write(new SetInfo(id,project,actor.device(),0,"initial"),actor,input,"edit");
        return reply(Map.of("set",id,"revision",1));
    }

    @GET @Path("projects/{project}")
    public Response list(@PathParam("project") UUID project) throws Exception {
        var actor = db.actor(selected);
        owner(actor,project);
        return reply(db.rows("SELECT id,head FROM config_set WHERE project_id=? AND holder=? ORDER BY id",
                project,actor.device()));
    }

    @POST @Path("{set}/exports/{version}/{env}/{format}/{source}")
    public void exported(@PathParam("set") UUID id, @PathParam("version") int version,
                         @PathParam("env") UUID env, @PathParam("format") String format,
                         @PathParam("source") String source) throws Exception {
        var actor = db.actor(selected);
        boolean holder = "owner".equals(source);
        var set = holder ? owned(id, actor) : lock(id);
        allow(Set.of("shell","dotenv","docker","pod","ansible","json").contains(format));
        if (!holder) {
            var invite = AdminDb.id(source);
            access(set,invite,actor,false);
            live(set,invite,"export");
            db.one("SELECT id FROM project_invite WHERE id=? AND environment_id=?",invite,env);
        }
        current(version == set.revision());
        db.one("SELECT id FROM project_environment WHERE project_id=? AND id=?", set.project(),env);
        UUID event = UUID.randomUUID();
        db.update("""
                INSERT INTO config_export(id,set_id,revision,environment_id,device_id,format)
                VALUES (?,?,?,?,?,?)
                """,event,id,version,env,actor.device(),format);
        db.event(actor,"export-reported",event);
    }

    @GET @Path("{set}/exports")
    public Response exports(@PathParam("set") UUID id) throws Exception {
        owned(id,db.actor(selected));
        return reply(db.rows("""
                SELECT revision,environment_id,device_id,format,reported_at::text AS reported
                FROM config_export WHERE set_id=? ORDER BY reported_at DESC LIMIT 100
                """,id));
    }

    @GET @Path("{set}/history")
    public Response history(@PathParam("set") UUID id) throws Exception {
        owned(id,db.actor(selected));
        return reply(db.rows("""
                SELECT revision,digest,created_at::text AS created FROM config_revision
                WHERE set_id=? ORDER BY revision DESC
                """,id));
    }

    @GET @Path("{set}/revisions/{version}")
    public Response historical(@PathParam("set") UUID id,@PathParam("version") int revision) throws Exception {
        return load(id,revision);
    }

    @GET @Path("{set}")
    public Response load(@PathParam("set") UUID id,@QueryParam("revision") Integer revision) throws Exception {
        var actor = db.actor(selected);
        var set = owned(id,actor);
        int version = revision==null ? set.revision() : revision;
        var row = db.one("SELECT packet::text AS data FROM config_revision WHERE set_id=? AND revision=?",id,version);
        db.event(actor,"config-open",id);
        return reply(Map.of("set",id,"project",set.project(),"revision",version,
                "packet",JSON.readTree((String)row.get("data"))));
    }

    @PUT @Path("{set}") @Consumes(APPLICATION_JSON)
    public Response edit(@PathParam("set") UUID id,byte[] input) throws Exception {
        var actor = db.actor(selected);
        var set = owned(id,actor);
        write(set,actor,input,"edit");
        return reply(Map.of("set",id,"revision",set.revision()+1));
    }

    private static void scope(ConfigPacket packet, SetInfo set, Access access) {
        var c = packet.context();
        allow(c.get(0).equals(set.project().toString()) && c.get(1).equals(set.id().toString())
                && c.get(3).equals(access.invitation().toString()) && c.get(4).equals(access.context().code()));
        current(c.get(2).equals(Integer.toString(set.revision())));
        ConfigPacket.rights(c.get(5));
    }

    private void retire(UUID id, UUID invite) throws Exception {
        db.rows("""
                UPDATE config_grant SET revoked_at=clock_timestamp()
                WHERE set_id=? AND invitation=? AND revoked_at IS NULL RETURNING id
                """,id,invite);
    }

    @PUT @Path("{set}/grants/{invite}") @Consumes(APPLICATION_JSON)
    public Response share(@PathParam("set") UUID id,@PathParam("invite") UUID invite,byte[] input) throws Exception {
        var actor = db.actor(selected);
        var set = owned(id,actor);
        var access = access(set,invite,actor,true);
        var view = ConfigPacket.verify(input,"view",7,access.key("owner"));
        scope(view,set,access);
        var grant = AdminDb.id(view.context().get(6));
        retire(id,invite);
        db.update("""
                INSERT INTO config_grant(id,set_id,revision,invitation,rights,packet)
                VALUES (?,?,?,?,?,?::jsonb) ON CONFLICT DO NOTHING
                """,grant,id,set.revision(),invite,view.context().get(5),view.json());
        db.event(actor,"config-share",grant);
        return reply(Map.of("grant",grant,"revision",set.revision(),"rights",view.context().get(5)));
    }

    @GET @Path("{set}/grants")
    public Response grants(@PathParam("set") UUID id) throws Exception {
        var set = owned(id,db.actor(selected));
        return reply(db.rows("""
                SELECT id,invitation,rights,revision,revision<>? AS stale FROM config_grant
                WHERE set_id=? AND revoked_at IS NULL
                """,set.revision(),id));
    }

    @DELETE @Path("{set}/grants/{invite}")
    public void revoke(@PathParam("set") UUID id,@PathParam("invite") UUID invite) throws Exception {
        var actor = db.actor(selected);
        owned(id,actor);
        retire(id,invite);
        db.event(actor,"config-unshare",invite);
    }

    private Map<String,Object> live(SetInfo set,UUID invite,String permission) throws Exception {
        var row = db.one("""
                SELECT id,rights,revision,packet::text AS view FROM config_grant
                WHERE set_id=? AND invitation=? AND revoked_at IS NULL
                """,set.id(),invite);
        current((int)row.get("revision")==set.revision());
        var rights = ConfigPacket.rights((String)row.get("rights"));
        allow(permission.equals("read") ? rights.stream().anyMatch(r->r.endsWith(".read")||r.equals("secret.name"))
                : rights.contains(permission));
        return row;
    }

    @GET @Path("{set}/grants/{invite}/{operation:read|export|config[.]write|secret[.]write}")
    public Response view(@PathParam("set") UUID id,@PathParam("invite") UUID invite,
                         @PathParam("operation") String operation) throws Exception {
        var actor=db.actor(selected);
        var set=lock(id);
        access(set,invite,actor,false);
        var row=live(set,invite,operation);
        db.event(actor,"config-"+operation,id);
        return reply(JSON.readTree((String)row.get("view")));
    }

    @POST @Path("{set}/grants/{invite}/proposals") @Consumes(APPLICATION_JSON)
    public Response propose(@PathParam("set") UUID id,@PathParam("invite") UUID invite,byte[] input) throws Exception {
        var actor=db.actor(selected);
        var set=lock(id);
        var access=access(set,invite,actor,false);
        var packet=ConfigPacket.verify(input,"proposal",9,access.key("recipient"));
        scope(packet,set,access);
        var c=packet.context();
        allow(c.get(7).equals("config") || c.get(7).equals("secret"));
        var grant=live(set,invite,c.get(7)+".write");
        current(grant.get("id").toString().equals(c.get(6)) && grant.get("rights").equals(c.get(5)));
        var proposal=AdminDb.id(c.get(8));
        db.update("INSERT INTO config_proposal(id,grant_id,kind,packet) VALUES (?,?,?,?::jsonb) ON CONFLICT DO NOTHING",
                proposal,grant.get("id"),c.get(7),packet.json());
        db.event(actor,"config-propose",proposal);
        return reply(Map.of("proposal",proposal,"status","pending"));
    }

    @GET @Path("{set}/proposals")
    public Response pending(@PathParam("set") UUID id) throws Exception {
        var set=owned(id,db.actor(selected));
        return reply(db.rows("""
                SELECT p.id,p.kind,g.invitation,g.revision,g.revision<>? OR g.revoked_at IS NOT NULL AS stale
                FROM config_proposal p JOIN config_grant g ON g.id=p.grant_id
                WHERE g.set_id=? AND p.state='pending' ORDER BY p.created_at
                """,set.revision(),id));
    }

    private Map<String,Object> proposal(SetInfo set,UUID pid,AdminDb.Actor actor) throws Exception {
        var row=db.one("""
                SELECT p.packet::text AS proposal,g.packet::text AS view,g.invitation,g.revision
                FROM config_proposal p JOIN config_grant g ON g.id=p.grant_id
                WHERE g.set_id=? AND p.id=? AND p.state='pending' AND g.revoked_at IS NULL
                """,set.id(),pid);
        current((int)row.get("revision")==set.revision());
        access(set,(UUID)row.get("invitation"),actor,true);
        return row;
    }

    @GET @Path("{set}/proposals/{proposal}")
    public Response inspect(@PathParam("set") UUID id,@PathParam("proposal") UUID pid) throws Exception {
        var actor=db.actor(selected);
        var row=proposal(owned(id,actor),pid,actor);
        return reply(Map.of("invitation",row.get("invitation"),
                "view",JSON.readTree((String)row.get("view")),"proposal",JSON.readTree((String)row.get("proposal"))));
    }

    @PUT @Path("{set}/proposals/{proposal}") @Consumes(APPLICATION_JSON)
    public Response apply(@PathParam("set") UUID id,@PathParam("proposal") UUID pid,byte[] input) throws Exception {
        var actor=db.actor(selected);
        var set=owned(id,actor);
        proposal(set,pid,actor);
        write(set,actor,input,pid.toString());
        db.update("UPDATE config_proposal SET state='applied' WHERE id=? AND state='pending'",pid);
        db.event(actor,"config-apply",pid);
        return reply(Map.of("set",id,"revision",set.revision()+1));
    }

    @DELETE @Path("{set}/proposals/{proposal}")
    public void reject(@PathParam("set") UUID id,@PathParam("proposal") UUID pid) throws Exception {
        var actor=db.actor(selected);
        owned(id,actor);
        db.update("""
                UPDATE config_proposal p SET state='rejected' FROM config_grant g
                WHERE p.grant_id=g.id AND g.set_id=? AND p.id=? AND p.state='pending'
                """,id,pid);
        db.event(actor,"config-reject",pid);
    }
}
