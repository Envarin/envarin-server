package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.Set;
import java.util.TreeMap;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

@Path("/v1/sets")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn = Exception.class)
public class ConfigResource {
    @Inject AdminDb db;
    @Inject ChangeControl control;
    @Inject org.eclipse.microprofile.jwt.JsonWebToken token;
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
    SetInfo lock(UUID id) throws Exception {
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

    private record Author(String fingerprint, JsonNode signing) {}

    private Author author(AdminDb.Actor actor) throws Exception {
        var device = db.one("SELECT fingerprint,evidence::text AS public FROM member_device WHERE id=?",actor.device());
        var key = JSON.readTree((String)device.get("public")).get("signing");
        return new Author((String)device.get("fingerprint"),key);
    }

    private ConfigPacket prepare(SetInfo set, Author author, byte[] input, String source, String scope) throws Exception {
        var packet = ConfigPacket.verify(input,"revision",6,author.signing());
        int next = Math.addExact(set.revision(),1);
        var c = packet.context();
        allow(c.get(0).equals(set.project().toString()) && c.get(1).equals(set.id().toString())
                && c.get(3).equals(author.fingerprint()));
        boolean previous = set.revision() > 0 && ((String) db.one("""
                SELECT packet->'context'->>5 AS reason FROM config_revision WHERE set_id=? AND revision=?
                """,set.id(),set.revision()).get("reason")).endsWith(":cc1");
        allow(ConfigPacket.acceptsRevision(previous, source, scope, c.get(5)));
        current(c.get(2).equals(Integer.toString(next)) && c.get(4).equals(set.digest()));
        return packet;
    }

    private void append(SetInfo set, ConfigPacket packet, AdminDb.Actor actor) throws Exception {
        int next = set.revision()+1;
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

    // Serialize creation with commits. Newly created heads are not covered
    // by row locks on the previously existing sets.
    void lockGraph(UUID project, UUID holder) throws Exception {
        db.one("SELECT pg_advisory_xact_lock(hashtextextended(?,0)) AS locked",
                "envarin-sets/"+project+"/"+holder);
    }

    // Leave room in the native 512 KiB transport for an edit, its signatures
    // and proposal evidence. Never publish a graph too big to reopen for edits.
    private void checkCapacity(UUID project, UUID holder) throws Exception {
        var totals=db.one("""
                SELECT count(*) AS sets, sum(octet_length(r.packet::text)) AS bytes
                FROM config_set s JOIN config_revision r ON r.set_id=s.id AND r.revision=s.head
                WHERE s.project_id=? AND s.holder=?
                """,project,holder);
        if ((long)totals.get("sets")>64 || (long)totals.get("bytes")>320*1024)
            throw new ClientErrorException(413);
    }

    @GET @Path("recovery/{project}/inventory")
    public Response recoveryInventory(@PathParam("project") UUID project) throws Exception {
        var actor=db.actor(selected);
        owner(actor,project);
        lockGraph(project,actor.device());
        var heads=db.rows("SELECT id,head,digest,holder FROM config_set WHERE project_id=? ORDER BY id FOR SHARE",project);
        for (var row:heads) current(actor.device().equals(row.remove("holder")));
        var versions=new TreeMap<String,Integer>();
        for (var row:db.rows("SELECT id,owner_device FROM project_environment WHERE project_id=? ORDER BY id FOR SHARE",project)) {
            current(actor.device().equals(row.get("owner_device")));
            var env=(UUID)row.get("id");
            versions.put(env.toString(),(int)latest(env).get("version"));
        }
        return reply(Map.of("heads",heads,"versions",versions));
    }

    @Inject ContinuityResource continuity;
    private record Verified(List<SetInfo> sets,List<UUID> environments,Map<UUID,ConfigPacket> packets,
                            Map<UUID,ConfigPacket> rules) {}

    private Verified verifyTransfer(UUID project,AdminDb.Actor actor,UUID old,Author next,
                                    Map<String,Object> prior,JsonNode body) throws Exception {
        var updates=body.path("updates");
        var policies=body.path("policies");
        allow(body.size()==8 && updates.isObject() && policies.isObject()
                && project.toString().equals(body.path("project").textValue())
                && actor.membership().toString().equals(body.path("membership").textValue())
                && old.toString().equals(body.path("device").textValue())
                && next.fingerprint().equals(body.path("successor").textValue())
                && prior.get("fingerprint").equals(body.path("previous").textValue()));
        var sets=new ArrayList<SetInfo>();
        var packets=new TreeMap<UUID,ConfigPacket>();
        var digests=new TreeMap<String,String>();
        for (var row:db.rows("SELECT id,holder,head,digest FROM config_set WHERE project_id=? ORDER BY id FOR UPDATE",project)) {
            UUID id=(UUID)row.get("id");
            current(old.equals(row.get("holder")) && updates.has(id.toString()));
            var set=new SetInfo(id,project,old,(int)row.get("head"),(String)row.get("digest"));
            var packet=prepare(set,next,JSON.writeValueAsBytes(updates.get(id.toString())),"recovery","all");
            sets.add(set);
            packets.put(id,packet);
            digests.put(id.toString(),packet.digest());
        }
        current(!sets.isEmpty() && sets.size()==updates.size());
        var environments=new ArrayList<UUID>();
        var rules=new TreeMap<UUID,ConfigPacket>();
        var versions=new TreeMap<String,String>();
        for (var row:db.rows("SELECT id,owner_device FROM project_environment WHERE project_id=? ORDER BY id FOR UPDATE",project)) {
            UUID env=(UUID)row.get("id");
            environments.add(env);
            current(old.equals(row.get("owner_device")) && policies.has(env.toString()));
            int version=(int)latest(env).get("version");
            var value=policies.get(env.toString());
            current(value.isNull()==(version==0));
            if (version==0) {
                versions.put(env.toString(),"-");
            } else {
                var packet=ConfigPacket.verify(JSON.writeValueAsBytes(value),"distribution",4,next.signing());
                current(packet.context().equals(List.of(project.toString(),env.toString(),next.fingerprint(),
                        Integer.toString(Math.addExact(version,1)))));
                versions.put(env.toString(),packet.digest());
                rules.put(env,packet);
            }
        }
        current(environments.size()==policies.size());
        var signing=JSON.readTree((String)prior.get("evidence")).path("signing");
        try {
            MemberProof.verify(signing,body.path("signature"),JSON.writeValueAsBytes(List.of(
                    "envarin.poc/succession-v1",actor.membership(),project,old,prior.get("fingerprint"),
                    next.fingerprint(),digests,versions)));
        } catch (IllegalArgumentException e) {
            throw new ForbiddenException();
        }
        return new Verified(sets,environments,packets,rules);
    }

    private void cover(UUID project,AdminDb.Actor actor,JsonNode capsule,boolean setup) throws Exception {
        continuity.publish(project,actor,capsule,setup);
        if (capsule==null) return;
        var contact=capsule.path("standby");
        var next=new Author(MemberProof.contactPin(contact),contact.path("signing"));
        var prior=db.one("SELECT fingerprint,evidence::text AS evidence FROM member_device WHERE id=?",actor.device());
        verifyTransfer(project,actor,actor.device(),next,prior,capsule.path("transfer"));
    }

    @PUT @Path("recovery/{project}/continuous") @Consumes(APPLICATION_JSON)
    public void enable(@PathParam("project") UUID project,byte[] input) throws Exception {
        var actor=db.actor(selected);
        writeLock(project,actor);
        var body=ConfigPacket.parse(input,512*1024);
        if (body.has("environment")) {
            UUID env=AdminDb.id(body.path("environment").path("id").asText());
            String name=AdminDb.name(body.path("environment").path("name").textValue());
            db.update("INSERT INTO project_environment(id,project_id,name,owner_device) VALUES (?,?,?,?)",
                    env,project,name,actor.device());
            db.event(actor,"create-environment",env);
        }
        cover(project,actor,body.path("capsule"),true);
        control.invalidate(project,actor.device());
    }

    private void writeLock(UUID project,AdminDb.Actor actor) throws Exception {
        db.one("""
                SELECT p.id FROM project p JOIN organization_owner o USING(organization_id)
                WHERE p.id=? AND o.membership_id=? AND p.archived_at IS NULL FOR UPDATE OF p
                """,project,actor.membership());
        lockGraph(project,actor.device());
    }

    // Both operations verify the same complete, signed snapshot. A preview is
    // never a bearer permit. Restore rechecks under the transaction locks.
    @POST @Path("recovery/{project}/{operation:check|restore}") @Consumes(APPLICATION_JSON)
    public Response recover(@PathParam("project") UUID project, @PathParam("operation") String operation,
                            byte[] input) throws Exception {
        var actor=db.actor(selected);
        var body=ConfigPacket.parse(input,512*1024);
        var updates=body.path("updates");
        var policies=body.path("policies");
        allow(body.isObject() && body.size()==8 && updates.isObject() && policies.isObject()
                && project.toString().equals(body.path("project").textValue())
                && actor.membership().toString().equals(body.path("membership").textValue()));
        var old=AdminDb.id(body.path("device").textValue());
        var next=author(actor);
        allow(!actor.device().equals(old) && next.fingerprint().equals(body.path("successor").textValue()));
        owner(actor,project);
        var prior=db.one("""
                SELECT fingerprint,evidence::text AS evidence FROM member_device
                WHERE id=? AND membership_id=? FOR UPDATE
                """,old,actor.membership());
        allow(prior.get("fingerprint").equals(body.path("previous").textValue()));
        db.one("SELECT id FROM project WHERE id=? AND archived_at IS NULL FOR UPDATE",project);
        lockGraph(project,old);
        lockGraph(project,actor.device());
        continuity.authorizeTransfer(project,body,"restore".equals(operation));
        var verified=verifyTransfer(project,actor,old,next,prior,body);
        var sets=verified.sets();
        var environments=verified.environments();
        var rules=verified.rules();
        var packets=verified.packets();
        boolean retire=db.rows("""
                SELECT id FROM config_set WHERE project_id<>? AND holder=?
                UNION ALL SELECT id FROM project_environment WHERE project_id<>? AND owner_device=? LIMIT 1
                """,project,old,project,old).isEmpty();
        var summary=Map.of("project",project,"sets",sets.size(),"environments",environments.size(),"retireDevice",retire);
        if ("check".equals(operation)) return reply(summary);

        for (var env:environments) db.lockReview(env);
        control.invalidate(project,old);
        var candidates=new ArrayList<UUID>();
        for (UUID env:environments) {
            for (var row:db.rows("""
                    SELECT i.id, i.state='active' AND i.expires_at>clock_timestamp() AND invite_allowed(i)
                        AND EXISTS (SELECT FROM membership m JOIN member_device d ON d.membership_id=m.id
                            WHERE m.id=i.recipient AND d.id=i.device AND d.revoked_at IS NULL
                            AND m.suspended_at IS NULL AND m.expires_at>clock_timestamp()) AS eligible
                    FROM project_invite i WHERE i.environment_id=? AND i.state<>'revoked' ORDER BY i.id FOR UPDATE
                    """,env)) {
                if (Boolean.TRUE.equals(row.get("eligible"))) candidates.add((UUID)row.get("id"));
                db.retireRoute(actor,(UUID)row.get("id"));
            }
            db.rows("UPDATE agent_job SET retired_at=clock_timestamp() WHERE environment_id=? AND retired_at IS NULL RETURNING id",env);
            for (var row:db.rows("UPDATE config_release SET revoked_at=clock_timestamp() WHERE environment_id=? AND revoked_at IS NULL RETURNING id",env))
                db.event(actor,"release-withdrawn",(UUID)row.get("id"));
            for (var row:db.rows("UPDATE schema_pipeline SET revoked_at=clock_timestamp() WHERE environment_id=? AND revoked_at IS NULL RETURNING id",env))
                db.event(actor,"schema-revoked",(UUID)row.get("id"));
            db.update("UPDATE project_environment SET owner_device=?,seed=NULL WHERE id=?",actor.device(),env);
            var rule=rules.get(env);
            if (rule!=null) record(env,Integer.parseInt(rule.context().get(3)),null,rule);
        }
        for (var row:db.rows("UPDATE audit_reader SET revoked_at=clock_timestamp() WHERE project_id=? AND revoked_at IS NULL RETURNING id",project))
            db.event(actor,"witness-revoked",(UUID)row.get("id"));
        for (var set:sets) {
            db.update("UPDATE config_set SET holder=? WHERE id=? AND holder=?",actor.device(),set.id(),old);
            append(set,packets.get(set.id()),actor);
        }
        checkCapacity(project,actor.device());
        if (retire) db.rows("UPDATE member_device SET revoked_at=clock_timestamp() WHERE id=? AND revoked_at IS NULL RETURNING id",old);
        var result=new TreeMap<String,Object>(summary);
        result.put("previousRecipients",candidates);
        return reply(result);
    }

    @POST @Path("projects/{project}/{set}") @Consumes(APPLICATION_JSON)
    public Response create(@PathParam("project") UUID project,@PathParam("set") UUID id,byte[] input) throws Exception {
        var actor = db.actor(selected);
        initialize(actor,project,id,input);
        return reply(Map.of("set",id,"revision",1));
    }

    private void initialize(AdminDb.Actor actor, UUID project, UUID id, byte[] input) throws Exception {
        writeLock(project,actor);
        var body=ConfigPacket.parse(input,512*1024);
        if (body.has("coverage")) input=JSON.writeValueAsBytes(body.path("payload"));
        var set = new SetInfo(id,project,actor.device(),0,"initial");
        append(set,prepare(set,author(actor),input,"edit","all"),actor);
        cover(project,actor,body.get("coverage"),false);
        checkCapacity(project,actor.device());
        control.invalidate(project,actor.device());
    }

    // The device chooses IDs before encryption. The existing revision verifier
    // binds both IDs to this device. All writes and audit events roll back together.
    @POST @Path("first-project/{org}") @Consumes(APPLICATION_JSON)
    public Response firstProject(@PathParam("org") UUID org, byte[] input) throws Exception {
        var actor=db.actor(selected);
        var body=ConfigPacket.parse(input,512*1024);
        var names=body.path("environments");
        var packet=body.path("packet");
        if (!body.isObject() || body.size()!=5 || !names.isArray() || names.isEmpty() || names.size()>12
                || !packet.isObject() || packet.has("coverage")) throw new BadRequestException();
        var project=AdminDb.id(body.path("project").textValue());
        var set=AdminDb.id(body.path("set").textValue());
        if (project.equals(set)) throw new BadRequestException();
        var title=AdminDb.name(body.path("name").textValue());
        if (!title.equals(title.strip())) throw new BadRequestException();
        var environments=new TreeMap<String,UUID>(String.CASE_INSENSITIVE_ORDER);
        db.createProject(actor,org,project,title,true);
        for (var entry:names) {
            var name=AdminDb.name(entry.textValue());
            if (!name.equals(name.strip()) || name.equalsIgnoreCase("base")
                    || name.equalsIgnoreCase("base configuration") || environments.containsKey(name))
                throw new BadRequestException();
            environments.put(name,db.createEnvironment(actor,project,name));
        }
        initialize(actor,project,set,JSON.writeValueAsBytes(packet));
        return reply(Map.of("project",project,"set",set,"revision",1,"environments",environments));
    }

    @GET @Path("projects/{project}")
    public Response list(@PathParam("project") UUID project) throws Exception {
        var actor = db.actor(selected);
        owner(actor,project);
        return reply(db.rows("SELECT id,head FROM config_set WHERE project_id=? AND holder=? ORDER BY id",
                project,actor.device()));
    }

    @GET @Path("projects/{project}/dashboard")
    public Response dashboard(@PathParam("project") UUID project) throws Exception {
        var actor = db.actor(selected);
        owner(actor, project);
        lockGraph(project, actor.device());
        return reply(OwnerDashboard.read(db, project, actor.device()));
    }

    // Only the active holder receives its own encrypted heads. Environment
    // applicability is evaluated inside the owner's native vault.
    @GET @Path("projects/{project}/inventory")
    public Response inventory(@PathParam("project") UUID project) throws Exception {
        var actor = db.actor(selected);
        owner(actor, project);
        lockGraph(project, actor.device());
        return reply(CryptoInventory.read(db, project, actor.device()));
    }

    @POST @Path("{set}/exports/{version}/{env}/{format}/{source}")
    public void exported(@PathParam("set") UUID id, @PathParam("version") int version,
                         @PathParam("env") UUID env, @PathParam("format") String format,
                         @PathParam("source") String source) throws Exception {
        reportExport(id,version,env,format,source,null);
    }

    @POST @Path("{set}/exports/{version}/{env}/{format}/{source}/{grant}")
    public void supplierExport(@PathParam("set") UUID id, @PathParam("version") int version,
                               @PathParam("env") UUID env, @PathParam("format") String format,
                               @PathParam("source") String source, @PathParam("grant") UUID grant) throws Exception {
        allow(!"owner".equals(source));
        reportExport(id,version,env,format,source,grant);
    }

    private void reportExport(UUID id,int version,UUID env,String format,String source,UUID grant) throws Exception {
        var actor = db.actor(selected);
        boolean holder = "owner".equals(source);
        var set = holder ? owned(id, actor) : lock(id);
        allow(Set.of("shell","dotenv","docker","pod","ansible","json").contains(format));
        if (!holder) {
            var invite = AdminDb.id(source);
            access(set,invite,actor,false);
            var row = live(set,invite,"export");
            current(grant==null || grant.equals(row.get("id")));
            db.one("SELECT id FROM project_invite WHERE id=? AND environment_id=?",invite,env);
        }
        current(version == set.revision());
        db.one("SELECT id FROM project_environment WHERE project_id=? AND id=?", set.project(),env);
        UUID event = UUID.randomUUID();
        db.update("""
                INSERT INTO config_export(id,set_id,revision,environment_id,device_id,format,grant_id)
                VALUES (?,?,?,?,?,?,?)
                """,event,id,version,env,actor.device(),format,grant);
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

    private Access requireGrant(SetInfo set, UUID env, UUID grant, AdminDb.Actor actor, String permission) throws Exception {
        var invite = (UUID)db.one("""
                SELECT g.invitation FROM config_grant g JOIN project_invite i ON i.id=g.invitation
                WHERE g.set_id=? AND g.id=? AND g.revoked_at IS NULL AND i.environment_id=?
                """,set.id(),grant,env).get("invitation");
        var route = access(set,invite,actor,false);
        var row = live(set,invite,permission);
        current(grant.equals(row.get("id")) && !"review".equals(row.get("review")));
        return route;
    }

    @GET @Path("{set}/handoffs/{env}/{revision}/{grant}")
    public Response handoffs(@PathParam("set") UUID id,@PathParam("env") UUID env,
                             @PathParam("revision") int revision,@PathParam("grant") UUID grant) throws Exception {
        var actor=db.actor(selected);
        var set=lock(id);
        requireGrant(set,env,grant,actor,"deployment.confirm");
        current(set.revision()==revision);
        var rows=db.rows("""
                SELECT id,format,floor(extract(epoch FROM reported_at))::bigint AS reported,
                    floor(extract(epoch FROM confirmed_at))::bigint AS confirmed
                FROM config_export WHERE set_id=? AND environment_id=? AND revision=? AND grant_id=? AND device_id=?
                ORDER BY reported_at DESC,id LIMIT 20
                """,id,env,revision,grant,actor.device());
        return reply(Map.of("set",id,"environment",env,"revision",revision,"grant",grant,"exports",rows));
    }

    @POST @Path("{set}/handoffs/{env}/{revision}/{grant}/{receipt}") @Consumes(APPLICATION_JSON)
    public void confirmDeployment(@PathParam("set") UUID id,@PathParam("env") UUID env,
                                  @PathParam("revision") int revision,@PathParam("grant") UUID grant,
                                  @PathParam("receipt") UUID receipt,byte[] input) throws Exception {
        var actor=db.actor(selected);
        var set=lock(id);
        db.lockReview(env);
        var route=requireGrant(set,env,grant,actor,"deployment.confirm");
        current(set.revision()==revision);
        var row=db.one("""
                SELECT format,confirmed_at FROM config_export
                WHERE id=? AND set_id=? AND revision=? AND environment_id=? AND grant_id=? AND device_id=?
                """,receipt,id,revision,env,grant,actor.device());
        current(row.get("confirmed_at")==null);
        var data=ConfigPacket.parse(input,16384);
        allow(data.isObject() && data.size()==1 && data.has("signature"));
        var signature=data.get("signature");
        ChangeControl.verify(route.key("recipient"),signature,"deployment-confirmation",
                set.project().toString(),id.toString(),env.toString(),Integer.toString(revision),
                route.invitation().toString(),grant.toString(),receipt.toString(),(String)row.get("format"),
                route.context().code());
        current(Boolean.TRUE.equals(db.one("SELECT confirm_deployment(?,?,?,?::jsonb) AS ok",
                receipt,grant,actor.device(),signature.toString()).get("ok")));
        db.event(actor,"deployment-confirmed",receipt);
    }

    // Always return the same metadata window for this grant, regardless of which
    // entry was selected locally. Never return retired views, notes or vote packets.
    @GET @Path("{set}/shared-history/{env}/{revision}/{grant}")
    public Response sharedHistory(@PathParam("set") UUID id, @PathParam("env") UUID env,
                                  @PathParam("revision") int revision, @PathParam("grant") UUID grant) throws Exception {
        var actor = db.actor(selected);
        var set = lock(id);
        requireGrant(set,env,grant,actor,"history.read");
        current(set.revision()==revision);
        var rows = db.rows("""
                WITH RECURSIVE chain AS (
                    SELECT g.set_id,g.invitation,g.rights,g.revision,d.packet->'context'->>10 AS parent
                    FROM config_grant g LEFT JOIN distribution_event d ON d.grant_id=g.id
                    WHERE g.id=? AND g.set_id=? AND g.revoked_at IS NULL
                    UNION ALL
                    SELECT g.set_id,g.invitation,g.rights,g.revision,d.packet->'context'->>10
                    FROM chain h JOIN config_grant g ON g.id=nullif(h.parent,'manual')::uuid
                    JOIN distribution_event d ON d.grant_id=g.id
                    WHERE g.set_id=h.set_id AND g.invitation=h.invitation AND g.rights=h.rights
                      AND g.revision=h.revision-1 AND g.revision>?
                      AND d.environment_id=? AND d.packet->'context'->>12='clear'
                )
                SELECT r.revision, floor(extract(epoch FROM r.created_at))::bigint AS published,
                       publisher.display_name AS publisher,
                       (c.requirements->?->>'approvals')::integer AS required,
                       votes.names AS approvers, x.format,
                       (SELECT floor(extract(epoch FROM max(confirmed_at)))::bigint FROM config_export
                        WHERE set_id=r.set_id AND revision=r.revision AND environment_id=?) AS confirmed,
                       floor(extract(epoch FROM x.reported_at))::bigint AS exported
                FROM chain h JOIN config_revision r USING(set_id,revision)
                JOIN member_device signer ON signer.fingerprint=r.packet->'context'->>3
                JOIN membership publisher ON publisher.id=signer.membership_id
                LEFT JOIN config_change c ON c.project_id=? AND c.author=signer.id AND c.state='published'
                    AND c.body->'updates'->?=r.packet
                LEFT JOIN LATERAL (
                    SELECT coalesce(json_agg(m.display_name ORDER BY v.decided_at,v.invitation),'[]')::text AS names
                    FROM change_vote v JOIN project_invite i ON i.id=v.invitation AND i.environment_id=v.environment_id
                        AND i.subject=v.subject AND i.issuer=v.issuer
                    JOIN membership m ON m.id=i.recipient
                    WHERE v.change_id=c.id AND v.environment_id=? AND v.decision='approve'
                ) votes ON true
                LEFT JOIN LATERAL (
                    SELECT format,reported_at FROM config_export
                    WHERE set_id=r.set_id AND revision=r.revision AND environment_id=?
                    ORDER BY reported_at DESC,id LIMIT 1
                ) x ON true
                ORDER BY r.revision DESC
                """,grant,id,revision-32,env,env.toString(),env,set.project(),id.toString(),env,env);
        current(!rows.isEmpty());
        for (var row : rows) row.put("approvers",JSON.readTree((String)row.get("approvers")));
        db.event(actor,"config-read",id);
        return reply(Map.of("project",set.project(),"set",id,"environment",env,
                "revision",revision,"grant",grant,"revisions",rows));
    }

    // Only the latest activity per kind. Report contents are encrypted for the holder.
    @GET @Path("{set}/delivery/{env}/{revision}/{source}")
    public Response delivery(@PathParam("set") UUID id, @PathParam("env") UUID env,
                             @PathParam("revision") int revision, @PathParam("source") String source) throws Exception {
        var actor = db.actor(selected);
        boolean holder = "owner".equals(source);
        var set = holder ? owned(id,actor) : lock(id);
        if (!holder) requireGrant(set,env,AdminDb.id(source),actor,"delivery.read");
        current(set.revision()==revision);
        db.one("SELECT id FROM project_environment WHERE project_id=? AND id=?",set.project(),env);
        var events = db.rows("""
                WITH releases AS (
                    SELECT id,revision,created_at FROM config_release WHERE set_id=? AND environment_id=?
                )
                SELECT DISTINCT ON (kind) kind,revision,floor(extract(epoch FROM stamp))::bigint AS recorded,format
                FROM (
                    SELECT 'published' AS kind,revision,created_at AS stamp,NULL::text AS format,set_id AS ref
                        FROM config_revision WHERE set_id=? AND revision=?
                    UNION ALL
                    SELECT 'export',revision,reported_at,format,id FROM config_export WHERE set_id=? AND environment_id=?
                    UNION ALL
                    SELECT 'supplier',revision,confirmed_at,NULL,id FROM config_export
                        WHERE set_id=? AND environment_id=? AND confirmed_at IS NOT NULL
                    UNION ALL
                    SELECT 'release',revision,created_at,NULL,id FROM releases
                    UNION ALL
                    SELECT c.mode,r.revision,w.received_at,NULL,w.nonce FROM releases r
                        JOIN report_challenge c ON c.release_id=r.id JOIN workload_report w ON w.nonce=c.nonce
                ) activity ORDER BY kind,stamp DESC,ref
                """,id,env,id,revision,id,env,id,env);
        db.event(actor,"config-read",id);
        return reply(Map.of("project",set.project(),"set",id,"environment",env,
                "revision",revision,"source",source,"events",events));
    }

    @GET @Path("{set}/history")
    public Response history(@PathParam("set") UUID id) throws Exception {
        var owner=owned(id,db.actor(selected));
        return reply(db.rows("""
                SELECT r.revision,r.digest,r.created_at::text AS created,
                       r.packet->'context'->>4 AS parent,r.packet->'context'->>5 AS source,
                       published.id AS change_id,published.target
                FROM config_revision r
                LEFT JOIN (
                    SELECT id,target,body->'updates'->? AS packet FROM config_change
                    WHERE author=? AND state='published' AND jsonb_exists(body->'updates',?)
                ) published ON published.packet->'context'->>1=r.set_id::text
                    AND published.packet->'context'->>2=r.revision::text
                    AND published.packet=r.packet
                WHERE r.set_id=? ORDER BY r.revision DESC
                """,id.toString(),owner.holder(),id.toString(),id));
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

    // The dependency graph is encrypted. The holder resolves all of its sets
    // in the project locally, so the server needs no entry or reference names.
    @GET @Path("{set}/peers")
    public Response peers(@PathParam("set") UUID id) throws Exception {
        var set = owned(id,db.actor(selected));
        var peers = new ArrayList<Map<String,Object>>();
        for (var row : db.rows("""
                SELECT s.id,s.head,r.packet::text AS packet
                FROM config_set s JOIN config_revision r ON r.set_id=s.id AND r.revision=s.head
                WHERE s.project_id=? AND s.holder=? AND s.id<>? ORDER BY s.id LIMIT 64
                """,set.project(),set.holder(),id)) {
            peers.add(Map.of("set",row.get("id"),"project",set.project(),"revision",row.get("head"),
                    "packet",JSON.readTree((String)row.get("packet"))));
        }
        if (peers.size()>=64) throw new ClientErrorException(413);
        return reply(peers);
    }

    // Lock every head in a consistent order, including unchanged sources.
    // The signature covers the complete read set and every resulting packet.
    private Response commit(UUID id, UUID pid, byte[] input, UUID publishing, byte[] release) throws Exception {
        var actor = db.actor(selected);
        var project = (UUID)db.one("SELECT project_id FROM config_set WHERE id=? AND holder=?",
                id,actor.device()).get("project_id");
        writeLock(project,actor);
        var author = author(actor);
        var heads = new TreeMap<String,SetInfo>();
        var parents = new TreeMap<String,String>();
        for (var row : db.rows("""
                SELECT id,head,digest FROM config_set WHERE project_id=? AND holder=?
                ORDER BY id FOR UPDATE
                """,project,actor.device())) {
            UUID key = (UUID)row.get("id");
            String digest = (String)row.get("digest");
            parents.put(key.toString(),digest);
            heads.put(key.toString(),new SetInfo(key,project,actor.device(),(int)row.get("head"),digest));
        }
        var target = heads.get(id.toString());
        UUID supplier = pid==null ? null : (UUID)proposal(target,pid,actor).get("invitation");
        if (pid!=null && publishing==null) requireUnsubmitted(pid);
        String source = pid==null ? "edit" : pid.toString();
        var body = ConfigPacket.parse(input,512*1024);
        var updates = body.path("updates");
        if (!body.isObject() || body.size()!=(body.has("governance")?6:5)+(body.has("agents")?1:0)+(body.has("coverage")?1:0) || !body.path("scope").isTextual() || !body.path("digest").isTextual() || !updates.isObject() || !updates.has(id.toString())
                || !body.has("signature") || !body.has("previous")) throw new BadRequestException();
        current(JSON.valueToTree(parents).equals(body.get("previous")));
        var packets = new TreeMap<String,ConfigPacket>();
        var digests = new TreeMap<String,String>();
        var versions = new TreeMap<String,Integer>();
        for (var field : updates.properties()) {
            var set = heads.get(field.getKey());
            allow(set!=null);
            String reason = set.id().equals(id) ? source : "resolve";
            var packet = prepare(set,author,JSON.writeValueAsBytes(field.getValue()),reason,body.path("scope").textValue());
            packets.put(field.getKey(),packet);
            digests.put(field.getKey(),packet.digest());
            versions.put(field.getKey(),set.revision()+1);
        }
        var scope = body.get("scope").textValue();
        if (supplier!=null) {
            db.one("SELECT id FROM project_invite WHERE id=? AND environment_id=?",supplier,AdminDb.id(scope));
        }
        var jobs = AgentResource.verify(db,project,actor.device(),author.fingerprint(),author.signing(),
                body.get("agents"),versions,digests);
        String digest = ConfigPacket.verifyBatch(author.signing(),body.path("signature"),project,id,source,scope,parents,digests);
        allow(digest.equals(body.get("digest").textValue()));
        var votes = JSON.createObjectNode();
        var gate = control.evaluate(actor,target,author.signing(),pid,supplier,body,publishing,votes);
        if (gate!=null) return gate;
        control.invalidate(project,actor.device());
        for (var update : packets.entrySet()) {
            append(heads.get(update.getKey()),update.getValue(),actor);
        }
        cover(project,actor,body.get("coverage"),false);
        if (!jobs.isEmpty()) {
            var policy = body.path("governance").path("policy");
            var proof = JSON.createObjectNode();
            proof.put("target",id.toString()).put("source",source).put("scope",scope);
            proof.set("parents",JSON.valueToTree(parents));
            proof.set("updates",JSON.valueToTree(digests));
            proof.set("signature",body.get("signature"));
            proof.set("policy",policy);
            proof.set("votes",votes);
            if (publishing!=null) {
                var seal=ConfigPacket.parse(release).path("signature");
                ChangeControl.verify(author.signing(),seal,"agent-release",digest,publishing.toString(),
                        policy.path("stamp").asText(),policy.path("commitment").asText());
                proof.set("release",seal);
            }
            String evidence = proof.toString();
            for (var job : jobs) job.publish(db,token.getIssuer(),evidence);
        }
        checkCapacity(project,actor.device());
        if (pid!=null) {
            db.update("UPDATE config_proposal SET state='applied' WHERE id=? AND state='pending'",pid);
            db.event(actor,"config-apply",pid);
        }
        return reply(Map.of("set",id,"revision",target.revision()+1,"updated",versions));
    }

    @PUT @Path("{set}") @Consumes(APPLICATION_JSON)
    public Response edit(@PathParam("set") UUID id,byte[] input) throws Exception {
        return commit(id,null,input,null,null);
    }

    @POST @Path("{set}/changes/{change}/publish")
    public Response publishChange(@PathParam("set") UUID id,@PathParam("change") UUID change, byte[] release) throws Exception {
        var actor = db.actor(selected);
        var stored = db.one("""
                SELECT proposal,body::text AS body FROM config_change
                WHERE id=? AND target=? AND author=? AND state='pending'
                """,change,id,actor.device());
        return commit(id,(UUID)stored.get("proposal"),
                ((String)stored.get("body")).getBytes(java.nio.charset.StandardCharsets.UTF_8),change,release);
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

    // The policy is encrypted to the same owner device that holds the sets.
    // Lock the environment so policy changes and automatic renewals serialize.
    private UUID environment(AdminDb.Actor actor, UUID env) throws Exception {
        return (UUID)db.one("""
                SELECT e.project_id FROM project_environment e JOIN project p ON p.id=e.project_id
                JOIN organization_owner o USING(organization_id)
                WHERE e.id=? AND e.owner_device=? AND o.membership_id=? AND p.archived_at IS NULL
                FOR UPDATE OF e FOR SHARE OF p
                """,env,actor.device(),actor.membership()).get("project_id");
    }

    Map<String,Object> latest(UUID env) throws Exception {
        var rows=db.rows("""
                SELECT version,digest,packet::text AS packet FROM distribution_event
                WHERE environment_id=? AND grant_id IS NULL ORDER BY version DESC LIMIT 1
                """,env);
        return rows.isEmpty()?Map.of("version",0):rows.getFirst();
    }

    @GET @Path("distribution/{env}")
    public Response policy(@PathParam("env") UUID env) throws Exception {
        environment(db.actor(selected),env);
        var row=latest(env);
        return reply(row.containsKey("packet")?JSON.readTree((String)row.get("packet")):Map.of());
    }

    private void record(UUID env,int version,UUID grant,ConfigPacket packet) throws Exception {
        record(env,version,grant,packet,packet.json());
    }

    void record(UUID env,int version,UUID grant,ConfigPacket packet,String evidence) throws Exception {
        current(Boolean.TRUE.equals(db.one("SELECT distribution_record(?,?,?::uuid,?,?::jsonb) AS ok",
                env,version,grant,packet.digest(),evidence).get("ok")));
    }

    @PUT @Path("distribution/{env}") @Consumes(APPLICATION_JSON)
    public Response updatePolicy(@PathParam("env") UUID env,byte[] input) throws Exception {
        var actor=db.actor(selected);
        var project=(UUID)db.one("SELECT project_id FROM project_environment WHERE id=?",env).get("project_id");
        writeLock(project,actor);
        environment(actor,env);
        var body=ConfigPacket.parse(input,512*1024);
        if (body.has("coverage")) input=JSON.writeValueAsBytes(body.path("payload"));
        var device=author(actor);
        var packet=ConfigPacket.verify(input,"distribution",4,device.signing());
        int version=Math.addExact((int)latest(env).get("version"),1);
        current(packet.context().equals(List.of(project.toString(),env.toString(),device.fingerprint(),Integer.toString(version))));
        record(env,version,null,packet);
        cover(project,actor,body.get("coverage"),false);
        if (body.has("coverage")) control.invalidate(project,actor.device());
        return reply(Map.of("version",version));
    }

    @GET @Path("{set}/continuations/{grant}")
    public Response continuation(@PathParam("set") UUID id,@PathParam("grant") UUID grant) throws Exception {
        var actor=db.actor(selected);
        var set=owned(id,actor);
        var row=db.one("""
                SELECT ((d.packet-'mandate'-'progress') ||
                    CASE WHEN d.packet->'progress' IS NOT NULL THEN jsonb_build_object('authority',g.packet->'authority')
                    ELSE '{}'::jsonb END)::text AS packet,g.invitation FROM distribution_event d
                JOIN config_grant g ON g.id=d.grant_id
                WHERE g.set_id=? AND g.id=? AND g.revoked_at IS NULL
                """,id,grant);
        access(set,(UUID)row.get("invitation"),actor,true);
        return reply(JSON.readTree((String)row.get("packet")));
    }

    private void continuation(SetInfo set,Access access,AdminDb.Actor actor,ConfigPacket view,
                              UUID grant,JsonNode raw,JsonNode mandate) throws Exception {
        var receipt=ConfigPacket.verify(JSON.writeValueAsBytes(raw),"continuation",13,access.key("owner"));
        var c=receipt.context();
        UUID env=(UUID)db.one("SELECT environment_id FROM project_invite WHERE id=?",access.invitation()).get("environment_id");
        allow(environment(actor,env).equals(set.project()));
        var policy=latest(env);
        current(c.subList(0,7).equals(view.context()) && c.get(7).equals(view.digest())
                && c.get(8).equals(set.digest()) && c.get(9).equals(policy.get("digest")));
        allow(Set.of("review","clear").contains(c.get(12)));
        if (mandate!=null) {
            allow("manual".equals(c.get(10)) && "agent".equals(c.get(11)) && "clear".equals(c.get(12)));
            var authorization=ConfigPacket.verify(JSON.writeValueAsBytes(mandate),"redistribution",13,access.key("owner"));
            var m=authorization.context();
            allow(m.subList(0,7).equals(view.context()) && m.get(7).equals(env.toString())
                    && m.get(11).equals(policy.get("digest")));
            db.one("""
                    SELECT id FROM agent_job j WHERE j.id=? AND j.set_id=? AND j.revision=? AND j.environment_id=?
                      AND j.packet->'context'->>13='redistribute' AND j.packet->'context'->>10=?
                      AND j.packet->'context'->>14=? AND j.packet->'context'->>4=?
                      AND job_allowed(j) AND j.expires_at>clock_timestamp() AND j.governance_proof IS NOT NULL
                    FOR SHARE OF j
                    """,AdminDb.id(m.get(8)),set.id(),set.revision(),env,m.get(9),m.get(10),m.get(12));
            var evidence=raw.deepCopy();
            ((com.fasterxml.jackson.databind.node.ObjectNode)evidence).set("mandate",mandate);
            insertGrant(set,access.invitation(),grant,view);
            record(env,(int)policy.get("version"),grant,receipt,evidence.toString());
            return;
        }
        allow(Set.of("follow","pinned").contains(c.get(11)));
        if (!"manual".equals(c.get(10))) {
            // Compare and swap the exact live grant. Never resurrect a revoked
            // or superseded grant, widen rights, skip a revision or unpin it.
            current("follow".equals(c.get(11)) && !db.rows("""
                    SELECT 1 FROM config_grant g JOIN distribution_event d ON d.grant_id=g.id
                    WHERE g.id=? AND g.set_id=? AND g.invitation=? AND g.revoked_at IS NULL
                      AND g.rights=? AND g.revision=? AND d.packet->'context'->>11='follow'
                    """,AdminDb.id(c.get(10)),set.id(),access.invitation(),view.context().get(5),set.revision()-1).isEmpty());
        } else {
            allow("clear".equals(c.get(12)));
        }
        insertGrant(set,access.invitation(),grant,view);
        record(env,(int)policy.get("version"),grant,receipt);
    }

    void insertGrant(SetInfo set,UUID invite,UUID grant,ConfigPacket view) throws Exception {
        retire(set.id(),invite);
        db.update("""
                INSERT INTO config_grant(id,set_id,revision,invitation,rights,packet)
                VALUES (?,?,?,?,?,?::jsonb) ON CONFLICT DO NOTHING
                """,grant,set.id(),set.revision(),invite,view.context().get(5),view.json());
    }

    @PUT @Path("{set}/grants/{invite}") @Consumes(APPLICATION_JSON)
    public Response share(@PathParam("set") UUID id,@PathParam("invite") UUID invite,byte[] input) throws Exception {
        var actor = db.actor(selected);
        var set = owned(id,actor);
        db.lockReview((UUID)db.one("SELECT environment_id FROM project_invite WHERE id=?",invite).get("environment_id"));
        var access = access(set,invite,actor,true);
        var request=ConfigPacket.parse(input,240000);
        boolean managed=request.has("receipt");
        if(managed && (request.size()!=(request.has("mandate")?3:2) || !request.has("view"))) throw new BadRequestException();
        var view = ConfigPacket.verify(managed?JSON.writeValueAsBytes(request.get("view")):input,"view",7,access.key("owner"));
        scope(view,set,access);
        var grant = AdminDb.id(view.context().get(6));
        if (managed) continuation(set,access,actor,view,grant,request.get("receipt"),request.get("mandate"));
        else insertGrant(set,invite,grant,view);
        db.event(actor,"config-share",grant);
        return reply(Map.of("grant",grant,"revision",set.revision(),"rights",view.context().get(5)));
    }

    // Discovery is scoped to the same active invitation and device as a read.
    // Do not return packets, titles, environment keys or the verification code.
    @GET @Path("received/{invite}")
    public Response received(@PathParam("invite") UUID invite) throws Exception {
        var actor = db.actor(selected);
        var context = invitations.context(invite, actor);
        allow(!context.holder() && context.state().equals("active"));
        return reply(db.rows("""
                SELECT g.id,g.set_id,g.revision,g.rights,g.revision<>s.head AS historical,
                    coalesce(d.packet->'context'->>12='review',false) AS pending,g.revision<>s.head AND
                    (d.packet->'context'->>11 IS DISTINCT FROM 'pinned') AS stale,
                    coalesce(d.packet->'context'->>11,'manual') AS mode
                FROM config_grant g JOIN config_set s ON s.id=g.set_id
                LEFT JOIN distribution_event d ON d.grant_id=g.id
                JOIN project_invite i ON i.id=g.invitation
                JOIN project_environment e ON e.id=i.environment_id
                WHERE g.invitation=? AND g.revoked_at IS NULL
                  AND e.project_id=s.project_id AND e.owner_device=s.holder
                ORDER BY g.set_id
                """,invite));
    }

    @GET @Path("{set}/grants")
    public Response grants(@PathParam("set") UUID id) throws Exception {
        var set = owned(id,db.actor(selected));
        return reply(db.rows("""
                SELECT g.id,g.invitation,g.rights,g.revision,i.environment_id,g.revision<>? AS stale,
                    coalesce(d.packet->'context'->>11,'manual') AS mode,
                    coalesce(d.packet->'context'->>12='review',false) AS pending,
                    d.packet->'mandate'->'context'->>8 AS binding,
                    (d.packet->'mandate' IS NOT NULL AND d.version<>(SELECT max(v.version) FROM distribution_event v
                        WHERE v.environment_id=i.environment_id AND v.grant_id IS NULL)) AS policy_changed,
                    (i.state='active' AND i.expires_at>clock_timestamp() AND invite_allowed(i)) AS active
                FROM config_grant g JOIN project_invite i ON i.id=g.invitation
                LEFT JOIN distribution_event d ON d.grant_id=g.id
                WHERE g.set_id=? AND g.revoked_at IS NULL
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
                SELECT g.id,g.rights,g.revision,g.packet::text AS view,
                    d.packet->'context'->>11 AS mode,d.packet->'context'->>12 AS review
                FROM config_grant g LEFT JOIN distribution_event d ON d.grant_id=g.id
                WHERE g.set_id=? AND g.invitation=? AND g.revoked_at IS NULL
                """,set.id(),invite);
        current((int)row.get("revision")==set.revision() ||
                ("read".equals(permission) && "pinned".equals(row.get("mode"))));
        current(!"export".equals(permission) || !"review".equals(row.get("review")));
        var rights = ConfigPacket.rights((String)row.get("rights"));
        allow(permission.equals("read") ? rights.stream().anyMatch(r->r.endsWith(".read")||r.equals("secret.name"))
                : rights.contains(permission));
        return row;
    }

    // Authenticate both current projections under the same relationship and
    // set lock. The server sees neither their names nor comparison results.
    @GET @Path("{set}/compare/{left}/{right}")
    public Response compare(@PathParam("set") UUID id,@PathParam("left") UUID left,
                            @PathParam("right") UUID right) throws Exception {
        var actor=db.actor(selected);
        var set=lock(id);
        allow(!left.equals(right));
        var views=JSON.createArrayNode();
        for (var invite:List.of(left,right)) {
            access(set,invite,actor,false);
            var row=live(set,invite,"read");
            current((int)row.get("revision")==set.revision() && !"review".equals(row.get("review")));
            views.add(JSON.readTree((String)row.get("view")));
        }
        db.event(actor,"config-read",id);
        return reply(views);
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
        current(!"review".equals(grant.get("review")));
        current(grant.get("id").toString().equals(c.get(6)) && grant.get("rights").equals(c.get(5)));
        var proposal=AdminDb.id(c.get(8));
        db.update("INSERT INTO config_proposal(id,grant_id,kind,packet) VALUES (?,?,?,?::jsonb) ON CONFLICT DO NOTHING",
                proposal,grant.get("id"),c.get(7),packet.json());
        db.event(actor,"config-propose",proposal);
        return reply(Map.of("proposal",proposal,"status","pending"));
    }

    // The set lock serializes owner decisions. Only the original change can
    // proceed to publication while a review is outstanding.
    private void requireUnsubmitted(UUID proposal) throws SQLException {
        current(db.rows("SELECT id FROM config_change WHERE proposal=? AND state='pending'",proposal).isEmpty());
    }

    // Status only. A writer may have no read permission, even on their own
    // replacement. Do not return packets, reviewer identities or notes.
    @GET @Path("sent/{invite}")
    public Response sent(@PathParam("invite") UUID invite) throws Exception {
        var ctx=invitations.context(invite,db.actor(selected));
        allow(!ctx.holder() && "active".equals(ctx.state()));
        return reply(db.rows("""
                SELECT p.id,p.kind,p.created_at::text AS created,g.set_id,g.revision,
                    CASE WHEN p.state<>'pending' THEN p.state
                         WHEN g.revoked_at IS NOT NULL OR g.revision<>s.head THEN 'stale'
                         WHEN review.state='pending' THEN 'review'
                         ELSE 'pending' END AS status,
                    review.state AS review_state,
                    (review.rule->>'approvals')::int AS required,
                    (review.rule->>'internal')::int AS internal_required,
                    votes.approved,votes.internal_approved,
                    published.revision AS published_revision,
                    floor(extract(epoch FROM published.created_at))::bigint AS published
                FROM config_proposal p JOIN config_grant g ON g.id=p.grant_id
                JOIN config_set s ON s.id=g.set_id JOIN project_invite i ON i.id=g.invitation
                JOIN project_environment e ON e.id=i.environment_id
                JOIN project pr ON pr.id=s.project_id
                LEFT JOIN LATERAL (
                    SELECT c.id,c.state,c.requirements->i.environment_id::text AS rule
                    FROM config_change c WHERE c.proposal=p.id AND c.target=s.id AND c.project_id=s.project_id
                    ORDER BY (c.state='published') DESC,(c.state='pending') DESC,c.created_at DESC,c.id LIMIT 1
                ) review ON true
                LEFT JOIN LATERAL (
                    SELECT count(*)::int AS approved,
                        count(*) FILTER (WHERE reviewer.organization_id=pr.organization_id)::int AS internal_approved
                    FROM change_vote v JOIN project_invite reviewer ON reviewer.id=v.invitation
                    WHERE v.change_id=review.id AND v.environment_id=i.environment_id AND v.decision='approve'
                ) votes ON true
                LEFT JOIN config_revision published ON p.state='applied' AND published.set_id=s.id
                    AND published.revision=g.revision+1
                    AND split_part(published.packet->'context'->>5,':',1)=p.id::text
                WHERE g.invitation=? AND e.project_id=s.project_id AND e.owner_device=s.holder
                ORDER BY p.created_at DESC,p.id LIMIT 100
                """,invite));
    }

    @GET @Path("{set}/proposals")
    public Response pending(@PathParam("set") UUID id) throws Exception {
        var set=owned(id,db.actor(selected));
        return reply(db.rows("""
                SELECT p.id,p.kind,p.grant_id,p.created_at::text AS created,g.invitation,g.revision,i.environment_id,
                    g.revision<>? OR g.revoked_at IS NOT NULL OR i.state<>'active'
                        OR i.expires_at<=clock_timestamp() OR NOT invite_allowed(i) AS stale,
                    (SELECT c.id FROM config_change c WHERE c.proposal=p.id AND c.state='pending'
                        ORDER BY c.created_at DESC LIMIT 1) AS change_id
                FROM config_proposal p JOIN config_grant g ON g.id=p.grant_id
                JOIN project_invite i ON i.id=g.invitation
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
        return commit(id,pid,input,null,null);
    }

    @DELETE @Path("{set}/proposals/{proposal}")
    public void reject(@PathParam("set") UUID id,@PathParam("proposal") UUID pid) throws Exception {
        var actor=db.actor(selected);
        owned(id,actor);
        requireUnsubmitted(pid);
        db.update("""
                UPDATE config_proposal p SET state='rejected' FROM config_grant g
                WHERE p.grant_id=g.id AND g.set_id=? AND p.id=? AND p.state='pending'
                """,id,pid);
        db.event(actor,"config-reject",pid);
    }
}
