package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;
import java.time.Instant;
import java.util.*;

import static io.envarin.server.WorkloadTrust.JSON;
import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

/** An owner authorizes exact per-device transitions before unattended rollout. */
@Path("/v1/fleet/sets/{set}/environments/{env}")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn = Exception.class)
public class FleetResource {
    @Inject AdminDb db;
    @Inject ConfigResource sets;
    @Inject WorkloadTrust trust;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;
    @PathParam("set") UUID set;
    @PathParam("env") UUID env;
    private static final String VERSION = "envarin.poc/config-v1";

    private record Owner(UUID project, String pin, JsonNode key) {}

    private Owner owner() throws Exception {
        var actor = db.actor(selected);
        var project = sets.owned(set,actor).project();
        trust.owner(actor,project,env);
        var row = db.one("SELECT fingerprint,evidence::text AS contact FROM member_device WHERE id=?",actor.device());
        return new Owner(project,(String)row.get("fingerprint"),JSON.readTree((String)row.get("contact")).get("signing"));
    }

    private static Response reply(Object data) {
        return Response.ok(data).header("Cache-Control","no-store").build();
    }

    private static void require(boolean valid) {
        if (!valid) throw new BadRequestException();
    }

    private static void current(boolean ok) {
        if (!ok) throw new ClientErrorException(409);
    }

    private static void verify(JsonNode key, String domain, JsonNode doc) throws Exception {
        var f = doc.path("fields");
        require(f.isArray() && f.size()>=6 && f.size()<=45);
        for (var item:f) require(item.isTextual() && !item.asText().isEmpty() && item.asText().length()<=1024);
        try {
            MemberProof.verify(key,doc.path("proof"),JSON.writeValueAsBytes(List.of(VERSION,domain,f)));
        } catch (IllegalArgumentException ex) {
            throw new ForbiddenException();
        }
    }

    private JsonNode definition(UUID id,String action) throws Exception {
        var row=db.one("""
                SELECT (evidence-'actor')::text AS doc FROM fleet_event
                WHERE id=? AND environment_id=? AND action=?
                """,id,env,action);
        return JSON.readTree((String)row.get("doc"));
    }

    private JsonNode device(String target) throws Exception {
        var rows=db.rows("""
            SELECT jsonb_build_object('current',c.evidence->'fields','original',
                jsonb_build_object('fields',o.evidence->'fields','proof',o.evidence->'proof'))::text AS data
            FROM trust_current c JOIN workload_trust o ON c.environment_id=o.environment_id
                AND c.target_id=o.target_id AND c.evidence->'fields'->>7=o.evidence->'fields'->>7
                AND o.state='active' AND o.evidence->>'reason' IS NULL
            WHERE c.environment_id=? AND c.target_id=? AND c.state='active'
                AND (c.deadline IS NULL OR c.deadline>clock_timestamp())
                AND jsonb_array_length(c.evidence->'fields')=15 AND c.evidence->'fields'->>14<>'-'
            """,env,AdminDb.id(target));
        current(rows.size()==1);
        return JSON.readTree((String)rows.getFirst().get("data"));
    }

    @GET @Path("prepare/{group}/{baseline}")
    public Response prepare(@PathParam("group") UUID group,@PathParam("baseline") UUID baseline) throws Exception {
        owner();
        var g=definition(group,"group");
        var devices=JSON.createArrayNode();
        var f=g.get("fields");
        for (int i=5;i<f.size();i++) devices.add(device(f.get(i).asText()));
        return reply(Map.of("group",g,"baseline",definition(baseline,"baseline"),"devices",devices));
    }

    private Map<String,Object> pending(UUID plan,Owner owner) throws java.sql.SQLException {
        return db.one("""
            SELECT p.evidence::text AS doc,r.head,r.released,d.evidence->>'encryption' AS encryption
            FROM fleet_current r JOIN fleet_event p ON p.id=r.rollout
            JOIN project_environment e ON e.id=r.environment_id JOIN member_device d ON d.id=e.owner_device
            WHERE r.environment_id=? AND r.rollout=? AND r.signer=? AND d.fingerprint=r.signer
              AND r.action IN ('rollout','wave','resume') AND r.released<r.total
              AND p.evidence->'governance' IS NOT NULL
            """,env,plan,owner.pin());
    }

    @GET @Path("rollouts/{plan}/governance")
    public Response request(@PathParam("plan") UUID plan) throws Exception {
        var owner=owner();
        var row=pending(plan,owner);
        var doc=JSON.readTree((String)row.get("doc"));
        var stages=JSON.createArrayNode();
        for (var stage:doc.get("stages")) stages.add(stage.get("fields"));
        return reply(Map.of("plan",doc.get("fields"),"proof",doc.get("proof"),"stages",stages,
            "owner",Map.of("signing",owner.key(),"encryption",row.get("encryption")),
            "head",row.get("head"),"released",row.get("released")));
    }

    @POST @Path("rollouts/{plan}/governance") @Consumes(APPLICATION_JSON)
    public Response authorize(@PathParam("plan") UUID plan,byte[] raw) throws Exception {
        var row=pending(plan,owner());
        var permit=ConfigPacket.parse(raw,65536);
        var doc=JSON.readTree((String)row.get("doc"));
        var head=(UUID)row.get("head");
        current(head.toString().equals(permit.path("report").path(3).asText()));
        int through;
        try {
            through=WavePermit.verify(doc,permit,head,(int)row.get("released"),Instant.now().getEpochSecond());
        } catch (IllegalArgumentException | java.security.GeneralSecurityException ex) {
            throw new ForbiddenException();
        }
        int result=(int)db.one("SELECT fleet_step(?,?,?::jsonb) AS result",plan,head,permit.toString()).get("result");
        // Preserve automatic pauses even if the fleet failed its live check during handoff.
        if (result!=2) return Response.status(409).build();
        return reply(Map.of("id",plan,"released",through));
    }

    @GET @Path("rollouts/{plan}/stages/{target}")
    public Response stage(@PathParam("plan") UUID plan,@PathParam("target") UUID target) throws Exception {
        owner();
        var row=db.one("""
            SELECT m.stage::text AS packet FROM fleet_members m JOIN fleet_current r USING(rollout)
            WHERE m.environment_id=? AND m.rollout=? AND m.target_id=? AND m.status='staged'
                AND r.action IN ('wave','resume')
            """,env,plan,target);
        return reply(JSON.readTree((String)row.get("packet")));
    }

    @GET
    public Response health() throws Exception {
        owner();
        var devices=db.rows("""
            SELECT c.target_id,c.id AS policy,c.kind,c.evidence->'fields'->>5 AS client,c.state,
                c.evidence->>'reason' AS reason,c.deadline::text AS deadline,s.observed_at::text AS last_verified,
                CASE WHEN c.state='suspended' THEN 'suspended' WHEN c.deadline<=clock_timestamp() THEN 'overdue'
                     WHEN c.evidence->>'reason'='stage' THEN 'staged'
                     WHEN s.observed_at IS NULL THEN 'unobserved' ELSE 'verified' END AS health
            FROM trust_current c LEFT JOIN trust_seen s ON s.policy=c.id
            WHERE c.environment_id=? ORDER BY c.target_id
            """,env);
        var counts=new TreeMap<String,Integer>();
        devices.forEach(d->counts.merge((String)d.get("health"),1,Integer::sum));
        var catalog=JSON.createArrayNode();
        for (var row:db.rows("""
                SELECT (evidence->'fields')::text AS data FROM fleet_event WHERE environment_id=?
                AND action IN ('baseline','group') ORDER BY ordinal DESC
                """,env)) {
            var f=JSON.readTree((String)row.get("data"));
            var item=catalog.addObject().put("id",f.get(2).asText()).put("type",f.get(3).asText()).put("name",f.get(4).asText());
            if ("group".equals(f.get(3).asText())) {
                var members=item.putArray("targets");
                for (int i=5;i<f.size();i++) members.add(f.get(i));
            } else item.put("pcrs",f.get(5).asText()).put("from",f.get(6).asText()).put("to",f.get(7).asText());
        }
        var rollouts=db.rows("""
            SELECT rollout,head,action,reason,changed::text,policy->>4 AS group_id,policy->>5 AS baseline_id,
                released,total,jsonb_array_length(policy)=13+total AS governed,policy->>6 AS canaries,policy->>7 AS batch,policy->>8 AS soak,
                policy->>9 AS timeout,policy->>10 AS starts,policy->>11 AS retires
            FROM fleet_current WHERE environment_id=? ORDER BY ordinal DESC
            """,env);
        var members=db.rows("""
            SELECT m.rollout,m.position,m.target_id,m.stage->'fields'->>3 AS stage_id,m.status,
                m.position<=(r.policy->>6)::int AS canary,m.since::text,m.observed_at::text AS last_verified
            FROM fleet_members m JOIN fleet_current r USING(rollout)
            WHERE m.environment_id=? AND r.action NOT IN ('cancel','complete') ORDER BY m.rollout,m.position
            """,env);
        return reply(Map.of("environment",env,"counts",counts,"devices",devices,
            "catalog",catalog,"rollouts",rollouts,"members",members));
    }

    static void validateWindow(JsonNode f,int count,long now) {
        for (int i=6;i<10;i++) require(f.get(i).asText().matches("0|[1-9][0-9]{0,5}"));
        for (int i=10;i<12;i++) require(f.get(i).asText().matches("[1-9][0-9]{9}"));
        int canary=f.get(6).asInt(),batch=f.get(7).asInt(),soak=f.get(8).asInt(),timeout=f.get(9).asInt();
        long start=f.get(10).asLong(),end=f.get(11).asLong();
        require(canary>=1 && canary<=count && batch>=1 && batch<=32 && timeout>=10
            && timeout<=604800 && soak<timeout && start<=now+30*86400 && start<end && end-start<=604800
            && end>Math.max(start,now)+soak);
    }

    private void rollout(Owner owner,JsonNode doc) throws Exception {
        var f=doc.get("fields");
        var stages=doc.path("stages");
        require(stages.isArray() && stages.size()>=1 && stages.size()<=32 && f.size()==12+stages.size()+(doc.has("governance")?1:0));
        if (doc.has("governance")) {
            try { WavePermit.policy(doc.get("governance"),f,owner.pin()); }
            catch (IllegalArgumentException | java.security.GeneralSecurityException ex) { throw new BadRequestException(); }
        }
        var group=definition(AdminDb.id(f.get(4).asText()),"group").get("fields");
        var baseline=definition(AdminDb.id(f.get(5).asText()),"baseline").get("fields");
        require(group.size()==stages.size()+5);
        validateWindow(f,stages.size(),Instant.now().getEpochSecond());
        var ids=new HashSet<UUID>();
        for (int i=0;i<stages.size();i++) {
            var stage=stages.get(i);
            require(stage.isObject() && stage.size()==2);
            verify(owner.key(),"workload-trust",stage);
            var s=stage.get("fields");
            String target=group.get(i+5).asText();
            require(s.size()==18 && ids.add(AdminDb.id(s.get(3).asText()))
                && MemberProof.digest(JSON.writeValueAsBytes(s)).equals(f.get(12+i).asText())
                && s.get(9).equals(baseline.get(5)) && s.get(10).equals(baseline.get(6))
                && s.get(15).equals(baseline.get(7)) && s.get(16).equals(f.get(10)) && s.get(17).equals(f.get(11)));
            var live=device(target).get("current");
            for (int j=0;j<15;j++) if (j!=3) current(s.get(j).equals(live.get(j==4?3:j)));
            current(db.rows("""
                SELECT 1 FROM fleet_members m JOIN fleet_current r USING(rollout)
                WHERE m.environment_id=? AND m.target_id=? AND r.action NOT IN ('complete','cancel')
                UNION ALL SELECT 1 FROM workload_trust WHERE environment_id=? AND target_id=?
                   AND evidence->'fields'->>7=? AND evidence->'fields'->>10=? LIMIT 1
                """,env,AdminDb.id(target),env,AdminDb.id(target),s.get(7).asText(),s.get(15).asText()).isEmpty());
        }
    }

    @POST @Consumes(APPLICATION_JSON)
    public Response submit(byte[] raw) throws Exception {
        var owner=owner();
        var doc=ConfigPacket.parse(raw,400000);
        verify(owner.key(),"fleet-v1",doc);
        var f=doc.get("fields");
        var action=f.get(3).asText();
        require(doc.isObject() && doc.size()==(action.equals("rollout")?(doc.has("governance")?4:3):2)
                && owner.project().toString().equals(f.get(0).asText()) && env.toString().equals(f.get(1).asText()));
        UUID id=AdminDb.id(f.get(2).asText()),plan=null;
        int released=0;
        switch (action) {
            case "group","baseline" -> {
                require(f.get(4).asText().matches("[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}"));
                if (action.equals("group")) {
                    require(f.size()<=37);
                    var unique=new HashSet<UUID>();
                    for (int i=5;i<f.size();i++) {
                        var target=AdminDb.id(f.get(i).asText());
                        require(unique.add(target));
                        db.one("SELECT id FROM trust_current WHERE environment_id=? AND target_id=?",env,target);
                    }
                } else {
                    require(f.size()==8 && f.get(6).asText().matches("[0-9a-f]{64}")
                        && f.get(7).asText().matches("[0-9a-f]{64}") && !f.get(6).equals(f.get(7)));
                    try { require(TpmQuote.selection(f.get(5).asText())<65536); }
                    catch (IllegalArgumentException ex) { throw new BadRequestException(); }
                }
            }
            case "rollout" -> {
                rollout(owner,doc);
                plan=id;
            }
            case "pause","resume","cancel" -> {
                require(f.size()==6);
                plan=AdminDb.id(f.get(4).asText());
                var rows=db.rows("""
                    SELECT action,released,to_timestamp((policy->>11)::bigint)>clock_timestamp() AS open
                    FROM fleet_current WHERE rollout=? AND environment_id=? AND head=? AND action NOT IN ('cancel','complete')
                    """,plan,env,AdminDb.id(f.get(5).asText()));
                current(rows.size()==1);
                var r=rows.getFirst();
                released=(int)r.get("released");
                if (!action.equals("cancel")) current(action.equals("resume")==r.get("action").equals("pause"));
                if (action.equals("resume")) current(Boolean.TRUE.equals(r.get("open")) && db.rows("""
                    SELECT 1 FROM fleet_members WHERE rollout=? AND status IN ('unhealthy','replaced')
                    """,plan).isEmpty());
            }
            default -> throw new BadRequestException();
        }
        ((ObjectNode)doc).put("actor",owner.pin());
        current(Boolean.TRUE.equals(db.one("SELECT fleet_record(?,?,?,?,?,?,?::jsonb) AS ok",
            env,id,plan,action,released,"owner",doc.toString()).get("ok")));
        return reply(Map.of("id",id));
    }
}
