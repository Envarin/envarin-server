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

import java.time.Instant;
import java.util.*;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

/** Customer-operated validation, CI renewal and provider rotation. A service login cannot select the owner,
 * change the pipeline recipient or authorize a different configuration. */
@Path("/v1/agents/sets/{set}")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn = Exception.class)
public class AgentResource {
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

    private static long epoch(String value) {
        if (!value.matches("[0-9]{10}")) throw new BadRequestException();
        return Long.parseLong(value);
    }

    record Job(ConfigPacket packet, String agent, String machine) {
        void publish(AdminDb db, String issuer, String proof) throws Exception {
            var c = packet.context();
            db.update("""
                    INSERT INTO agent_job(id,set_id,revision,environment_id,issuer,client_id,subject,agent,machine,packet,receipt,expires_at,governance_proof)
                    VALUES (?,?,?,?,?,?,?,?::jsonb,?::jsonb,?::jsonb,?,to_timestamp(?),?::jsonb)
                    """, AdminDb.id(c.get(8)),AdminDb.id(c.get(1)),Integer.parseInt(c.get(2)),AdminDb.id(c.get(3)),
                    issuer,c.get(11),AdminDb.id(c.get(12)),agent,machine,packet.json(),packet.digest(),epoch(c.get(14)),proof);
        }
    }

    // Called while the owner holds all graph locks. Include each input digest
    // under a disjoint key in the signed batch and the reviewer commitment.
    static List<Job> verify(AdminDb db, UUID project, UUID device, String owner, JsonNode key, JsonNode jobs,
                            Map<String,Integer> versions, Map<String,String> digests) throws Exception {
        var checked = new ArrayList<Job>();
        if (jobs == null) return checked;
        if (!jobs.isObject() || jobs.isEmpty()) throw new BadRequestException();
        for (var item : jobs.properties()) {
            var data = item.getValue();
            if (!data.isObject() || data.size()!=3 || !data.has("machine")) throw new BadRequestException();
            var agent = data.path("agent");
            var machine = data.path("machine");
            var input = ConfigPacket.verify(JSON.writeValueAsBytes(data.path("packet")), "agent-input", 15, key);
            var c = input.context();
            allow(project.toString().equals(c.get(0)) && versions.containsKey(c.get(1))
                    && versions.get(c.get(1)).toString().equals(c.get(2)) && owner.equals(c.get(4))
                    && item.getKey().equals(c.get(8)) && c.get(9).equals(digests.get(c.get(1)))
                    && MemberProof.contactPin(agent).equals(c.get(10)) && !owner.equals(c.get(10))
                    && c.get(11).matches("[a-zA-Z0-9._-]{1,100}") && !MemberAccess.interactiveClient(c.get(11)));
            AdminDb.id(item.getKey());
            AdminDb.id(c.get(12));
            long now = Instant.now().getEpochSecond();
            allow(epoch(c.get(14))>now && epoch(c.get(14))<=now+31*86400);
            db.one("SELECT id FROM project_environment WHERE id=? AND project_id=? AND owner_device=?",
                    AdminDb.id(c.get(3)),project,device);
            if (machine.isNull()) {
                allow(Set.of("validate","rotate","redistribute").contains(c.get(13)) && c.subList(5,8).equals(List.of("-","-","-")));
            } else {
                allow(c.get(13).equals("refresh") && MemberProof.contactPin(machine).equals(c.get(5))
                        && !c.get(5).equals(c.get(10)) && !c.get(5).equals(owner)
                        && c.get(6).matches("[a-zA-Z0-9._-]{1,100}") && !MemberAccess.interactiveClient(c.get(6))
                        && !c.get(6).equals(c.get(11)) && !c.get(7).equals(c.get(12)));
                AdminDb.id(c.get(7));
            }
            digests.put("agent/" + item.getKey(),input.digest());
            checked.add(new Job(input,agent.toString(),machine.isNull()?null:machine.toString()));
        }
        return checked;
    }

    @Inject WorkloadTrust trust;
    @HeaderParam("X-Envarin-Ticket") String ticket;
    @jakarta.ws.rs.core.Context jakarta.ws.rs.core.UriInfo uri;
    @jakarta.ws.rs.core.Context jakarta.ws.rs.core.Request method;

    private Map<String,Object> identity(UUID id, Map<String,Object> row) {
        return trust.machine("agent",(UUID)row.get("environment_id"),(String)row.get("agent"),(String)row.get("receipt"));
    }

    private Map<String,Object> live(UUID id) throws Exception {
        var row = grant(id);
        trust.check(id,identity(id, row),
                method.getMethod()+" "+uri.getRequestUri().getRawPath(),ticket);
        return row;
    }

    @POST @Path("{id}/attest/start") @Consumes(APPLICATION_JSON)
    public Response start(@PathParam("id") UUID id, byte[] raw) throws Exception {
        var row = grant(id);
        var operation = ConfigPacket.parse(raw,512).path("operation").asText("");
        return reply(trust.begin(id,identity(id, row),operation));
    }

    @POST @Path("{id}/attest") @Consumes(APPLICATION_JSON)
    public Response finish(@PathParam("id") UUID id, byte[] raw) throws Exception {
        var row = grant(id);
        return trust.finish(id,identity(id, row),raw);
    }

    private Map<String,Object> grant(UUID id) throws Exception {
        allow(token.getClaim("scope") instanceof String scope
                && Arrays.asList(scope.split(" ")).contains("envarin.agent"));
        return db.one("""
                SELECT j.environment_id,j.governance_proof::text,j.agent::text,j.machine::text,j.packet::text,j.receipt,j.result::text,j.expires_at,
                    j.checked_at IS NULL OR j.checked_at<=clock_timestamp()-interval '6 days' AS due,
                    d.evidence::text AS public
                FROM agent_job j JOIN config_set s ON s.id=j.set_id AND s.head=j.revision
                JOIN project p ON p.id=s.project_id JOIN organization o ON o.id=p.organization_id
                JOIN organization_owner a ON a.organization_id=o.id
                JOIN membership m ON m.id=a.membership_id
                JOIN member_device d ON d.id=s.holder AND d.membership_id=m.id
                WHERE job_allowed(j) AND j.governance_proof IS NOT NULL AND j.id=? AND s.id=? AND j.issuer=? AND j.subject::text=? AND j.client_id=?
                  AND j.expires_at>clock_timestamp() AND m.suspended_at IS NULL AND m.expires_at>clock_timestamp()
                  AND d.revoked_at IS NULL AND p.archived_at IS NULL AND o.suspended_at IS NULL
                FOR SHARE OF s,p,m,o,d FOR UPDATE OF j
                """,id,setId,token.getIssuer(),token.getSubject(),(String)token.getClaim("azp"));
    }

    private JsonNode job(Map<String,Object> row, Object owner) throws Exception {
        var key = JSON.readTree((String)owner);
        var job = JSON.createObjectNode();
        job.set("owner", JSON.valueToTree(Map.of("signing",key.get("signing"),"encryption",key.get("encryption"))));
        for (var field : List.of("agent","machine","packet"))
            job.set(field,JSON.readTree(Objects.toString(row.get(field),"null")));
        return job;
    }

    // The Agent uses its assignment UUID as a journal slot. It can never
    // choose another slot, sign an owner edit or post a validation result.
    private JsonNode rotationHead(UUID id, Map<String,Object> row) throws Exception {
        var input = JSON.readTree((String)row.get("packet")).path("context");
        allow("rotate".equals(input.path(13).textValue()));
        var rows = db.rows("""
                SELECT packet::text,receipt FROM secret_rotation
                WHERE environment_id=? AND set_id=? AND binding=? ORDER BY ordinal DESC LIMIT 1
                """,AdminDb.id(input.get(3).textValue()),setId,id);
        var head = JSON.createObjectNode();
        if (!rows.isEmpty()) {
            head.put("receipt",(String)rows.getFirst().get("receipt"));
            head.set("packet",JSON.readTree((String)rows.getFirst().get("packet")));
        }
        return head;
    }

    @GET @Path("{id}/rotation")
    public Response rotation(@PathParam("id") UUID id) throws Exception {
        var row = live(id);
        var result=JSON.createObjectNode();
        result.put("input",(String)row.get("receipt"));
        result.set("head",rotationHead(id,row));
        var pending=db.rows("""
                SELECT x.request::text FROM rotation_exchange x JOIN agent_job j
                  ON j.id=x.binding AND j.set_id=x.set_id AND j.revision=x.revision
                WHERE x.set_id=? AND x.binding=? AND j.receipt=? AND x.request IS NOT NULL
                  AND (x.request->'context'->>8)::bigint >= extract(epoch FROM clock_timestamp())-300
                """,setId,id,row.get("receipt"));
        if (!pending.isEmpty()) result.set("request",JSON.readTree((String)pending.getFirst().get("request")));
        return reply(result);
    }

    private ConfigPacket exchange(UUID id, Map<String,Object> row, byte[] raw, boolean owner) throws Exception {
        var input=JSON.readTree((String)row.get("packet")).path("context");
        var key=JSON.readTree((String)row.get(owner ? "public" : "agent")).get("signing");
        var packet=ConfigPacket.verify(raw,owner ? "rotation-request" : "rotation-report",10,key);
        var c=packet.context();
        allow(c.subList(0,7).equals(List.of(input.get(0).asText(),setId.toString(),input.get(2).asText(),
                row.get("environment_id").toString(),id.toString(),row.get("receipt"),input.get(9).asText())));
        if (owner || !c.get(9).equals("-")) AdminDb.id(c.get(9));
        long issued=epoch(c.get(8)), now=Instant.now().getEpochSecond();
        if (issued>now+60 || issued<now-120 ||
                !c.get(7).equals(rotationHead(id,row).path("receipt").asText("initial")))
            throw new ClientErrorException(409);
        return packet;
    }

    @POST @Path("{id}/rotation/request") @Consumes(APPLICATION_JSON)
    public Response requestRotation(@PathParam("id") UUID id,byte[] raw) throws Exception {
        var set=sets.owned(setId,db.actor(selected));
        var row=db.one("""
                SELECT j.packet::text,j.environment_id,j.receipt,d.evidence::text AS public
                FROM agent_job j JOIN member_device d ON d.id=?
                WHERE j.id=? AND j.set_id=? AND j.revision=? AND job_allowed(j)
                  AND j.governance_proof IS NOT NULL AND j.expires_at>clock_timestamp() FOR UPDATE OF j
                """,set.holder(),id,setId,set.revision());
        var packet=exchange(id,row,raw,true);
        db.update("""
                UPDATE rotation_exchange SET request=?::jsonb
                WHERE set_id=? AND binding=? AND revision=? AND report->'context'->>7=?
                  AND issued >= extract(epoch FROM clock_timestamp())-300
                  AND (request IS NULL OR (request->'context'->>8)::bigint < extract(epoch FROM clock_timestamp())-300)
                """,packet.json(),setId,id,set.revision(),packet.context().get(7));
        return reply(Map.of("receipt",packet.digest()));
    }

    @POST @Path("{id}/rotation/report") @Consumes(APPLICATION_JSON)
    public Response rotationReport(@PathParam("id") UUID id,byte[] raw) throws Exception {
        var packet=exchange(id,live(id),raw,false);
        var c=packet.context();
        db.update("""
                INSERT INTO rotation_exchange AS x(set_id,binding,revision,issued,report) VALUES (?,?,?,?,?::jsonb)
                ON CONFLICT(set_id,binding) DO UPDATE SET revision=excluded.revision,issued=excluded.issued,
                    report=excluded.report,request=CASE WHEN x.revision=excluded.revision
                      AND x.request->'context'->>9<>? AND x.request->'context'->>7=? THEN x.request END
                WHERE x.revision<excluded.revision OR (x.revision=excluded.revision AND x.issued<=excluded.issued)
                """,setId,id,Integer.parseInt(c.get(2)),epoch(c.get(8)),packet.json(),c.get(9),c.get(7));
        return reply(Map.of("receipt",packet.digest()));
    }

    static boolean rotationStep(String from, String to, boolean sameCycle) {
        return switch (from) {
            case "initial" -> to.equals("scheduled") && !sameCycle;
            case "scheduled", "verified" -> sameCycle ? to.equals(from) : to.equals("preparing");
            case "preparing" -> sameCycle && Set.of("preparing","deploying").contains(to);
            case "deploying" -> sameCycle && Set.of("deploying","retiring").contains(to);
            case "retiring" -> sameCycle && Set.of("retiring","verified").contains(to);
            default -> false;
        };
    }

    @POST @Path("{id}/rotation") @Consumes(APPLICATION_JSON)
    public Response checkpoint(@PathParam("id") UUID id, byte[] raw) throws Exception {
        var row = live(id);
        var head = rotationHead(id,row);
        var input = JSON.readTree((String)row.get("packet")).path("context");
        var key = JSON.readTree((String)row.get("agent")).get("signing");
        var packet = ConfigPacket.verify(raw,"agent-rotation",10,key);
        var c = packet.context();
        allow(c.subList(0,5).equals(List.of(input.get(0).textValue(),setId.toString(),
                input.get(3).textValue(),input.get(10).textValue(),id.toString()))
                && c.get(9).equals(row.get("receipt")));
        AdminDb.id(c.get(8));
        if (!c.get(5).matches("[1-9][0-9]{0,9}")) throw new BadRequestException();
        var last = head.path("packet").path("context");
        if (!rotationStep(last.path(7).asText("initial"),c.get(7),c.get(8).equals(last.path(8).asText()))
                || !Boolean.TRUE.equals(db.one("SELECT rotation_append(?::jsonb,?) AS ok",
                        packet.json(),packet.digest()).get("ok"))) throw new ClientErrorException(409);
        return reply(Map.of("receipt",packet.digest()));
    }

    @Inject GrantRedistribution redistribution;

    @GET @Path("{id}/redistribution")
    public Response queue(@PathParam("id") UUID id) throws Exception {
        return reply(redistribution.queue(live(id)));
    }

    @GET @Path("{id}/redistribution/{parent}")
    public Response delivery(@PathParam("id") UUID id,@PathParam("parent") UUID parent) throws Exception {
        return reply(redistribution.task(live(id),parent));
    }

    @POST @Path("{id}/redistribution/{parent}") @Consumes(APPLICATION_JSON)
    public Response redistribute(@PathParam("id") UUID id,@PathParam("parent") UUID parent,byte[] raw) throws Exception {
        var set=sets.lock(setId);
        return reply(redistribution.deliver(set,live(id),parent,raw));
    }

    @GET @Path("{id}/history/{revision}")
    public Response history(@PathParam("id") UUID id, @PathParam("revision") int revision) throws Exception {
        var current = live(id);
        var old = db.one("""
                SELECT j.agent::text,j.machine::text,j.packet::text,j.governance_proof::text
                FROM agent_job j JOIN agent_job active ON active.receipt=?
                WHERE job_allowed(j) AND j.id=active.id AND j.set_id=active.set_id AND j.revision=? AND j.revision<active.revision
                  AND j.issuer=active.issuer AND j.subject=active.subject AND j.client_id=active.client_id
                  AND j.agent=active.agent AND j.environment_id=active.environment_id
                  AND j.governance_proof IS NOT NULL AND j.expires_at>clock_timestamp()
                """,current.get("receipt"),revision);
        return reply(Map.of("job",job(old,current.get("public")),
                "authorization",JSON.readTree((String)old.get("governance_proof"))));
    }

    @GET @Path("{id}")
    public Response work(@PathParam("id") UUID id) throws Exception {
        var row = live(id);
        var job = job(row,row.get("public"));
        var pending = db.rows("""
                SELECT b.candidate::text FROM schema_submission b JOIN schema_pipeline g ON g.id=b.pipeline_id
                WHERE g.authority=? AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp()
                  AND b.candidate IS NOT NULL AND b.preview IS NULL
                ORDER BY b.received_at,b.id LIMIT 1
                """,row.get("receipt"));
        return reply(Map.of("job",job,"authorization",JSON.readTree((String)row.get("governance_proof")),
                "previous",JSON.readTree(Objects.toString(row.get("result"),"null")),
                "candidate",JSON.readTree(pending.isEmpty()?"null":(String)pending.get(0).get("candidate"))));
    }

    @POST @Path("{id}/preview") @Consumes(APPLICATION_JSON)
    public Response preview(@PathParam("id") UUID id, byte[] raw) throws Exception {
        var row = live(id);
        var key = JSON.readTree((String)row.get("agent")).get("signing");
        var packet = ConfigPacket.verify(raw,"agent-preview",3,key);
        var c = packet.context();
        allow(c.get(0).equals(row.get("receipt")) && row.get("machine")!=null);
        db.update("""
                UPDATE schema_submission b SET preview=?::jsonb FROM schema_pipeline g
                WHERE b.pipeline_id=g.id AND g.authority=? AND g.revoked_at IS NULL
                  AND g.expires_at>clock_timestamp() AND b.receipt=? AND b.candidate_receipt=? AND b.preview IS NULL
                """,packet.json(),c.get(0),c.get(1),c.get(2));
        db.event(null,"agent-preview",id);
        return reply(Map.of("receipt",packet.digest()));
    }

    @POST @Path("{id}") @Consumes(APPLICATION_JSON)
    public Response complete(@PathParam("id") UUID id, byte[] raw) throws Exception {
        var row = live(id);
        var data = ConfigPacket.parse(raw,160000);
        if (!data.isObject() || data.size()!=2 || !data.has("grant")) throw new BadRequestException();
        var key = JSON.readTree((String)row.get("agent")).get("signing");
        var input = JSON.readTree((String)row.get("packet")).get("context");
        allow(Set.of("validate","refresh").contains(input.path(13).textValue()));
        var result = ConfigPacket.verify(JSON.writeValueAsBytes(data.path("result")),"agent-result",5,key);
        var r = result.context();
        allow(r.get(0).equals(id.toString()) && r.get(1).equals(input.get(9).textValue()) && r.get(2).equals(row.get("receipt")));
        long issued = epoch(r.get(4)), now = Instant.now().getEpochSecond();
        // An offline retry may deliver the exact response saved before an interrupted POST.
        if (!Boolean.TRUE.equals(row.get("due")) || issued>now+60 || issued<=now-6*86400)
            throw new ClientErrorException(409);
        if (row.get("machine")==null) {
            allow(data.get("grant").isNull() && r.get(3).equals("-"));
        } else {
            var grant = ConfigPacket.verify(JSON.writeValueAsBytes(data.path("grant")),"ci-grant",10,key);
            var c = grant.context();
            for (int i=0;i<10;i++) if (i!=8) allow(c.get(i).equals(input.get(i).textValue()));
            allow(r.get(3).equals(grant.digest()));
            UUID env = AdminDb.id(c.get(3)), subject = AdminDb.id(c.get(7)), grantId = AdminDb.id(c.get(8));
            db.rows("""
                    UPDATE schema_pipeline SET revoked_at=clock_timestamp()
                    WHERE set_id=? AND environment_id=? AND issuer=? AND client_id=? AND subject=?
                      AND revoked_at IS NULL RETURNING id
                    """,setId,env,token.getIssuer(),c.get(6),subject);
            db.update("""
                    INSERT INTO schema_pipeline(id,set_id,revision,environment_id,issuer,client_id,subject,machine,packet,receipt,authority,expires_at)
                    VALUES (?,?,?,?,?,?,?,?::jsonb,?::jsonb,?,?,least(?,to_timestamp(?)+interval '7 days')) ON CONFLICT DO NOTHING
                    """,grantId,setId,Integer.parseInt(c.get(2)),env,token.getIssuer(),c.get(6),subject,
                    row.get("machine"),grant.json(),grant.digest(),row.get("receipt"),row.get("expires_at"),issued);
            db.event(null,"agent-ci-refresh",grantId);
        }
        // Use the signed time for both the Agent and server renewal windows.
        db.update("UPDATE agent_job SET result=?::jsonb,checked_at=to_timestamp(?) WHERE receipt=?",
                result.json(),epoch(r.get(4)),row.get("receipt"));
        db.event(null,"agent-validated",id);
        return reply(Map.of("receipt",result.digest()));
    }

    // Distinct from a validation report. An idle Agent can prove it has
    // checked the current assignment without renewing any grants.
    @POST @Path("{id}/heartbeat") @Consumes(APPLICATION_JSON)
    public Response heartbeat(@PathParam("id") UUID id,byte[] raw) throws Exception {
        var row=live(id);
        var input=JSON.readTree((String)row.get("packet")).get("context");
        var key=JSON.readTree((String)row.get("agent")).get("signing");
        var packet=ConfigPacket.verify(raw,"agent-heartbeat",8,key);
        var c=packet.context();
        allow(c.subList(0,7).equals(List.of(input.get(0).asText(),setId.toString(),input.get(2).asText(),
                row.get("environment_id").toString(),id.toString(),row.get("receipt"),input.get(9).asText())));
        long issued=epoch(c.get(7)), now=Instant.now().getEpochSecond();
        if (issued>now+60 || issued<now-120) throw new ClientErrorException(409);
        db.update("""
                INSERT INTO agent_heartbeat AS h(set_id,binding,revision,issued,packet) VALUES (?,?,?,?,?::jsonb)
                ON CONFLICT (set_id,binding) DO UPDATE SET revision=excluded.revision,issued=excluded.issued,packet=excluded.packet
                WHERE h.revision<excluded.revision OR (h.revision=excluded.revision AND h.issued<=excluded.issued)
                """,setId,id,Integer.parseInt(c.get(2)),issued,packet.json());
        return reply(Map.of("receipt",packet.digest()));
    }

    @GET @Path("environments/{env}/health")
    public Response health(@PathParam("env") UUID env) throws Exception {
        var set=sets.owned(setId,db.actor(selected));
        db.one("SELECT id FROM project_environment WHERE id=? AND project_id=? AND owner_device=?",
                env,set.project(),set.holder());
        var jobs=JSON.createObjectNode();
        for (var row : db.rows("""
                SELECT j.id,j.receipt,job_allowed(j) AND j.governance_proof IS NOT NULL AND
                       j.expires_at>clock_timestamp() AS eligible,h.packet::text AS heartbeat,
                       x.report::text AS rotation_report,x.request->'context'->>8 AS pending_since,
                       x.request->'context'->>9 AS pending_id,
                       (SELECT r.receipt FROM secret_rotation r WHERE r.set_id=j.set_id AND r.environment_id=j.environment_id
                         AND r.binding=j.id ORDER BY r.ordinal DESC LIMIT 1) AS journal,
                       (SELECT r.packet->'context'->>7 FROM secret_rotation r
                        WHERE r.set_id=j.set_id AND r.environment_id=j.environment_id AND r.binding=j.id
                        ORDER BY r.ordinal DESC LIMIT 1) AS rotation
                FROM agent_job j LEFT JOIN agent_heartbeat h ON h.set_id=j.set_id AND h.binding=j.id AND h.revision=j.revision
                LEFT JOIN rotation_exchange x ON x.set_id=j.set_id AND x.binding=j.id AND x.revision=j.revision
                WHERE j.set_id=? AND j.revision=? AND j.environment_id=?
                """,setId,set.revision(),env)) {
            var status=jobs.putObject(row.get("id").toString());
            status.put("eligible",Boolean.TRUE.equals(row.get("eligible")));
            status.put("input",(String)row.get("receipt"));
            if (row.get("heartbeat")!=null) status.set("heartbeat",JSON.readTree((String)row.get("heartbeat")));
            if (row.get("rotation_report")!=null) {
                status.set("rotation_report",JSON.readTree((String)row.get("rotation_report")));
                status.put("journal",Objects.toString(row.get("journal"),"initial"));
                if (row.get("pending_since")!=null) {
                    status.put("pending_since",epoch((String)row.get("pending_since")));
                    status.put("pending_id",(String)row.get("pending_id"));
                }
            }
            if (row.get("rotation")!=null) status.put("rotation",(String)row.get("rotation"));
        }
        return reply(Map.of("revision",set.revision(),"jobs",jobs));
    }

    @GET @Path("environments/{env}")
    public Response evidence(@PathParam("env") UUID env) throws Exception {
        var set = sets.owned(setId,db.actor(selected));
        var reports = new TreeMap<String,JsonNode>();
        for (var row : db.rows("""
                SELECT id,result::text FROM agent_job j WHERE job_allowed(j) AND set_id=? AND revision=? AND environment_id=?
                  AND expires_at>clock_timestamp() AND checked_at>clock_timestamp()-interval '7 days'
                """,setId,set.revision(),env))
            reports.put(row.get("id").toString(),JSON.readTree((String)row.get("result")));
        return reply(reports);
    }
}
