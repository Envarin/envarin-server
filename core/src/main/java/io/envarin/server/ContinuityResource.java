package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;
import java.time.Instant;
import java.util.*;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

@Path("/v1/continuity")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn=Exception.class)
public class ContinuityResource {
    @Inject AdminDb db;
    @Inject MemberAccess access;
    @Inject javax.sql.DataSource database;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;
    private static final String PROFILE="envarin.poc/continuity-v1";
    private static final ObjectMapper JSON=new ObjectMapper();
    private static Response reply(Object data) {
        return Response.ok(data).header("Cache-Control","no-store").build();
    }
    private static void allow(boolean ok) { if (!ok) throw new ForbiddenException(); }
    private static void require(boolean ok) { if (!ok) throw new ClientErrorException(412); }
    private static void verify(JsonNode key,JsonNode signature,Object message) throws Exception {
        try {
            MemberProof.verify(key,signature,JSON.writeValueAsBytes(message));
        } catch (IllegalArgumentException ex) { throw new ForbiddenException(); }
    }
    private static String hash(Object message) throws Exception {
        return MemberProof.digest(JSON.writeValueAsBytes(message));
    }
    private static String binary(JsonNode item,int min,int max) {
        try {
            if (!item.isTextual()) throw new BadRequestException();
            byte[] raw=Base64.getDecoder().decode(item.asText());
            if (raw.length<min || raw.length>max || !Base64.getEncoder().encodeToString(raw).equals(item.asText()))
                throw new BadRequestException();
            return item.asText();
        } catch (IllegalArgumentException e) { throw new BadRequestException(); }
    }
    // A surviving owner relationship can request assistance after losing every device.
    private UUID owner(UUID project) throws Exception {
        allow(selected!=null && selected.size()==1);
        UUID member=AdminDb.id(selected.getFirst());
        try (var conn=database.getConnection()) {
            allow(access.pin(conn,member)!=null);
        }
        db.one("""
                SELECT p.id FROM project p JOIN organization_owner o USING(organization_id)
                WHERE p.id=? AND o.membership_id=? AND p.archived_at IS NULL
                """,project,member);
        return member;
    }

    private record State(JsonNode capsule,JsonNode challenge,JsonNode exercise,JsonNode schedule) {}
    private State state(UUID project,boolean lock) throws Exception {
        var row=db.one("""
                SELECT continuity::text AS capsule,recovery_request::text AS challenge,recovery_exercise::text AS exercise,
                       recovery_schedule::text AS schedule
                FROM project WHERE id=? AND archived_at IS NULL
                """+(lock?" FOR UPDATE":""),project);
        return new State(node(row,"capsule"),node(row,"challenge"),node(row,"exercise"),node(row,"schedule"));
    }
    private JsonNode node(Map<String,Object> row,String key) throws Exception {
        return JSON.readTree(Objects.toString(row.get(key),"{}"));
    }
    private static JsonNode policy(JsonNode c) { return c.path("plan").path("policy"); }
    private static String successor(JsonNode c) { return c.path("transfer").path("successor").asText(); }

    // Only the project owner's own organization can supply custodians.
    private Map<String,Map<String,Object>> roster(UUID project,boolean lock) throws Exception {
        var result=new TreeMap<String,Map<String,Object>>();
        for (var r:db.rows("""
                SELECT d.id,d.display_name AS device,d.fingerprint,d.evidence::text AS evidence,
                       m.display_name AS name,m.subject,m.issuer,m.id AS membership
                FROM project p JOIN organization_owner o USING(organization_id)
                JOIN membership a ON a.id=o.membership_id JOIN membership m ON m.organization_id=p.organization_id
                JOIN member_device d ON d.membership_id=m.id
                WHERE p.id=? AND d.revoked_at IS NULL AND m.suspended_at IS NULL AND m.expires_at>clock_timestamp()
                AND m.issuer=a.issuer AND m.subject<>a.subject ORDER BY d.id
                """+(lock?" FOR SHARE OF d,m":""),project)) {
            var evidence=JSON.readTree((String)r.remove("evidence"));
            r.put("contact",Map.of("signing",evidence.path("signing"),"encryption",evidence.path("encryption")));
            result.put((String)r.get("fingerprint"),r);
        }
        return result;
    }

    @GET @Path("{project}/devices")
    public Response devices(@PathParam("project") UUID project) throws Exception {
        allow(owner(project).equals(db.actor(selected).membership()));
        return reply(roster(project,false).values());
    }

    @GET @Path("{project}/plan")
    public Response plan(@PathParam("project") UUID project) throws Exception {
        allow(owner(project).equals(db.actor(selected).membership()));
        var capsule=state(project,false).capsule();
        if (capsule.isEmpty()) require(!required(project));
        return reply(capsule.isEmpty()?Map.of():capsule.get("plan"));
    }

    // Validate the same sorted, domain-separated transcripts as the portable engine.
    private void verifyCoverage(UUID project,AdminDb.Actor actor,JsonNode c) throws Exception {
        var p=policy(c);
        var transfer=c.path("transfer");
        var rules=p.path("rules");
        var members=p.path("members");
        var boxes=c.path("boxes");
        require(c.size()==6 && c.path("plan").size()==2 && p.size()==7 &&
                rules.isObject() && rules.size()>=1 && rules.size()<=8 &&
                members.isObject() && members.size()>=1 && members.size()<=5 &&
                boxes.isObject() && boxes.size()==members.size() && JSON.writeValueAsBytes(c).length<375*1024);
        var pin=MemberProof.contactPin(p.path("owner"));
        allow(project.toString().equals(p.path("project").asText()) &&
                actor.membership().toString().equals(p.path("membership").asText()) &&
                actor.device().toString().equals(p.path("device").asText()) &&
                pin.equals(transfer.path("previous").asText()) &&
                MemberProof.contactPin(c.path("standby")).equals(successor(c)) && !pin.equals(successor(c)));
        var eligible=roster(project,true);
        var persons=new HashSet<String>();
        var ordered=new TreeMap<String,JsonNode>();
        var assigned=new TreeSet<String>();
        for (var entry:rules.properties()) {
            var pair=entry.getValue();
            require(transfer.path("policies").has(entry.getKey()) && pair.isArray() && pair.size()==2
                    && pair.get(0).isInt() && pair.get(1).isArray() && pair.get(0).asInt()>=1
                    && pair.get(0).asInt()<=pair.get(1).size());
            var pins=new HashSet<String>();
            for (var who:pair.get(1)) {
                require(who.isTextual() && members.has(who.asText()) && pins.add(who.asText()));
                assigned.add(who.asText());
            }
            ordered.put(entry.getKey(),pair);
        }
        require(assigned.size()==members.size() && rules.size()==transfer.path("policies").size());
        var envelopes=new ArrayList<List<String>>();
        for (var who:assigned) {
            var r=eligible.get(who);
            require(r!=null && persons.add((String)r.get("subject")));
            allow(who.equals(MemberProof.contactPin(members.path(who))));
            var box=boxes.path(who);
            require(box.size()==2);
            envelopes.add(List.of(who,binary(box.path("encapsulation"),1120,1120),binary(box.path("ciphertext"),17,2048)));
        }
        var digest=hash(List.of(PROFILE,"policy",project,actor.membership(),actor.device(),pin,
                binary(p.path("receiver"),1216,1216),ordered));
        var key=p.path("owner").path("signing");
        verify(key,c.path("plan").path("signature"),List.of(PROFILE,"policy",digest));
        var stamp=hash(List.of(PROFILE,"coverage",digest,successor(c),binary(c.path("wrapped"),17,16000),envelopes));
        verify(key,c.path("signature"),List.of(PROFILE,"coverage",stamp));
    }

    private boolean required(UUID project) throws Exception {
        return Boolean.TRUE.equals(db.one("SELECT recovery_required FROM project WHERE id=?",project).get("recovery_required"));
    }
    void publish(UUID project,AdminDb.Actor actor,JsonNode capsule,boolean setup) throws Exception {
        var existing=state(project,true);
        if (!setup && existing.capsule().isEmpty() && capsule==null) {
            require(!required(project));
            return;
        }
        require(capsule!=null && !capsule.isEmpty());
        if (setup) {
            if (!existing.capsule().isEmpty()) approved(project,existing,"replace");
        } else {
            require(!existing.capsule().isEmpty() && existing.capsule().path("plan").equals(capsule.path("plan")));
        }
        verifyCoverage(project,actor,capsule);
        db.update("UPDATE project SET recovery_required=true,continuity=?::jsonb,recovery_request=NULL WHERE id=?",capsule.toString(),project);
    }

    private static boolean live(JsonNode ch) {
        return ch.path("expires").asLong()>Instant.now().getEpochSecond();
    }
    private static Object scope(JsonNode c,JsonNode ch,String who) {
        return List.of(PROFILE,"vote",successor(c),ch.path("nonce").asText(),
                ch.path("kind").asText(),ch.path("expires").asText(),who);
    }
    private static void checkVote(JsonNode c,JsonNode ch,String who,JsonNode vote) throws Exception {
        var box=vote.path("envelope");
        require(vote.size()==2 && box.size()==2);
        verify(policy(c).path("members").path(who).path("signing"),vote.path("signature"),
                List.of(scope(c,ch,who),binary(box.path("encapsulation"),1120,1120),binary(box.path("ciphertext"),17,2048)));
    }
    private void approved(UUID project,State state,String kind) throws Exception {
        var ch=state.challenge();
        var c=state.capsule();
        require(live(ch) && kind.equals(ch.path("kind").asText()));
        var eligible=roster(project,true);
        var people=new HashSet<String>();
        var pins=new HashSet<String>();
        for (var vote:ch.path("votes").properties()) {
            var r=eligible.get(vote.getKey());
            require(r!=null && people.add((String)r.get("subject")));
            checkVote(c,ch,vote.getKey(),vote.getValue());
            pins.add(vote.getKey());
        }
        for (var rule:policy(c).path("rules")) {
            int need=rule.get(0).asInt();
            for (var who:rule.get(1)) if (pins.contains(who.asText())) need--;
            require(need<=0);
        }
    }
    void authorizeTransfer(UUID project,JsonNode body,boolean apply) throws Exception {
        var state=state(project,true);
        if (state.capsule().isEmpty()) {
            require(!required(project));
            return;
        }
        require(body.equals(state.capsule().path("transfer")));
        approved(project,state,"restore");
        if (apply) db.update("UPDATE project SET recovery_request=NULL,continuity=NULL WHERE id=?",project);
    }


    @GET @Path("{project}")
    public Response inspect(@PathParam("project") UUID project) throws Exception {
        var member=owner(project);
        var s=state(project,false);
        if (s.capsule().isEmpty()) return reply(Map.of());
        allow(member.toString().equals(policy(s.capsule()).path("membership").asText()));
        var active=roster(project,false).keySet();
        active.retainAll(policy(s.capsule()).path("members").properties().stream().map(Map.Entry::getKey).toList());
        return reply(Map.of("capsule",s.capsule(),"challenge",s.challenge(),"exercise",s.exercise(),"schedule",s.schedule(),"eligible",active));
    }

    @PUT @Path("{project}/schedule") @Consumes(APPLICATION_JSON)
    public Response schedule(@PathParam("project") UUID project,byte[] input) throws Exception {
        var member=owner(project);
        var actor=db.actor(selected);
        var s=state(project,true);
        require(!s.capsule().isEmpty());
        allow(actor.membership().equals(member) && actor.device().toString().equals(policy(s.capsule()).path("device").asText()));
        var body=ConfigPacket.parse(input,1024);
        var days=body.path("days");
        var now=body.path("startNow");
        if (body.size()!=2 || !days.isInt() || days.asInt()<0 || days.asInt()>365 ||
                !now.isBoolean() || (days.asInt()==0 && now.asBoolean())) throw new BadRequestException();
        db.update("""
                UPDATE project SET recovery_schedule=CASE WHEN ?=0 THEN NULL ELSE
                    jsonb_build_object('days',?::int,'due',floor(extract(epoch FROM clock_timestamp()))::bigint+?::bigint) END
                WHERE id=?
                """,days.asInt(),days.asInt(),now.asBoolean()?0L:86400L*days.asInt(),project);
        if (now.asBoolean()) db.one("SELECT recovery_sweep(?) AS opened",project);
        return reply(state(project,false).schedule());
    }

    @POST @Path("{project}/request/{kind:exercise|restore|replace}")
    public Response request(@PathParam("project") UUID project,@PathParam("kind") String kind) throws Exception {
        var member=owner(project);
        var s=state(project,true);
        require(!s.capsule().isEmpty());
        if (!"restore".equals(kind)) {
            var a=db.actor(selected);
            allow(a.membership().equals(member) && a.device().toString().equals(policy(s.capsule()).path("device").asText()));
        }
        var challenge=Map.of("nonce",UUID.randomUUID(),"expires",Long.toString(Instant.now().getEpochSecond()+900),
                "kind",kind,"votes",Map.of());
        db.update("UPDATE project SET recovery_request=?::jsonb WHERE id=?",JSON.writeValueAsString(challenge),project);
        return reply(challenge);
    }

    private String fingerprint(AdminDb.Actor a) throws Exception {
        return (String)db.one("SELECT fingerprint FROM member_device WHERE id=?",a.device()).get("fingerprint");
    }
    @GET @Path("pending")
    public Response pending() throws Exception {
        var a=db.actor(selected);
        var pin=fingerprint(a);
        return reply(db.rows("""
                SELECT p.id,p.name,p.recovery_request->>'kind' AS kind,p.recovery_request->>'nonce' AS nonce
                FROM project p JOIN membership m USING(organization_id)
                WHERE m.id=? AND p.archived_at IS NULL AND (p.recovery_request->>'expires')::bigint>extract(epoch FROM clock_timestamp())
                AND jsonb_exists(p.continuity->'boxes',?) AND NOT jsonb_exists(p.recovery_request->'votes',?)
                """,a.membership(),pin,pin));
    }
    private String voter(UUID project,State s) throws Exception {
        var a=db.actor(selected);
        String who=fingerprint(a);
        var member=roster(project,true).get(who);
        allow(member!=null && a.membership().equals(member.get("membership")) && s.capsule().path("boxes").has(who));
        require(live(s.challenge()) && !s.challenge().path("votes").has(who));
        return who;
    }
    @GET @Path("{project}/vote")
    public Response viewVote(@PathParam("project") UUID project) throws Exception {
        var s=state(project,false);
        voter(project,s);
        return reply(Map.of("capsule",s.capsule(),"challenge",s.challenge()));
    }
    @POST @Path("{project}/vote") @Consumes(APPLICATION_JSON)
    public void vote(@PathParam("project") UUID project,byte[] input) throws Exception {
        var s=state(project,true);
        var who=voter(project,s);
        var vote=ConfigPacket.parse(input,16000);
        checkVote(s.capsule(),s.challenge(),who,vote);
        ((ObjectNode)s.challenge().path("votes")).set(who,vote);
        db.update("UPDATE project SET recovery_request=?::jsonb WHERE id=?",s.challenge().toString(),project);
    }

    @POST @Path("{project}/exercise") @Consumes(APPLICATION_JSON)
    public Response exercise(@PathParam("project") UUID project,byte[] input) throws Exception {
        owner(project);
        var s=state(project,true);
        approved(project,s,"exercise");
        var proof=ConfigPacket.parse(input,12000);
        var ch=s.challenge();
        verify(s.capsule().path("standby").path("signing"),proof,
                List.of(PROFILE,"exercise",successor(s.capsule()),ch.path("nonce").asText(),ch.path("expires").asText()));
        var receipt=Map.of("successor",successor(s.capsule()),"at",Instant.now().toString(),
                "nonce",ch.path("nonce"),"expires",ch.path("expires"),"proof",proof);
        db.update("""
                UPDATE project SET recovery_exercise=?::jsonb,recovery_request=NULL,
                    recovery_schedule=CASE WHEN recovery_schedule IS NOT NULL THEN
                        (recovery_schedule-'retry') || jsonb_build_object('due',
                        floor(extract(epoch FROM clock_timestamp()))::bigint+86400*(recovery_schedule->>'days')::int)
                    END WHERE id=?
                """,
                JSON.writeValueAsString(receipt),project);
        return reply(receipt);
    }
}
