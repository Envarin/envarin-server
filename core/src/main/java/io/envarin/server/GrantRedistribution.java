package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.ClientErrorException;
import jakarta.ws.rs.ForbiddenException;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Called inside AgentResource's authenticated, attested job transaction.
 * A mandate can only continue an existing, active grant on that assignment. */
@RequestScoped
class GrantRedistribution {
    @Inject AdminDb db;
    @Inject ConfigResource sets;
    @Inject ProvisionResource invitations;
    private static final ObjectMapper JSON = new ObjectMapper();

    private static void allow(boolean condition) {
        if (!condition) throw new ForbiddenException();
    }

    private JsonNode input(Map<String,Object> job) throws Exception {
        var c=JSON.readTree((String)job.get("packet")).path("context");
        allow("redistribute".equals(c.path(13).textValue()));
        return c;
    }

    List<UUID> queue(Map<String,Object> job) throws Exception {
        var c=input(job);
        return db.rows("""
                SELECT g.id FROM config_grant g JOIN distribution_event d ON d.grant_id=g.id
                JOIN project_invite i ON i.id=g.invitation
                WHERE g.set_id=? AND g.revision<? AND g.revoked_at IS NULL
                    AND d.environment_id=? AND d.packet->'mandate'->'context'->>8=?
                    AND i.state='active' AND i.expires_at>clock_timestamp() AND invite_allowed(i)
                ORDER BY g.id
                """,AdminDb.id(c.get(1).asText()),c.get(2).asInt(),job.get("environment_id"),c.get(8).asText())
                .stream().map(r->(UUID)r.get("id")).toList();
    }

    private record Source(UUID invitation,JsonNode mandate,JsonNode progress,ConfigPacket authorization,int version) {}

    private Source source(Map<String,Object> job,UUID parent) throws Exception {
        var j=input(job);
        var env=(UUID)job.get("environment_id");
        var row=db.one("""
                SELECT g.invitation,g.rights,g.revision,d.packet::text,d.version,s.holder
                FROM config_grant g JOIN distribution_event d ON d.grant_id=g.id JOIN config_set s ON s.id=g.set_id
                WHERE g.id=? AND g.set_id=? AND g.revoked_at IS NULL AND g.revision<s.head
                    AND d.environment_id=? AND d.packet->'context'->>11='agent'
                """,parent,AdminDb.id(j.get(1).asText()),env);
        var invite=(UUID)row.get("invitation");
        var code=invitations.distributionCode(invite,env,(UUID)row.get("holder"));
        db.one("SELECT id FROM project_environment WHERE id=? AND owner_device=? FOR UPDATE",env,row.get("holder"));
        var policy=sets.latest(env);
        if (!row.get("version").equals(policy.get("version"))) throw new ClientErrorException(409);
        var evidence=JSON.readTree((String)row.get("packet"));
        var mandate=evidence.path("mandate");
        var auth=ConfigPacket.verify(JSON.writeValueAsBytes(mandate),"redistribution",13,
                JSON.readTree((String)job.get("public")).get("signing"));
        var m=auth.context();
        allow(m.get(0).equals(j.get(0).asText()) && m.get(1).equals(j.get(1).asText())
                && m.get(3).equals(invite.toString()) && m.get(4).equals(code) && m.get(5).equals(row.get("rights"))
                && m.get(7).equals(env.toString()) && m.get(8).equals(j.get(8).asText())
                && m.get(9).equals(j.get(10).asText()) && m.get(10).equals(j.get(14).asText())
                && m.get(11).equals(policy.get("digest")) && m.get(12).equals(j.get(4).asText()));
        return new Source(invite,mandate,evidence.get("progress"),auth,(int)row.get("version"));
    }

    Object task(Map<String,Object> job,UUID parent) throws Exception {
        var source=source(job,parent);
        var work=JSON.createObjectNode().put("parent",parent.toString()).put("input",(String)job.get("receipt"));
        work.set("mandate",source.mandate());
        work.set("progress",source.progress());
        return work;
    }

    Object deliver(ConfigResource.SetInfo set, Map<String,Object> job,UUID parent,byte[] raw) throws Exception {
        var source=source(job,parent);
        var agent=JSON.readTree((String)job.get("agent"));
        var key=agent.get("signing");
        var data=ConfigPacket.parse(raw,240000);
        allow(data.isObject() && data.size()==3);
        var view=ConfigPacket.verify(JSON.writeValueAsBytes(data.path("view")),"view",8,key);
        var receipt=ConfigPacket.verify(JSON.writeValueAsBytes(data.path("receipt")),"continuation",15,key);
        var progress=ConfigPacket.verify(JSON.writeValueAsBytes(data.path("progress")),"redistribution-progress",14,key);
        var c=receipt.context();
        var m=source.authorization().context();
        allow(c.subList(0,2).equals(m.subList(0,2)) && c.get(2).equals(Integer.toString(set.revision()))
                && c.subList(3,6).equals(m.subList(3,6)) && c.subList(0,7).equals(view.context().subList(0,7))
                && c.get(7).equals(view.digest()) && c.get(8).equals(set.digest()) && c.get(9).equals(m.get(11))
                && c.get(10).equals(parent.toString()) && c.get(11).equals("agent")
                && Set.of("review","clear").contains(c.get(12)) && c.get(13).equals(source.authorization().digest())
                && view.context().get(7).equals(c.get(13)) && c.get(14).equals(progress.digest())
                && c.subList(0,14).equals(progress.context()));
        var grant=AdminDb.id(c.get(6));
        var authority=JSON.createObjectNode();
        authority.set("agent",agent);
        authority.set("mandate",source.mandate());
        var delivered=(ObjectNode)data.get("view");
        delivered.set("authority",authority);
        var evidence=(ObjectNode)data.get("receipt");
        evidence.set("progress",data.get("progress"));
        evidence.set("mandate",source.mandate());
        sets.insertGrant(set,source.invitation(),grant,new ConfigPacket(view.context(),delivered.toString(),view.digest()));
        sets.record((UUID)job.get("environment_id"),source.version(),grant,receipt,evidence.toString());
        db.event(null,"config-share",grant);
        return Map.of("receipt",receipt.digest());
    }
}
