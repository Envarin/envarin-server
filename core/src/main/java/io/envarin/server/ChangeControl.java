package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;
import org.eclipse.microprofile.jwt.JsonWebToken;

import java.util.*;

@RequestScoped
class ChangeControl {
    private static final String VERSION = "envarin.poc/config-v1";
    static final ObjectMapper JSON = new ObjectMapper();
    @Inject AdminDb db;
    @Inject JsonWebToken token;
    @Inject ProvisionResource invitations;

    record Rule(int approvals, int internal) {
        Rule combine(Rule other) {
            return new Rule(Math.max(approvals,other.approvals),Math.max(internal,other.internal));
        }
    }

    private record Reviewer(String environment,String code,boolean internal,UUID person,JsonNode mandate) {}
    private record Plan(Map<String,Rule> rules,Map<String,Reviewer> reviewers,String stamp) {}

    static void allow(boolean ok) {
        if (!ok) throw new ForbiddenException();
    }

    static void current(boolean ok) {
        if (!ok) throw new ClientErrorException(409);
    }

    static void verify(JsonNode key,JsonNode signature,String purpose,String... fields) throws Exception {
        var tuple = new ArrayList<>(List.of(VERSION,purpose));
        tuple.addAll(List.of(fields));
        try {
            MemberProof.verify(key,signature,JSON.writeValueAsBytes(tuple));
        } catch (IllegalArgumentException ex) {
            throw new ForbiddenException();
        }
    }

    void invalidate(UUID project, UUID device) throws Exception {
        db.rows("""
                UPDATE config_change SET state='stale' WHERE project_id=? AND author=? AND state='pending'
                RETURNING id
                """,project,device);
    }

    // Only the latest baseline and the latest matching per-set floors apply.
    List<Map<String,Object>> policies(UUID project) throws Exception {
        return db.rows("""
                SELECT DISTINCT ON (c.environment_id,c.set_id)
                    c.environment_id,c.set_id,c.mode,c.approvals,c.internal_min,c.version
                FROM change_policy c JOIN project_environment e ON e.id=c.environment_id
                WHERE e.project_id=? ORDER BY c.environment_id,c.set_id,c.version DESC
                """,project);
    }

    private Plan plan(ConfigResource.SetInfo target,UUID supplier,JsonNode body) throws Exception {
        String scope = body.get("scope").textValue();
        if (!"all".equals(scope)) db.one("SELECT id FROM project_environment WHERE project_id=? AND id=?",
                target.project(),AdminDb.id(scope));
        var versions = new ArrayList<Object>();
        var rules = new TreeMap<String,Rule>();
        for (var policy : policies(target.project())) {
            String env = policy.get("environment_id").toString();
            if (!"all".equals(scope) && !scope.equals(env)) continue;
            var set = policy.get("set_id");
            if (set!=null && !body.get("updates").has(set.toString())) continue;
            versions.add(policy.get("version"));
            if ("immediate".equals(policy.get("mode"))) continue;
            rules.merge(env,new Rule((int)policy.get("approvals"),(int)policy.get("internal_min")),Rule::combine);
        }
        var members = new TreeMap<String,Reviewer>();
        if (rules.values().stream().anyMatch(rule->rule.approvals()>0)) {
            // Exclude the applying owner and the supplier behind a proposed replacement,
            // even when a different relationship or second device is selected.
            for (var row : db.rows("""
                    SELECT r.id,r.invitation,r.mandate::text AS mandate,r.code,i.environment_id,i.subject,
                        COALESCE(i.organization_id=p.organization_id,false) AS internal
                    FROM change_reviewer r JOIN project_invite i ON i.id=r.invitation
                    JOIN project_environment e ON e.id=i.environment_id JOIN project p ON p.id=e.project_id
                    JOIN membership m ON m.id=i.recipient JOIN member_device d ON d.id=i.device
                    WHERE p.id=? AND e.owner_device=? AND r.removed_at IS NULL
                      AND i.issuer=? AND i.subject::text<>? AND i.state='active' AND i.expires_at>clock_timestamp()
                      AND m.suspended_at IS NULL AND m.expires_at>clock_timestamp() AND d.revoked_at IS NULL
                      AND NOT EXISTS (SELECT 1 FROM organization o WHERE o.id=m.organization_id AND o.suspended_at IS NOT NULL)
                      AND NOT EXISTS (SELECT 1 FROM project_invite writer
                          WHERE writer.id=? AND writer.subject=i.subject AND writer.issuer=i.issuer)
                    ORDER BY r.id
                    """,target.project(),target.holder(),token.getIssuer(),token.getSubject(),supplier)) {
                String env=row.get("environment_id").toString();
                if (!rules.containsKey(env) || rules.get(env).approvals()==0) continue;
                versions.add(row.get("id"));
                members.put(row.get("invitation").toString(),new Reviewer(env,(String)row.get("code"),
                        (boolean)row.get("internal"),(UUID)row.get("subject"),JSON.readTree((String)row.get("mandate"))));
            }
        }
        return new Plan(rules,members,MemberProof.digest(JSON.writeValueAsBytes(versions)));
    }

    static boolean enough(Rule rule,Set<UUID> persons,Set<UUID> internal) {
        return persons.size()>=rule.approvals() && internal.size()>=rule.internal();
    }

    private void quorum(Plan plan,Set<String> approvals) {
        for (var entry : plan.rules().entrySet()) {
            var people=new HashSet<UUID>();
            var internal=new HashSet<UUID>();
            for (String id : approvals) {
                var member=plan.reviewers().get(id);
                if (member==null || !member.environment().equals(entry.getKey())) continue;
                people.add(member.person());
                if (member.internal()) internal.add(member.person());
            }
            current(enough(entry.getValue(),people,internal));
        }
    }

    private static Response challenge(Plan plan) {
        var reviewers=new ArrayList<Map<String,Object>>();
        plan.reviewers().forEach((id,r)->reviewers.add(Map.of("invitation",id,"code",r.code(),"mandate",r.mandate())));
        return Response.status(428).header("Cache-Control","no-store").entity(
                Map.of("stamp",plan.stamp(),"requirements",plan.rules(),"reviewers",reviewers)).build();
    }

    // Called after verifying the complete signed batch, under the same graph lock
    // and transaction as publication. Nothing pending can update an active head.
    Response evaluate(AdminDb.Actor actor,ConfigResource.SetInfo target,JsonNode key,UUID pid,UUID supplier,
                      JsonNode body,UUID publishing) throws Exception {
        var plan=plan(target,supplier,body);
        if (plan.rules().isEmpty()) {
            current(publishing==null && !body.has("governance"));
            return null;
        }
        quorum(plan,plan.reviewers().keySet());
        if (!body.has("governance")) return challenge(plan);
        var control=body.get("governance");
        var notes=control.path("notes");
        if (!control.isObject() || control.size()!=2 || !notes.isObject() || !notes.has("owner")
                || notes.size()!=plan.reviewers().size()+1) throw new BadRequestException();
        var id=AdminDb.id(control.path("id").textValue());
        String digest=body.get("digest").textValue();
        String commitment=null;
        var receipts=new HashMap<String,String>();
        for (var entry : notes.properties()) {
            var reviewer=plan.reviewers().get(entry.getKey());
            current(reviewer!=null || "owner".equals(entry.getKey()));
            var packet=ConfigPacket.verify(JSON.writeValueAsBytes(entry.getValue()),"change-note",8,key);
            var c=packet.context();
            if (commitment==null) commitment=c.get(6);
            current(c.equals(List.of(id.toString(),target.project().toString(),target.id().toString(),
                    body.get("scope").textValue(),digest,plan.stamp(),commitment,reviewer==null?"owner":reviewer.code())));
            receipts.put(entry.getKey(),packet.digest());
        }
        if (publishing!=null) {
            current(publishing.equals(id));
            db.one("""
                    SELECT id FROM config_change WHERE id=? AND digest=? AND stamp=? AND state='pending'
                    FOR UPDATE
                    """,id,digest,plan.stamp());
            var approvals=new HashSet<String>();
            for (var row:db.rows("""
                    SELECT invitation,signature::text AS signature FROM change_vote
                    WHERE change_id=? AND decision='approve' ORDER BY invitation
                    """,id)) {
                var invite=(UUID)row.get("invitation");
                var ctx=invitations.context(invite,actor);
                var reviewer=plan.reviewers().get(invite.toString());
                current(reviewer!=null && ctx.holder() && "active".equals(ctx.state()) && ctx.code().equals(reviewer.code()));
                verify(((JsonNode)ctx.data().get("recipient")).get("signing"),JSON.readTree((String)row.get("signature")),
                        "change-vote",receipts.get(invite.toString()),"approve");
                approvals.add(invite.toString());
            }
            quorum(plan,approvals);
            db.update("UPDATE config_change SET state='published' WHERE id=? AND state='pending'",id);
            db.event(actor,"change-published",id);
            return null;
        }
        boolean pending=!plan.reviewers().isEmpty();
        db.update("""
                INSERT INTO config_change(id,project_id,target,author,proposal,digest,stamp,body,requirements,state)
                VALUES (?,?,?,?,?,?,?,?::jsonb,?::jsonb,?) ON CONFLICT DO NOTHING
                """,id,target.project(),target.id(),actor.device(),pid,digest,plan.stamp(),body.toString(),
                JSON.writeValueAsString(plan.rules()),pending?"pending":"published");
        db.event(actor,pending?"change-submitted":"change-committed",id);
        if (!pending) return null;
        return Response.accepted(Map.of("change",id,"status","pending","requirements",plan.rules(),
                "batch",digest)).header("Cache-Control","no-store").build();
    }
}
