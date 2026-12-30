package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;

import java.io.IOException;
import java.sql.SQLException;
import java.util.*;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

@Path("/v1/access")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn=Exception.class)
public class ProvisionResource {
    private static final String VERSION="envarin.poc/project-v1";
    private static final ObjectMapper JSON=new ObjectMapper();
    @Inject AdminDb db;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;

    private static String hash(Object value) throws IOException {
        return MemberProof.digest(JSON.writeValueAsBytes(value));
    }

    private static String blob(JsonNode body,String field) {
        String value=body.path(field).textValue();
        if (value==null || value.length()>4096 || value.isEmpty()) throw new BadRequestException();
        try {
            if (Base64.getEncoder().encodeToString(Base64.getDecoder().decode(value)).equals(value)) return value;
        } catch (IllegalArgumentException ignored) {
            // Reject noncanonical base64.
        }
        throw new BadRequestException();
    }

    private static void signature(JsonNode signer,JsonNode input,Object... message) throws IOException {
        try {
            MemberProof.verify(signer.get("signing"),input.path("signature"),JSON.writeValueAsBytes(message));
        } catch (IllegalArgumentException e) {
            throw new ForbiddenException();
        }
    }

    private static JsonNode contact(Map<String,Object> row) throws IOException {
        var evidence=JSON.readTree((String)row.get("evidence"));
        return JSON.createObjectNode().setAll(Map.of("signing",evidence.get("signing"),"encryption",evidence.get("encryption")));
    }

    @PUT @Path("environments/{env}") @Consumes(APPLICATION_JSON)
    public void seed(@PathParam("env") UUID env,JsonNode input) throws Exception {
        var actor=db.actor(selected);
        var row=db.one("""
                SELECT p.id,d.fingerprint,d.evidence::text AS evidence FROM project_environment e
                JOIN project p ON e.project_id=p.id JOIN organization_owner o USING(organization_id)
                JOIN member_device d ON d.id=e.owner_device
                WHERE e.id=? AND e.owner_device=? AND o.membership_id=? AND p.archived_at IS NULL
                FOR SHARE OF p
                """,env,actor.device(),actor.membership());
        if (input==null || input.size()!=3) throw new BadRequestException();
        var scope=List.of(row.get("id"),env,row.get("fingerprint"));
        signature(contact(row),input,VERSION,"seed",scope,blob(input,"payload"),blob(input,"envelope"));
        db.update("UPDATE project_environment SET seed=?::jsonb WHERE id=? AND seed IS NULL",input.toString(),env);
        db.event(actor,"seed",env);
    }

    @GET
    public Object list() throws SQLException {
        var actor=db.actor(selected);
        return db.rows("""
                SELECT i.id,i.state,i.subject,i.organization_id,e.project_id,i.environment_id,
                    p.name AS project,e.name AS environment,organization.display_name AS organization_name,
                    org_owner.display_name AS owner_name,
                    person.display_name AS recipient_name, device.display_name AS device_name,
                    tag.label AS organization_alias, device.fingerprint AS device_fingerprint,
                    i.state='active' AND invite_allowed(i) AND EXISTS (
                        SELECT 1 FROM change_reviewer r WHERE r.invitation=i.id AND r.removed_at IS NULL
                    ) AS reviewer,
                    CASE WHEN o.membership_id=? THEN e.owner_device=? ELSE i.device IS NULL OR i.device=? END AS usable,
                    floor(extract(epoch FROM i.accept_until))::bigint AS accept_until, i.access_days,
                    floor(extract(epoch FROM i.expires_at))::bigint AS expires,
                    floor(extract(epoch FROM least(person.expires_at,holder.expires_at)))::bigint AS membership_limit,
                    i.expires_at<=clock_timestamp() AS expired,o.membership_id=? AS outgoing
                FROM project_invite i JOIN project_environment e ON e.id=i.environment_id
                JOIN project p ON p.id=e.project_id JOIN organization_owner o ON o.organization_id=p.organization_id
                JOIN membership m ON m.id=?
                JOIN organization org_owner ON org_owner.id=p.organization_id
                JOIN membership holder ON holder.id=o.membership_id
                LEFT JOIN organization ON organization.id=i.organization_id
                LEFT JOIN membership person ON person.id=i.recipient
                LEFT JOIN member_device device ON device.id=i.device AND device.membership_id=person.id
                LEFT JOIN contact_alias tag ON tag.owner_id=m.id AND tag.target_id=i.organization_id
                WHERE p.archived_at IS NULL AND
                (o.membership_id=m.id OR (i.issuer=m.issuer AND i.subject::text=m.subject
                 AND i.organization_id IS NOT DISTINCT FROM m.organization_id
                 AND (i.recipient IS NULL OR i.recipient=m.id))) ORDER BY i.expires_at
                """,actor.membership(),actor.device(),actor.device(),actor.membership(),actor.membership());
    }

    // Lock the invitation through each decision and its event. Recheck both
    // endpoints on every transition, including reads of a provisioned grant.
    private Map<String,Object> load(UUID id) throws SQLException {
        return db.one("""
                SELECT i.id,i.state,e.project_id,i.environment_id,i.issuer,i.subject,
                    i.organization_id,i.recipient,i.device,i.verification::text AS verification,i.approval::text AS approval,
                    i.provision::text AS provision,e.seed::text AS seed,e.owner_device,o.membership_id AS owner
                FROM project_invite i JOIN project_environment e ON e.id=i.environment_id
                JOIN project p ON p.id=e.project_id JOIN organization_owner o ON o.organization_id=p.organization_id
                WHERE i.id=? AND i.expires_at>clock_timestamp() AND i.state<>'revoked' AND invite_allowed(i) AND p.archived_at IS NULL
                FOR UPDATE OF i FOR SHARE OF p
                """,id);
    }

    private Map<String,Object> endpoint(Object membership,Object device) throws SQLException {
        var row=db.one("""
                SELECT m.root_pin,m.issuer,m.subject,m.organization_id,d.fingerprint,d.evidence::text AS evidence
                FROM membership m JOIN member_device d ON d.membership_id=m.id
                WHERE m.id=? AND d.id=? AND m.suspended_at IS NULL AND m.expires_at>clock_timestamp()
                  AND d.revoked_at IS NULL FOR SHARE OF m,d
                """,membership,device);
        if (row.get("organization_id")!=null)
            db.one("SELECT id FROM organization WHERE id=? AND suspended_at IS NULL FOR SHARE",row.get("organization_id"));
        return row;
    }

    private static void match(Map<String,Object> i,Map<String,Object> target) {
        if (!i.get("issuer").equals(target.get("issuer")) || !i.get("subject").toString().equals(target.get("subject"))
                || !Objects.equals(i.get("organization_id"),target.get("organization_id"))) throw new ForbiddenException();
    }

    private static boolean owner(Map<String,Object> i,AdminDb.Actor a) {
        return a.membership().equals(i.get("owner")) && a.device().equals(i.get("owner_device"));
    }

    @POST @Path("{id}/accept")
    public void accept(@PathParam("id") UUID id) throws SQLException {
        var a=db.actor(selected);
        var i=load(id);
        endpoint(i.get("owner"),i.get("owner_device"));
        match(i,endpoint(a.membership(),a.device()));
        db.update("""
                UPDATE project_invite SET recipient=?,device=?,state='accepted'
                WHERE id=? AND state='invited' AND expires_at>clock_timestamp() AND (accept_until IS NULL OR accept_until>clock_timestamp())
                """,a.membership(),a.device(),id);
        db.event(a,"accept",id);
    }

    @DELETE @Path("{id}")
    public void revoke(@PathParam("id") UUID id) throws SQLException {
        var a=db.actor(selected);
        // Any active owner device can stop access, even if the original holder was lost.
        db.update("""
                UPDATE project_invite i SET state='revoked' FROM project_environment e
                JOIN project p ON p.id=e.project_id JOIN organization_owner o USING(organization_id)
                WHERE i.id=? AND i.environment_id=e.id AND o.membership_id=? AND i.state<>'revoked'
                """,id,a.membership());
        db.event(a,"revoke",id);
    }

    record Context(Map<String,Object> data,boolean holder,String state,String code) {}

    Context context(UUID id,AdminDb.Actor a) throws Exception {
        var i=load(id);
        boolean holder=owner(i,a);
        if (!holder && !(a.membership().equals(i.get("recipient")) && a.device().equals(i.get("device"))))
            throw new ForbiddenException();
        return evidence(i,id,holder);
    }

    // Only the verified binding code leaves this path. A workload never
    // receives either party's membership, device evidence or provision.
    String distributionCode(UUID id,UUID env,UUID ownerDevice) throws Exception {
        var i=load(id);
        if (!env.equals(i.get("environment_id")) || !ownerDevice.equals(i.get("owner_device"))
                || !"active".equals(i.get("state")) || i.get("provision")==null) throw new ForbiddenException();
        return evidence(i,id,false).code();
    }

    private Context evidence(Map<String,Object> i, UUID id, boolean holder) throws Exception {
        if (i.get("recipient")==null) throw new ClientErrorException(409);
        var owner=endpoint(i.get("owner"),i.get("owner_device"));
        var recipient=endpoint(i.get("recipient"),i.get("device"));
        match(i,recipient);
        var seed=JSON.readTree((String)i.get("seed"));
        var binding=List.of(i.get("project_id"),i.get("environment_id"),owner.get("fingerprint"),id,
                i.get("issuer"),i.get("subject"),Objects.toString(i.get("organization_id"),"direct"),
                i.get("recipient"),recipient.get("root_pin"),i.get("device"),recipient.get("fingerprint"),
                "consume","1",hash(seed.get("payload")));
        var code=hash(List.of(VERSION,"verify",binding));
        var data=new LinkedHashMap<String,Object>();
        data.put("binding",binding);
        data.put("owner",contact(owner));
        data.put("recipient",contact(recipient));
        if (holder || i.get("provision")!=null) {
            data.put("seed",seed);
            if (i.get("verification")!=null) data.put("verification",JSON.readTree((String)i.get("verification")));
            if (i.get("approval")!=null) data.put("approval",JSON.readTree((String)i.get("approval")));
            if (i.get("provision")!=null) data.put("grant",JSON.readTree((String)i.get("provision")));
        }
        return new Context(data,holder,(String)i.get("state"),code);
    }

    @GET @Path("{id}")
    public Object evidence(@PathParam("id") UUID id) throws Exception {
        return context(id,db.actor(selected)).data();
    }

    @POST @Path("{id}/{action:verify|approve|provision|ack}") @Consumes(APPLICATION_JSON)
    public void transition(@PathParam("id") UUID id,@PathParam("action") String action,JsonNode input) throws Exception {
        var actor=db.actor(selected);
        var c=context(id,actor);
        if (c.holder()==action.equals("ack")) throw new ForbiddenException();
        if (input==null || !input.isObject() || input.size()!=(action.equals("provision")?2:1))
            throw new BadRequestException();
        var signer=(JsonNode)c.data().get(c.holder()?"owner":"recipient");
        switch(action) {
            case "verify" -> {
                signature(signer,input,VERSION,"verify",c.code());
                db.update("UPDATE project_invite SET verification=?::jsonb,state='verified' WHERE id=? AND state='accepted'",
                        input.get("signature").toString(),id);
            }
            case "approve" -> {
                signature(signer,input,VERSION,"approve",c.code());
                db.update("UPDATE project_invite SET approval=?::jsonb,state='approved' WHERE id=? AND state='verified'",
                        input.get("signature").toString(),id);
            }
            case "provision" -> {
                signature(signer,input,VERSION,"provision",c.code(),blob(input,"envelope"));
                db.update("UPDATE project_invite SET provision=?::jsonb,state='provisioned' WHERE id=? AND state='approved'",
                        input.toString(),id);
            }
            case "ack" -> {
                signature(signer,input,VERSION,"ack",c.code());
                if (c.state().equals("active")) return;
                db.update("""
                        UPDATE project_invite SET acknowledgment=?::jsonb,state='active'
                        WHERE id=? AND state='provisioned'
                        """,input.get("signature").toString(),id);
            }
            default -> throw new BadRequestException();
        }
        db.event(actor,action,id);
    }
}
