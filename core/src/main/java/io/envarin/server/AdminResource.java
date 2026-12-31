package io.envarin.server;

import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import org.eclipse.microprofile.jwt.JsonWebToken;

import java.sql.SQLException;
import java.util.*;

import static io.envarin.server.AdminDb.*;
import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

@Path("/v1/admin")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn=SQLException.class)
public class AdminResource {
    @Inject AdminDb db;
    @Inject MemberAccess access;
    @Inject JsonWebToken token;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;

    @org.eclipse.microprofile.config.inject.ConfigProperty(name="envarin.membership-days",defaultValue="30")
    int membershipDays;

    public record ProjectInvite(String subject, UUID organization, Integer acceptHours, Integer accessDays, UUID replaceSupplier) {
        boolean valid() {
            return (acceptHours==null && accessDays==null) ||
                (acceptHours!=null && accessDays!=null && acceptHours>=1 && acceptHours<=720
                    && accessDays>=1 && accessDays<=3650);
        }
    }

    public record NewIdentity(String name, String rootPin) {}
    public record Invite(String subject, UUID organization) {}
    public record Label(String name) {}

    private UUID account() {
        if (!access.interactive()) throw new ForbiddenException();
        return id(token.getSubject());
    }

    @GET @Path("account")
    public Object who() {
        return Map.of("subject",account(),"issuer",token.getIssuer());
    }

    private UUID register(NewIdentity input, UUID organization) throws SQLException {
        account();
        if (input==null || input.rootPin()==null || !input.rootPin().matches("[A-Za-z0-9+/]{43}=")
                || !Base64.getEncoder().encodeToString(Base64.getDecoder().decode(input.rootPin())).equals(input.rootPin()))
            throw new BadRequestException();
        if (membershipDays<1 || membershipDays>3650) throw new IllegalStateException();
        UUID membership=UUID.randomUUID();
        db.update("""
                INSERT INTO membership(id,issuer,subject,organization_id,display_name,root_pin,expires_at)
                VALUES (?,?,?,?,?,?,now()+?*interval '24 hours') ON CONFLICT DO NOTHING
                """,membership,token.getIssuer(),token.getSubject(),organization,name(input.name()),input.rootPin(),membershipDays);
        db.event(null,"register",membership);
        return membership;
    }

    @POST @Path("personal") @Consumes(APPLICATION_JSON)
    public Object personal(NewIdentity input) throws SQLException {
        return Map.of("membership",register(input,null));
    }

    @POST @Path("organizations") @Consumes(APPLICATION_JSON)
    public Object create(NewIdentity input) throws SQLException {
        account();
        if (input==null) throw new BadRequestException();
        UUID org=UUID.randomUUID();
        db.update("INSERT INTO organization(id,display_name) VALUES (?,?)",org,name(input.name()));
        UUID membership=register(input,org);
        db.update("INSERT INTO organization_owner VALUES (?,?)",org,membership);
        db.event(null,"create-organization",org);
        return Map.of("organization",org,"membership",membership);
    }

    @GET @Path("organizations/{org}/members")
    public Object members(@PathParam("org") UUID org) throws SQLException {
        var actor=db.actor(selected);
        db.owner(actor,org);
        return db.rows("""
                SELECT id,subject,display_name,suspended_at IS NOT NULL AS suspended
                FROM membership WHERE organization_id=? ORDER BY display_name
                """,org);
    }

    @DELETE @Path("organizations/{org}/members/{member}")
    public void remove(@PathParam("org") UUID org,@PathParam("member") UUID member) throws SQLException {
        var actor=db.actor(selected);
        db.owner(actor,org);
        if (actor.membership().equals(member)) throw new ForbiddenException();
        db.update("UPDATE membership SET suspended_at=now() WHERE id=? AND organization_id=? AND suspended_at IS NULL",
                member,org);
        db.event(actor,"suspend-member",member);
    }

    @POST @Path("organizations/{org}/invitations") @Consumes(APPLICATION_JSON)
    public Object inviteMember(@PathParam("org") UUID org,Invite input) throws SQLException {
        var actor=db.actor(selected);
        db.owner(actor,org);
        if(input==null || input.organization()!=null || account().equals(id(input.subject()))) throw new BadRequestException();
        UUID invitation=UUID.randomUUID();
        db.update("INSERT INTO organization_invite(id,organization_id,issuer,subject) VALUES (?,?,?,?)",
                invitation,org,token.getIssuer(),id(input.subject()));
        db.event(actor,"invite-member",invitation);
        return Map.of("id",invitation);
    }

    @GET @Path("joins")
    public Object joins() throws SQLException {
        return db.rows("""
                SELECT i.id,o.id AS organization,o.display_name FROM organization_invite i
                JOIN organization o ON o.id=i.organization_id WHERE i.issuer=? AND i.subject=?
                AND i.expires_at>now() AND i.accepted_by IS NULL AND i.revoked_at IS NULL AND o.suspended_at IS NULL
                """,token.getIssuer(),account());
    }

    @POST @Path("joins/{invitation}") @Consumes(APPLICATION_JSON)
    public Object join(@PathParam("invitation") UUID invitation,NewIdentity input) throws SQLException {
        UUID org=(UUID) db.one("""
                SELECT i.organization_id FROM organization_invite i JOIN organization o ON o.id=i.organization_id
                WHERE i.id=? AND i.issuer=? AND i.subject=? AND i.expires_at>clock_timestamp()
                AND i.accepted_by IS NULL AND i.revoked_at IS NULL AND o.suspended_at IS NULL FOR UPDATE OF i
                """,invitation,token.getIssuer(),account()).get("organization_id");
        UUID membership=register(input,org);
        db.update("UPDATE organization_invite SET accepted_by=? WHERE id=?",membership,invitation);
        db.event(null,"join",invitation);
        return Map.of("membership",membership,"organization",org);
    }

    @DELETE @Path("organizations/{org}/invitations/{invite}")
    public void cancel(@PathParam("org") UUID org,@PathParam("invite") UUID invite) throws SQLException {
        var actor=db.actor(selected);
        db.owner(actor,org);
        db.update("""
                UPDATE organization_invite SET revoked_at=now() WHERE id=? AND organization_id=?
                AND revoked_at IS NULL AND accepted_by IS NULL
                """,invite,org);
        db.event(actor,"cancel-join",invite);
    }

    @PUT @Path("device-name") @Consumes(APPLICATION_JSON)
    public void deviceName(Label input) throws SQLException {
        var actor=db.actor(selected);
        if (input==null) throw new BadRequestException();
        db.update("UPDATE member_device SET display_name=? WHERE id=? AND membership_id=? AND revoked_at IS NULL",
                name(input.name()),actor.device(),actor.membership());
    }

    // Only the owner's own members and contacts who have already accepted an
    // invitation are searchable. Do not expose a cross-tenant user directory.
    @GET @Path("contacts")
    public Object contacts() throws SQLException {
        var a=db.actor(selected);
        return db.rows("""
                SELECT DISTINCT m.display_name AS recipient_name,m.subject,m.organization_id,
                    org.display_name AS organization_name,t.label AS organization_alias
                FROM organization_owner own JOIN membership m ON
                  (m.organization_id=own.organization_id OR EXISTS (
                     SELECT FROM project p JOIN project_environment e ON e.project_id=p.id
                     JOIN project_invite i ON i.environment_id=e.id
                     WHERE p.organization_id=own.organization_id AND p.archived_at IS NULL
                       AND i.recipient=m.id AND i.state<>'revoked' AND i.expires_at>clock_timestamp()))
                LEFT JOIN organization org ON org.id=m.organization_id
                LEFT JOIN contact_alias t ON t.owner_id=own.membership_id AND t.target_id=m.organization_id
                WHERE own.membership_id=? AND m.issuer=? AND m.subject<>? AND m.suspended_at IS NULL
                  AND m.expires_at>clock_timestamp() AND org.suspended_at IS NULL
                ORDER BY recipient_name
                """,a.membership(),token.getIssuer(),token.getSubject());
    }

    @PUT @Path("aliases/{invite}") @Consumes(APPLICATION_JSON)
    public void alias(@PathParam("invite") UUID invite,Label input) throws SQLException {
        var a=db.actor(selected);
        if(input==null) throw new BadRequestException();
        var org=db.one("""
                SELECT i.organization_id FROM project_invite i JOIN project_environment e ON e.id=i.environment_id
                JOIN project p ON p.id=e.project_id JOIN organization_owner o ON o.organization_id=p.organization_id
                WHERE i.id=? AND o.membership_id=? AND p.archived_at IS NULL AND i.organization_id IS NOT NULL
                """,invite,a.membership()).get("organization_id");
        if ("".equals(input.name())) {
            db.rows("DELETE FROM contact_alias WHERE owner_id=? AND target_id=? RETURNING target_id",a.membership(),org);
        } else {
            db.update("""
                    INSERT INTO contact_alias(owner_id,target_id,label) VALUES (?,?,?)
                    ON CONFLICT(owner_id,target_id) DO UPDATE SET label=excluded.label
                    """,a.membership(),org,name(input.name()));
        }
    }

    @GET @Path("projects")
    public Object projects() throws SQLException {
        return db.rows("""
                SELECT p.id,p.name,p.organization_id,p.archived_at IS NOT NULL AS archived
                FROM project p JOIN organization_owner o USING(organization_id)
                WHERE o.membership_id=? ORDER BY name
                """,db.actor(selected).membership());
    }

    @POST @Path("organizations/{org}/projects") @Consumes(APPLICATION_JSON)
    public Object createProject(@PathParam("org") UUID org,Label label) throws SQLException {
        var actor=db.actor(selected);
        db.owner(actor,org);
        if (label==null) throw new BadRequestException();
        UUID project=UUID.randomUUID();
        db.update("INSERT INTO project(id,organization_id,name) VALUES (?,?,?)",project,org,name(label.name()));
        db.event(actor,"create-project",project);
        return Map.of("id",project);
    }

    private Actor project(UUID project) throws SQLException {
        var actor=db.actor(selected);
        db.one("""
                SELECT p.id FROM project p JOIN organization_owner o USING(organization_id)
                WHERE p.id=? AND o.membership_id=? AND p.archived_at IS NULL FOR SHARE OF p
                """,project,actor.membership());
        return actor;
    }

    @DELETE @Path("projects/{project}")
    public void archive(@PathParam("project") UUID project) throws SQLException {
        var actor=db.actor(selected);
        db.update("""
                UPDATE project p SET archived_at=now() FROM organization_owner o
                WHERE p.organization_id=o.organization_id AND p.id=? AND o.membership_id=? AND p.archived_at IS NULL
                """,project,actor.membership());
        db.event(actor,"archive-project",project);
    }

    @GET @Path("projects/{project}/environments")
    public Object environments(@PathParam("project") UUID project) throws SQLException {
        project(project);
        return db.rows("SELECT id,name,seed IS NOT NULL AS initialized FROM project_environment WHERE project_id=?",project);
    }

    @POST @Path("projects/{project}/environments") @Consumes(APPLICATION_JSON)
    public Object environment(@PathParam("project") UUID project,Label label) throws SQLException {
        var actor=project(project);
        if (label==null) throw new BadRequestException();
        if (Boolean.TRUE.equals(db.one("SELECT continuity IS NOT NULL OR recovery_required AS protected FROM project WHERE id=?",project).get("protected")))
            throw new ClientErrorException(412);
        UUID environment=UUID.randomUUID();
        db.update("""
                INSERT INTO project_environment(id,project_id,name,owner_device) VALUES (?,?,?,?)
                ON CONFLICT DO NOTHING
                """,environment,project,name(label.name()),actor.device());
        db.event(actor,"create-environment",environment);
        return Map.of("id",environment);
    }

    @POST @Path("environments/{env}/invitations") @Consumes(APPLICATION_JSON)
    public Object invite(@PathParam("env") UUID env,ProjectInvite input) throws SQLException {
        var actor=db.actor(selected);
        if (input==null || !input.valid() || account().equals(id(input.subject()))) throw new BadRequestException();
        db.one("""
                SELECT e.id FROM project_environment e JOIN project p ON e.project_id=p.id
                JOIN organization_owner o USING(organization_id)
                WHERE e.id=? AND o.membership_id=? AND e.owner_device=? AND e.seed IS NOT NULL
                  AND p.archived_at IS NULL FOR UPDATE OF e FOR SHARE OF p
                """,env,actor.membership(),actor.device());
        if (input.organization()!=null) db.one("SELECT id FROM organization WHERE id=? AND suspended_at IS NULL",input.organization());
        UUID retiring=input.replaceSupplier();
        if (retiring!=null) {
            if (input.organization()==null || retiring.equals(input.organization())) throw new BadRequestException();
            db.lockReview(env);
            var routes=db.rows("""
                    SELECT id FROM project_invite WHERE environment_id=? AND organization_id=?
                    AND state<>'revoked' ORDER BY id FOR UPDATE
                    """,env,retiring);
            if (routes.isEmpty()) throw new ClientErrorException(409);
            for (var route:routes) db.retireRoute(actor,(UUID)route.get("id"));
        }
        UUID invite=UUID.randomUUID();
        db.update("""
                INSERT INTO project_invite(id,environment_id,issuer,subject,organization_id,expires_at,accept_until,access_days)
                VALUES (?,?,?,?,?,now()+coalesce(?::int,24)*interval '1 hour',now()+?::int*interval '1 hour',?)
                """,invite,env,token.getIssuer(),id(input.subject()),input.organization(),
                input.acceptHours(),input.acceptHours(),input.accessDays());
        db.event(actor,"invite",invite);
        return Map.of("id",invite);
    }
}
