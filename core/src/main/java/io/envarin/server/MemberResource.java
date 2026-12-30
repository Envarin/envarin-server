package io.envarin.server;

import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;
import org.eclipse.microprofile.jwt.JsonWebToken;

import javax.sql.DataSource;
import java.io.IOException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.*;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

@Path("/v1/me")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn = SQLException.class)
public class MemberResource {
    @Inject MemberAccess access;
    @Inject JsonWebToken token;
    @Inject DataSource database;
    private static final SecureRandom RANDOM = new SecureRandom();

    private static Response reply(int code, Object data) {
        return Response.status(code).header("Cache-Control", "no-store").entity(data).build();
    }

    @GET
    public Response memberships() throws SQLException {
        if (!access.interactive()) return reply(403, null);
        try (var db = database.getConnection(); var query = db.prepareStatement("""
                SELECT m.id, m.display_name, o.id, o.display_name, m.root_pin,
                       EXISTS (SELECT 1 FROM organization_owner own WHERE own.membership_id=m.id
                               AND own.organization_id=m.organization_id)
                FROM membership m LEFT JOIN organization o ON o.id=m.organization_id
                WHERE m.issuer=? AND m.subject=? AND m.suspended_at IS NULL AND o.suspended_at IS NULL
                  AND m.expires_at>clock_timestamp() ORDER BY m.id
                """)) {
            query.setString(1, token.getIssuer());
            query.setString(2, token.getSubject());
            var identities = new ArrayList<Object>();
            try (var rows = query.executeQuery()) {
                while (rows.next()) {
                    var id = rows.getObject(1, UUID.class);
                    identities.add(Map.of("id", id, "name", rows.getString(2),
                            "organizationId", Objects.toString(rows.getObject(3), ""),
                            "organization", Objects.toString(rows.getString(4), ""),
                            "rootPin", rows.getString(5), "owner", rows.getBoolean(6), "active", access.active(db, id) != null));
                }
            }
            return reply(200, identities);
        }
    }

    @POST @Path("/{relationship}/challenges/{purpose:enroll|activate}")
    public Response challenge(@PathParam("relationship") UUID relationship,
                              @PathParam("purpose") String purpose) throws SQLException {
        try (var db = database.getConnection()) {
            if (access.pin(db, relationship) == null) return reply(403, null);
            var bytes = new byte[32];
            RANDOM.nextBytes(bytes);
            String nonce = Base64.getEncoder().encodeToString(bytes);
            try (var issue = db.prepareStatement("""
                    INSERT INTO selection_challenge VALUES (?, ?, ?, ?, clock_timestamp()+interval '2 minutes')
                    ON CONFLICT (login_id) DO UPDATE SET membership_id=excluded.membership_id,
                        nonce=excluded.nonce, purpose=excluded.purpose, expires_at=excluded.expires_at
                    """)) {
                issue.setString(1, access.login());
                issue.setObject(2, relationship);
                issue.setString(3, nonce);
                issue.setString(4, purpose);
                issue.executeUpdate();
            }
            return reply(200, Map.of("nonce",nonce));
        }
    }

    @POST @Path("/{relationship}/select") @Consumes(APPLICATION_JSON)
    public Response select(@PathParam("relationship") UUID relationship, byte[] raw) throws SQLException {
        try (var db = database.getConnection()) {
            String pin = access.pin(db, relationship);
            if (pin == null) return reply(403, null);
            MemberProof evidence;
            boolean enroll;
            try (var consume = db.prepareStatement("""
                    DELETE FROM selection_challenge WHERE login_id=? AND membership_id=?
                      AND expires_at>clock_timestamp() RETURNING purpose, nonce
                    """)) {
                consume.setString(1, access.login());
                consume.setObject(2, relationship);
                try (var challenge = consume.executeQuery()) {
                    if (!challenge.next()) return reply(403, null);
                    String purpose = challenge.getString(1);
                    enroll = "enroll".equals(purpose);
                    evidence = MemberProof.check(raw, purpose, relationship, challenge.getString(2), pin);
                } catch (IOException | IllegalArgumentException e) {
                    return reply(403, null);
                }
            }
            UUID device = bind(db, relationship, evidence, enroll);
            if (device == null) return reply(403, null);
            try (var select = db.prepareStatement("""
                    INSERT INTO selected_identity VALUES (?, ?, ?, to_timestamp(?))
                    ON CONFLICT (login_id) DO UPDATE SET membership_id=excluded.membership_id,
                        device_id=excluded.device_id, expires_at=excluded.expires_at
                    """)) {
                select.setString(1, access.login());
                select.setObject(2, relationship);
                select.setObject(3, device);
                select.setLong(4, token.getExpirationTime());
                select.executeUpdate();
            }
            return reply(enroll ? 201 : 200, Map.of("relationship",relationship,
                    "device",device,"fingerprint",evidence.fingerprint()));
        }
    }

    private UUID bind(Connection db, UUID relationship, MemberProof proof, boolean enroll) throws SQLException {
        if (enroll) {
            UUID id = UUID.randomUUID();
            try (var insert = db.prepareStatement("""
                    INSERT INTO member_device
                      (id, membership_id, fingerprint, classical_pin, pq_pin, encryption_pin, evidence)
                    VALUES (?, ?, ?, ?, ?, ?, ?::jsonb) ON CONFLICT DO NOTHING
                    """)) {
                insert.setObject(1,id);
                insert.setObject(2,relationship);
                insert.setString(3,proof.fingerprint());
                insert.setString(4,proof.classicalPin());
                insert.setString(5,proof.pqPin());
                insert.setString(6,proof.encryptionPin());
                insert.setString(7,proof.evidence());
                return insert.executeUpdate() == 1 ? id : null;
            }
        }
        try (var check = db.prepareStatement("""
                SELECT id FROM member_device WHERE membership_id=? AND fingerprint=?
                  AND revoked_at IS NULL FOR SHARE
                """)) {
            check.setObject(1, relationship);
            check.setString(2, proof.fingerprint());
            try (var row = check.executeQuery()) {
                return row.next() ? row.getObject(1, UUID.class) : null;
            }
        }
    }

    @GET @Path("/{relationship}/devices")
    public Response devices(@PathParam("relationship") UUID relationship) throws SQLException {
        try (var db = database.getConnection()) {
            var active = access.active(db, relationship);
            if (active == null) return reply(403, null);
            try (var query = db.prepareStatement("""
                    SELECT id, fingerprint, revoked_at IS NOT NULL, display_name FROM member_device
                    WHERE membership_id=? ORDER BY enrolled_at
                    """)) {
                query.setObject(1, relationship);
                var devices = new ArrayList<Object>();
                try (var rows = query.executeQuery()) {
                    while (rows.next()) {
                        var id = rows.getObject(1,UUID.class);
                        devices.add(Map.of("id",id,"fingerprint",rows.getString(2),
                                "revoked",rows.getBoolean(3),"current",active.equals(id),
                                "name",Objects.toString(rows.getString(4),"")));
                    }
                }
                return reply(200,devices);
            }
        }
    }

    @DELETE @Path("/{relationship}/devices/{device}")
    public Response revoke(@PathParam("relationship") UUID relationship,
                           @PathParam("device") UUID device) throws SQLException {
        try (var db = database.getConnection()) {
            if (access.active(db, relationship) == null) return reply(403,null);
            try (var revoke = db.prepareStatement("""
                    UPDATE member_device SET revoked_at=clock_timestamp()
                    WHERE membership_id=? AND id=? AND revoked_at IS NULL
                    """)) {
                revoke.setObject(1,relationship);
                revoke.setObject(2,device);
                return reply(revoke.executeUpdate()==1 ? 204 : 404,null);
            }
        }
    }
}
