package io.envarin.server;

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import org.eclipse.microprofile.jwt.JsonWebToken;

import javax.sql.DataSource;
import java.sql.*;
import java.util.*;

@RequestScoped
class AdminDb {
    @Inject DataSource database;
    @Inject MemberAccess access;
    @Inject JsonWebToken token;

    record Actor(UUID membership, UUID device) {}

    Actor actor(List<String> selected) throws SQLException {
        if (selected == null || selected.size() != 1) throw new BadRequestException();
        UUID membership = id(selected.getFirst());
        try (var connection = database.getConnection()) {
            UUID device = access.active(connection, membership);
            if (device == null) throw new ForbiddenException();
            return new Actor(membership, device);
        }
    }

    static UUID id(String text) {
        try {
            UUID id = UUID.fromString(text);
            if (id.toString().equals(text)) return id;
        } catch (IllegalArgumentException | NullPointerException ignored) {
            // All malformed IDs get the same response.
        }
        throw new BadRequestException();
    }

    static String name(String text) {
        if (text == null || !text.matches("[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,62}")) throw new BadRequestException();
        return text;
    }

    void owner(Actor actor, UUID organization) throws SQLException {
        one("SELECT organization_id FROM organization_owner WHERE organization_id=? AND membership_id=?",
                organization,actor.membership());
    }

    void event(Actor actor, String action, UUID resource) throws SQLException {
        update("""
                INSERT INTO administration_event(issuer,subject,membership_id,device_id,action,resource_id)
                VALUES (?,?,?,?,?,?)
                """,token.getIssuer(),token.getSubject(),actor==null?null:actor.membership(),
                actor==null?null:actor.device(),action,resource);
    }

    // Take the V12 review_guard lock before locking invitations or grants.
    // The automatic suspension sweep uses this order too.
    void lockReview(UUID env) throws SQLException {
        one("SELECT pg_advisory_xact_lock(hashtextextended(?,12)) AS locked",env.toString());
    }

    // Retire the entire route, including pending invitations and reviewer mandates.
    void retireRoute(Actor actor, UUID invite) throws SQLException {
        update("UPDATE project_invite SET state='revoked',provision=NULL WHERE id=? AND state<>'revoked'",invite);
        rows("UPDATE config_grant SET revoked_at=clock_timestamp() WHERE invitation=? AND revoked_at IS NULL RETURNING set_id",invite);
        rows("UPDATE change_reviewer SET removed_at=clock_timestamp() WHERE invitation=? AND removed_at IS NULL RETURNING id",invite);
        event(actor,"revoke",invite);
    }

    void update(String sql, Object... args) throws SQLException {
        try (var connection = database.getConnection(); var stmt = connection.prepareStatement(sql)) {
            for (int i=0;i<args.length;i++) stmt.setObject(i+1,args[i]);
            if (stmt.executeUpdate()!=1) throw new ClientErrorException(409);
        }
    }

    Map<String,Object> one(String sql, Object... args) throws SQLException {
        var result = rows(sql,args);
        if (result.size()!=1) throw new ForbiddenException();
        return result.getFirst();
    }

    List<Map<String,Object>> rows(String sql, Object... args) throws SQLException {
        try (var connection = database.getConnection(); var stmt = connection.prepareStatement(sql)) {
            for (int i=0;i<args.length;i++) stmt.setObject(i+1,args[i]);
            try (var rs=stmt.executeQuery()) {
                var result = new ArrayList<Map<String,Object>>();
                var columns = rs.getMetaData();
                while (rs.next()) {
                    var row = new LinkedHashMap<String,Object>();
                    for (int i=1;i<=columns.getColumnCount();i++)
                        row.put(columns.getColumnLabel(i),rs.getObject(i));
                    result.add(row);
                }
                return result;
            }
        }
    }
}
