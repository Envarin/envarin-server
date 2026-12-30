package io.envarin.server;

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.jwt.JsonWebToken;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.UUID;

@RequestScoped
class MemberAccess {
    static boolean interactiveClient(Object client) {
        return "envarin-cli".equals(client) || "envarin-web".equals(client);
    }
    @Inject JsonWebToken token;

    boolean interactive() {
        return interactiveClient(token.getClaim("azp"))
                && token.getTokenID() != null && !token.getTokenID().isBlank()
                && token.getClaim("scope") instanceof String scope
                && Arrays.asList(scope.split(" ")).contains("envarin.interactive");
    }

    String login() {
        return MemberProof.digest((token.getIssuer() + "\0" + token.getSubject() + "\0" + token.getTokenID())
                .getBytes(StandardCharsets.UTF_8));
    }

    // Lock membership and its parent separately because a direct relationship has no parent.
    String pin(Connection db, UUID relationship) throws SQLException {
        if (!interactive()) return null;
        try (var stmt = db.prepareStatement("""
                SELECT root_pin, organization_id FROM membership
                WHERE id=? AND issuer=? AND subject=? AND suspended_at IS NULL
                    AND expires_at > clock_timestamp() FOR SHARE
                """)) {
            stmt.setObject(1, relationship);
            stmt.setString(2, token.getIssuer());
            stmt.setString(3, token.getSubject());
            try (var row = stmt.executeQuery()) {
                if (!row.next()) return null;
                if (row.getObject(2) != null) {
                    try (var org = db.prepareStatement(
                            "SELECT id FROM organization WHERE id=? AND suspended_at IS NULL FOR SHARE")) {
                        org.setObject(1, row.getObject(2));
                        try (var valid = org.executeQuery()) {
                            if (!valid.next()) return null;
                        }
                    }
                }
                return row.getString(1);
            }
        }
    }

    UUID active(Connection db, UUID relationship) throws SQLException {
        if (pin(db, relationship) == null) return null;
        try (var stmt = db.prepareStatement("""
                SELECT d.id FROM selected_identity s JOIN member_device d
                  ON d.membership_id=s.membership_id AND d.id=s.device_id
                WHERE s.login_id=? AND s.membership_id=? AND s.expires_at>clock_timestamp()
                  AND d.revoked_at IS NULL FOR SHARE OF d,s
                """)) {
            stmt.setString(1, login());
            stmt.setObject(2, relationship);
            try (var row = stmt.executeQuery()) {
                return row.next() ? row.getObject(1, UUID.class) : null;
            }
        }
    }
}
