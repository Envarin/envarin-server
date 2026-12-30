package io.envarin.server;

import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;
import org.eclipse.microprofile.jwt.JsonWebToken;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

@Path("/v1/projects/{project}/environments/{environment}/deliveries/{slot}")
@RequestScoped
@Authenticated
@Produces(APPLICATION_JSON)
public class DeliveryResource {
    @Inject JsonWebToken token;
    @Inject DataSource database;
    @Inject MemberAccess access;

    @PathParam("project") UUID project;
    @PathParam("environment") UUID environment;
    @PathParam("slot") UUID slot;

    @PUT
    @Consumes(APPLICATION_JSON)
    @Transactional(rollbackOn = SQLException.class)
    public Response publish(@HeaderParam("X-Envarin-Relationship") List<String> relationship, byte[] input)
            throws SQLException {
        return handle(relationship, "publish", input);
    }

    @GET
    @Transactional(rollbackOn = SQLException.class)
    public Response consume(@HeaderParam("X-Envarin-Relationship") List<String> relationship) throws SQLException {
        return handle(relationship, "consume", null);
    }

    private static Response reply(int code, byte[] data) {
        return Response.status(code).header("Cache-Control", "no-store")
                .header("X-Content-Type-Options", "nosniff").entity(data).build();
    }

    private Response handle(List<String> values, String action, byte[] input) throws SQLException {
        if (values == null || values.size() != 1) return reply(400, null);
        var selected = values.getFirst();
        if (!selected.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) {
            return reply(400, null);
        }
        var relationship = UUID.fromString(selected);
        if (!(token.getClaim("azp") instanceof String client) || client.isBlank()
                || token.getSubject() == null || token.getSubject().isBlank()) return reply(403, null);
        boolean scoped = token.getClaim("scope") instanceof String scope
                && Arrays.asList(scope.split(" ")).contains("envarin." + action);
        try (var connection = database.getConnection()) {
            if (MemberAccess.interactiveClient(client)) {
                scoped = scoped && access.active(connection, relationship) != null;
            }
            var pins = scoped ? authorize(connection, relationship, client, action) : null;
            Response result;
            if (pins == null) result = reply(403, null);
            else if (action.equals("publish")) result = publishOnce(connection, pins, input);
            else result = read(connection);
            try (var log = connection.prepareStatement("""
                    INSERT INTO delivery_event
                      (slot_id, project_id, environment_id, relationship_id, issuer, subject, client_id, action, outcome)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {
                log.setObject(1, slot);
                log.setObject(2, project);
                log.setObject(3, environment);
                log.setObject(4, relationship);
                log.setString(5, token.getIssuer());
                log.setString(6, token.getSubject());
                log.setString(7, client);
                log.setString(8, action);
                log.setInt(9, result.getStatus());
                log.executeUpdate();
            }
            return result;
        }
    }

    private record Pins(String source, String target) {}

    private Pins authorize(Connection connection, UUID relationship, String client, String action) throws SQLException {
        // Keep both rows locked until the operation and its event commit together.
        try (var query = connection.prepareStatement("""
                SELECT s.source_pin, s.target_pin
                FROM delivery_slot s JOIN delivery_grant g ON g.slot_id = s.id
                WHERE s.id = ? AND s.project_id = ? AND s.environment_id = ? AND s.enabled
                  AND g.relationship_id = ? AND g.issuer = ? AND g.subject = ? AND g.client_id = ?
                  AND g.action = ? AND g.revoked_at IS NULL AND g.expires_at > clock_timestamp()
                FOR SHARE OF s, g
                """)) {
            query.setObject(1, slot);
            query.setObject(2, project);
            query.setObject(3, environment);
            query.setObject(4, relationship);
            query.setString(5, token.getIssuer());
            query.setString(6, token.getSubject());
            query.setString(7, client);
            query.setString(8, action);
            try (var rows = query.executeQuery()) {
                return rows.next() ? new Pins(rows.getString(1), rows.getString(2)) : null;
            }
        }
    }

    private Response publishOnce(Connection connection, Pins pins, byte[] input) throws SQLException {
        if (!Transcript.accepts(input, pins.source(), pins.target())) return reply(422, null);
        try (var insert = connection.prepareStatement("""
                INSERT INTO delivery (slot_id, transcript) VALUES (?, ?) ON CONFLICT DO NOTHING
                """)) {
            insert.setObject(1, slot);
            insert.setBytes(2, input);
            return reply(insert.executeUpdate() == 1 ? 201 : 409, null);
        }
    }

    private Response read(Connection connection) throws SQLException {
        try (var select = connection.prepareStatement("SELECT transcript FROM delivery WHERE slot_id = ?")) {
            select.setObject(1, slot);
            try (var rows = select.executeQuery()) {
                return rows.next() ? reply(200, rows.getBytes(1)) : reply(404, null);
            }
        }
    }
}
