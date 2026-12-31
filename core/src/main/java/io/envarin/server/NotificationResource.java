package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import io.quarkus.security.Authenticated;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Response;

import java.sql.SQLException;
import java.util.*;

import static jakarta.ws.rs.core.MediaType.APPLICATION_JSON;

@Path("/v1/notifications")
@Authenticated
@Produces(APPLICATION_JSON)
@RequestScoped
@Transactional(rollbackOn = Exception.class)
public class NotificationResource {
    @Inject AdminDb db;
    @HeaderParam("X-Envarin-Relationship") List<String> selected;
    private static final List<String> TOPICS = List.of("proposals","approvals","publication","access","deployment","checks");

    private Map<String,Object> routes(AdminDb.Actor actor) throws SQLException {
        var result = new HashMap<String,Object>();
        for (var row : db.rows("""
                SELECT channel,binding FROM notification_channel
                WHERE membership_id=? AND device_id=? AND live_until>now()
                """,actor.membership(),actor.device())) {
            result.put((String)row.get("channel"),row.get("binding"));
        }
        return result;
    }

    @GET
    public Response inbox() throws SQLException {
        var actor = db.actor(selected);
        var settings = db.rows("""
                SELECT topics,lead_days AS days,email,webhook FROM notification_preferences
                WHERE membership_id=? AND device_id=?
                """,actor.membership(),actor.device());
        var prefs = settings.isEmpty() ? new HashMap<String,Object>() : settings.getFirst();
        if (settings.isEmpty()) {
            prefs.put("days",7);
            prefs.put("topics",TOPICS);
        } else {
            var topics = (String)prefs.get("topics");
            prefs.put("topics",topics.isEmpty() ? List.of() : List.of(topics.split(",")));
        }
        var rows = db.rows("""
                SELECT notice,topic,kind,ref,invite,recipient_name,env,environment,project_id,project,set_id,revision,seen,
                    floor(extract(epoch FROM stamp))::bigint AS recorded,
                    floor(extract(epoch FROM deadline))::bigint AS deadline,
                    ceil(extract(epoch FROM wake))::bigint AS wake
                FROM notification_inbox WHERE membership_id=? AND device_id=?
                ORDER BY coalesce(wake>now(),false),seen,
                    CASE WHEN deadline<=now()+interval '24 hours' THEN 0
                         WHEN kind IN ('review','publish','proposal','confirm','outdated','release') THEN 1
                         WHEN deadline IS NOT NULL THEN 2 ELSE 3 END,
                    deadline ASC NULLS LAST,stamp DESC,notice
                """,actor.membership(),actor.device());
        return Response.ok(Map.of("membership",actor.membership(),"device",actor.device(),
                "settings",prefs,"routes",routes(actor),"items",rows))
                .header("Cache-Control","no-store").build();
    }

    // Only opaque, currently provisioned bindings are accepted. The client
    // cannot supply a destination or change another device's subscriptions.
    private static UUID binding(JsonNode input,Map<String,Object> available,String channel) {
        var value = input.path(channel);
        if (value.isNull()) return null;
        if (!value.isTextual()) throw new BadRequestException();
        var binding = AdminDb.id(value.textValue());
        if (!binding.equals(available.get(channel))) throw new ClientErrorException(409);
        return binding;
    }

    @PUT @Path("preferences") @Consumes(APPLICATION_JSON)
    public void preferences(JsonNode input) throws SQLException {
        var actor = db.actor(selected);
        if (input==null || !input.isObject() || input.size()!=4 || !input.path("topics").isArray()
                || !input.path("days").isInt() || !Set.of(1,7,14,30).contains(input.get("days").intValue()))
            throw new BadRequestException();
        var topics = new TreeSet<String>();
        for (var topic : input.get("topics")) {
            if (!topic.isTextual() || !TOPICS.contains(topic.textValue()) || !topics.add(topic.textValue()))
                throw new BadRequestException();
        }
        var available = routes(actor);
        db.update("""
                INSERT INTO notification_preferences(membership_id,device_id,topics,lead_days,email,webhook)
                VALUES (?,?,?,?,?,?) ON CONFLICT (membership_id,device_id) DO UPDATE SET
                    topics=excluded.topics,lead_days=excluded.lead_days,email=excluded.email,webhook=excluded.webhook
                """,actor.membership(),actor.device(),String.join(",",topics),input.get("days").intValue(),
                binding(input,available,"email"),binding(input,available,"webhook"));
    }

    @POST @Path("{notice}/{action}")
    public void acknowledge(@PathParam("notice") String notice,@PathParam("action") String action) throws SQLException {
        var actor = db.actor(selected);
        if (!notice.matches("[a-f0-9]{64}")) throw new BadRequestException();
        int hours = switch (action) {
            case "read","unread" -> 0;
            case "hour" -> 1;
            case "tomorrow" -> 24;
            default -> throw new BadRequestException();
        };
        db.update("""
                INSERT INTO notification_state(membership_id,device_id,notice,seen,wake)
                SELECT membership_id,device_id,notice,?,now()+make_interval(hours=>nullif(?,0))
                FROM notification_inbox WHERE membership_id=? AND device_id=? AND notice=?
                ON CONFLICT (membership_id,device_id,notice) DO UPDATE
                SET seen=excluded.seen,wake=excluded.wake,updated=now()
                ""","read".equals(action),hours,actor.membership(),actor.device(),notice);
    }
}
