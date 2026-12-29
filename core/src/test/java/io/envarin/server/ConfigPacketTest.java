package io.envarin.server;

import jakarta.ws.rs.BadRequestException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ConfigPacketTest {
    @Test
    void requiresCanonicalExplicitRights() {
        assertEquals(List.of("config.read", "secret.name", "secret.write"),
                ConfigPacket.rights("config.read,secret.name,secret.write"));
        for (String invalid : List.of("", "secret.*", "config.read,", "secret.write,secret.write",
                "config.read, secret.read", "secret.name,config.read")) {
            assertThrows(BadRequestException.class, () -> ConfigPacket.rights(invalid));
        }
    }

    @Test
    void requiresFullReadPermissionForExport() {
        assertEquals(3, ConfigPacket.rights("config.read,export,secret.read").size());
        for (String invalid : List.of("export", "config.read,export", "export,secret.read",
                "config.read,export,secret.name")) {
            assertThrows(BadRequestException.class, () -> ConfigPacket.rights(invalid));
        }
    }

    @Test
    void rejectsMalformedPacketsBeforeSignatureVerification() {
        for (String invalid : List.of("", "null", "[]", "{\"value\":\"example\"}", "{} {}",
                "{\"context\":[],\"context\":[],\"envelope\":{},\"signature\":{}}",
                "{\"context\":[1],\"envelope\":{},\"signature\":{}}")) {
            assertThrows(BadRequestException.class, () ->
                    ConfigPacket.verify(invalid.getBytes(StandardCharsets.UTF_8), "view", 7, null));
        }
        assertThrows(BadRequestException.class, () ->
                ConfigPacket.verify(new byte[80001], "revision", 6, null));
    }
}
