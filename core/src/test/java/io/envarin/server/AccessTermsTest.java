package io.envarin.server;

import jakarta.ws.rs.BadRequestException;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AccessTermsTest {
    @Test void deadlinesArePairedAndBounded() {
        assertTrue(new AdminResource.ProjectInvite(null,null,null,null,null).valid());
        assertTrue(new AdminResource.ProjectInvite(null,null,1,1,null).valid());
        assertTrue(new AdminResource.ProjectInvite(null,null,720,3650,null).valid());
        for (Integer h:new Integer[]{null,0,721})
            assertFalse(new AdminResource.ProjectInvite(null,null,h,30,null).valid());
        for (Integer d:new Integer[]{null,0,3651})
            assertFalse(new AdminResource.ProjectInvite(null,null,24,d,null).valid());
    }

    @Test void comparisonRequiresNamesButNeverImpliesExport() {
        assertThrows(BadRequestException.class,()->ConfigPacket.rights("config.read,history.read"));
        assertEquals(3,ConfigPacket.rights("config.read,delivery.read,history.read").size());
        assertThrows(BadRequestException.class,()->ConfigPacket.rights("config.read,deployment.confirm,secret.read"));
        assertEquals(4,ConfigPacket.rights("config.read,deployment.confirm,export,secret.read").size());
        assertThrows(BadRequestException.class,()->ConfigPacket.rights("delivery.read"));
        assertEquals(2,ConfigPacket.rights("config.read,delivery.read").size());
        assertThrows(BadRequestException.class,()->ConfigPacket.rights("secret.compare"));
        assertThrows(BadRequestException.class,()->ConfigPacket.rights("export,secret.compare,secret.name"));
        assertEquals(2,ConfigPacket.rights("secret.compare,secret.name").size());
    }
}
