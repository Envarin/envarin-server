package io.envarin.server;

import jakarta.ws.rs.BadRequestException;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AccessTermsTest {
    @Test void deadlinesArePairedAndBounded() {
        assertTrue(new AdminResource.ProjectInvite(null,null,null,null).valid());
        assertTrue(new AdminResource.ProjectInvite(null,null,1,1).valid());
        assertTrue(new AdminResource.ProjectInvite(null,null,720,3650).valid());
        for (Integer h:new Integer[]{null,0,721})
            assertFalse(new AdminResource.ProjectInvite(null,null,h,30).valid());
        for (Integer d:new Integer[]{null,0,3651})
            assertFalse(new AdminResource.ProjectInvite(null,null,24,d).valid());
    }

    @Test void comparisonRequiresNamesButNeverImpliesExport() {
        assertThrows(BadRequestException.class,()->ConfigPacket.rights("secret.compare"));
        assertThrows(BadRequestException.class,()->ConfigPacket.rights("export,secret.compare,secret.name"));
        assertEquals(2,ConfigPacket.rights("secret.compare,secret.name").size());
    }
}
