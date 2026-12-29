package io.envarin.server;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class RotationResourceTest {
    @Test
    void retirementMustFollowDeploymentAndVerificationMustFollowRetirement() {
        assertTrue(RotationResource.transition("initial","preparing"));
        assertTrue(RotationResource.transition("preparing","approval"));
        assertTrue(RotationResource.transition("preparing","deploying"));
        assertTrue(RotationResource.transition("approval","deploying"));
        assertTrue(RotationResource.transition("deploying","deploying"));
        assertTrue(RotationResource.transition("deploying","retiring"));
        assertTrue(RotationResource.transition("retiring","retiring"));
        assertTrue(RotationResource.transition("retiring","verified"));
        assertTrue(RotationResource.transition("verified","preparing"));
        for (String phase : new String[]{"initial","preparing","approval","verified","unexpected"}) {
            assertFalse(RotationResource.transition(phase,"retiring"));
            assertFalse(RotationResource.transition(phase,"verified"));
        }
        assertFalse(RotationResource.transition("deploying","verified"));
        assertFalse(RotationResource.transition("retiring","deploying"));
    }
}
