package io.envarin.server;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AgentRotationTest {
    @Test void noSkippingRetirementOrChangingCyclesDuringRetries() {
        assertTrue(AgentResource.rotationStep("initial","scheduled",false));
        assertTrue(AgentResource.rotationStep("scheduled","preparing",false));
        assertFalse(AgentResource.rotationStep("verified","preparing",true));
        assertFalse(AgentResource.rotationStep("preparing","retiring",true));
        assertTrue(AgentResource.rotationStep("deploying","deploying",true));
        assertFalse(AgentResource.rotationStep("deploying","retiring",false));
        assertFalse(AgentResource.rotationStep("deploying","verified",true));
        assertTrue(AgentResource.rotationStep("retiring","verified",true));
        assertFalse(AgentResource.rotationStep("retiring","preparing",false));
    }
}
