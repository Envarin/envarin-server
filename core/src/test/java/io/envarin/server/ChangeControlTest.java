package io.envarin.server;

import org.junit.jupiter.api.Test;
import java.util.Set;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;

class ChangeControlTest {
    @Test
    void stricterDownstreamThresholdAndOwnerMinimumBothApply() {
        var baseline = new ChangeControl.Rule(2,1);
        var downstream = new ChangeControl.Rule(3,0);
        var effective = baseline.combine(downstream);
        assertEquals(new ChangeControl.Rule(3,1), effective);
        assertEquals(effective,downstream.combine(baseline));
        var first=UUID.randomUUID();
        var second=UUID.randomUUID();
        var third=UUID.randomUUID();
        assertFalse(ChangeControl.enough(effective,Set.of(first,second),Set.of(first)));
        assertFalse(ChangeControl.enough(effective,Set.of(first,second,third),Set.of()));
        assertTrue(ChangeControl.enough(effective,Set.of(first,second,third),Set.of(first)));
    }
}
