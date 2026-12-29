package io.envarin.server;

import com.fasterxml.jackson.databind.node.ArrayNode;
import jakarta.ws.rs.BadRequestException;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class FleetResourceTest {
    private static final long NOW = 1800000000L;

    private ArrayNode plan() {
        var f = WorkloadTrust.JSON.createArrayNode();
        for (String part : "project env plan rollout group baseline 1 2 120 900 1800000000 1800007200".split(" "))
            f.add(part);
        return f;
    }

    private void invalid(int position,long value) {
        var f = plan();
        f.set(position,WorkloadTrust.JSON.getNodeFactory().textNode(Long.toString(value)));
        assertThrows(BadRequestException.class,()->FleetResource.validateWindow(f,3,NOW));
    }

    @Test
    void boundsSignedReleasePolicy() {
        FleetResource.validateWindow(plan(),3,NOW);
        invalid(6,0);
        invalid(6,4);
        invalid(7,0);
        invalid(7,33);
        invalid(8,900);
        invalid(9,9);
        invalid(9,604801);
        invalid(10,NOW+8000);
        invalid(11,NOW+60);
        invalid(11,NOW+604801);
        assertThrows(BadRequestException.class,()->FleetResource.validateWindow(plan(),3,NOW+7200));
    }
}
