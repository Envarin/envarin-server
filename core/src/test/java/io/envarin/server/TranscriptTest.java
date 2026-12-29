package io.envarin.server;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class TranscriptTest {
    private static final String SOURCE = "e+53hpD++K53C+LOZysh0IBBT065zxLrH9Z1oD0j/vY=";
    private static final String TARGET = "J7mKLVIaj9KhJKHbmtKHYKzlO5ix33Irl+qehRmw7qU=";
    private final ObjectMapper json = new ObjectMapper();
    private final byte[] fixture;

    TranscriptTest() throws IOException {
        try (var input = getClass().getResourceAsStream("/protocol/transcript-v1.json")) {
            fixture = input.readAllBytes();
        }
    }

    @Test void matchesPublicVector() {
        assertTrue(Transcript.accepts(fixture, SOURCE, TARGET));
        assertFalse(Transcript.accepts(fixture, TARGET, SOURCE));
    }

    @Test void rejectsAlteredEnrollmentWithoutChangingStoreReceipt() throws IOException {
        var doc = json.readTree(fixture);
        ((ObjectNode) doc.get("target")).set("certificate", doc.at("/source/certificate"));
        assertFalse(Transcript.accepts(json.writeValueAsBytes(doc), SOURCE, TARGET));
    }

    @Test void rejectsSignedZeroBeforeJsonNormalization() {
        assertThrows(IllegalArgumentException.class, () -> Transcript.parse("[-0]"));
    }

    @Test void rejectsAmbiguousAndUnrecognizedInputs() {
        var text = new String(fixture, StandardCharsets.UTF_8);
        for (String invalid : new String[]{text + "{}", "{\"extra\":true," + text.substring(1),
                text.replace("\"epoch\": 1", "\"epoch\": 1, \"epoch\": 1"),
                text.replace("\"epoch\": 1", "\"epoch\": 1.0"), text.replace("demo-01", "demo-02"),
                "{}", "[]", "null", "", "  ", "{\"plaintext\":\"example\"}"}) {
            assertFalse(Transcript.accepts(invalid.getBytes(StandardCharsets.UTF_8), SOURCE, TARGET));
        }
        assertFalse(Transcript.accepts(new byte[524289], SOURCE, TARGET));
    }
}
