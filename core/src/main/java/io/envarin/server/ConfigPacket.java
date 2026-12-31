package io.envarin.server;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.ForbiddenException;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

record ConfigPacket(List<String> context, String json, String digest) {
    private static final String VERSION = "envarin.poc/config-v1";
    private static final ObjectMapper JSON = new ObjectMapper(JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(12)
                    .maxStringLength(66000).build()).build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final Set<String> RIGHTS = Set.of(
            "config.read", "config.write", "delivery.read", "deployment.confirm", "export", "history.read", "secret.compare", "secret.name", "secret.read", "secret.write");

    static List<String> rights(String value) {
        var items = List.of(value.split(",", -1));
        if (items.contains("history.read") && !items.contains("delivery.read")) throw new BadRequestException();
        if (items.contains("deployment.confirm") && !items.contains("export")) throw new BadRequestException();
        if (items.contains("delivery.read") && !items.contains("config.read")) throw new BadRequestException();
        if (items.contains("secret.compare") && (!items.contains("secret.name") || items.contains("secret.read"))) throw new BadRequestException();
        if (items.contains("export") && !items.containsAll(List.of("config.read", "secret.read")))
            throw new BadRequestException();
        if (!RIGHTS.containsAll(items) || !items.stream().distinct().sorted().toList().equals(items))
            throw new BadRequestException();
        return items;
    }

    private static String binary(JsonNode node, int minimum, int maximum) {
        if (!node.isTextual()) throw new BadRequestException();
        var bytes = Base64.getDecoder().decode(node.textValue());
        if (bytes.length < minimum || bytes.length > maximum
                || !Base64.getEncoder().encodeToString(bytes).equals(node.textValue()))
            throw new BadRequestException();
        return node.textValue();
    }

    static JsonNode parse(byte[] raw) {
        return parse(raw, 80000);
    }

    static JsonNode parse(byte[] raw, int limit) {
        if (raw == null || raw.length > limit) throw new BadRequestException();
        try {
            var text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString();
            return JSON.readTree(text);
        } catch (IOException e) {
            throw new BadRequestException();
        }
    }

    static String verifyBatch(JsonNode key, JsonNode signature, UUID project, UUID target,
                            String source, String scope, Map<String,String> parents, Map<String,String> updates) throws IOException {
        try {
            var bytes = JSON.writeValueAsBytes(List.of(VERSION,"batch-v2",project,target,source,scope,parents,updates));
            MemberProof.verify(key, signature, bytes);
            return MemberProof.digest(bytes);
        } catch (IllegalArgumentException ex) {
            throw new ForbiddenException();
        }
    }

    // Only a signed owner edit covering every environment can change suites.
    static boolean acceptsRevision(boolean previousChaCha, String source, String scope, String reason) {
        if (reason.equals(source)) return !previousChaCha;
        return reason.equals(source + ":cc1") && (previousChaCha || ("edit".equals(source) && "all".equals(scope)));
    }

    static ConfigPacket verify(byte[] raw, String purpose, int count, JsonNode key) {
        try {
            var doc = parse(raw);
            var context = new ArrayList<String>();
            var fields = doc.path("context");
            var envelope = doc.path("envelope");
            if (!doc.isObject() || doc.size() != 3 || !fields.isArray() || fields.size() != count
                    || !envelope.isObject() || envelope.size() != 2) throw new BadRequestException();
            for (var field : fields) {
                if (!field.isTextual() || field.textValue().length() > 128) throw new BadRequestException();
                context.add(field.textValue());
            }
            var kem = binary(envelope.path("encapsulation"), 1120, 1120);
            var cipher = binary(envelope.path("ciphertext"), 17, "report".equals(purpose) ? 17 : 49152 + 16);
            var signed = List.of(VERSION, purpose, context, kem, cipher);
            MemberProof.verify(key, doc.path("signature"), JSON.writeValueAsBytes(signed));
            return new ConfigPacket(context, doc.toString(),
                    MemberProof.digest(JSON.writeValueAsBytes(List.of(context, kem, cipher))));
        } catch (IOException e) {
            throw new BadRequestException();
        } catch (IllegalArgumentException e) {
            throw new ForbiddenException();
        }
    }
}
