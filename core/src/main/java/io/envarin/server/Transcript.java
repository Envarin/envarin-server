package io.envarin.server;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;
import java.util.List;

/** Public evidence for the frozen synthetic profile. No decryption keys. */
final class Transcript {
    private static final ObjectMapper JSON = new ObjectMapper(JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(24)
                    .maxStringLength(8192).maxNumberLength(4).build()).build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final JsonNode SCHEMA = schema();

    private static JsonNode schema() {
        try (var input = Transcript.class.getResourceAsStream("/protocol/transcript-v1.schema.json")) {
            return JSON.readTree(input);
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private static void require(boolean valid) {
        if (!valid) throw new IllegalArgumentException();
    }

    // Only the pinned schema's closed vocabulary. Its required arrays define signed field order.
    private static JsonNode typed(JsonNode spec, JsonNode value) {
        require(value != null);
        if (spec.has("$ref")) return typed(SCHEMA.at(spec.get("$ref").asText().substring(1)), value);
        if (spec.has("const")) {
            require(spec.get("const").equals(value));
        } else if (spec.has("enum")) {
            for (var option : spec.get("enum")) if (option.equals(value)) return value;
            throw new IllegalArgumentException();
        } else switch (spec.path("type").asText()) {
            case "object" -> {
                require(value.isObject() && value.size() == spec.get("required").size());
                var ordered = JSON.createObjectNode();
                for (var field : spec.get("required")) {
                    var name = field.asText();
                    ordered.set(name, typed(spec.get("properties").get(name), value.get(name)));
                }
                return ordered;
            }
            case "array" -> {
                require(value.isArray() && value.size() >= spec.get("minItems").asInt()
                        && value.size() <= spec.get("maxItems").asInt());
                var ordered = JSON.createArrayNode();
                for (var item : value) ordered.add(typed(spec.get("items"), item));
                return ordered;
            }
            case "integer" -> require(value.isInt() && value.intValue() >= spec.get("minimum").asInt()
                    && value.intValue() <= spec.get("maximum").asInt());
            case "string" -> {
                require(value.isTextual() && "base64".equals(spec.path("contentEncoding").asText()));
                byte[] raw = decode(value);
                require(Base64.getEncoder().encodeToString(raw).equals(value.asText()));
                require(spec.has("x-byteLength") ? raw.length == spec.get("x-byteLength").asInt() : raw.length >= 16);
            }
            default -> throw new IllegalStateException("Unsupported schema element");
        }
        return value;
    }

    private static byte[] decode(JsonNode value) {
        return Base64.getDecoder().decode(value.asText());
    }

    private static String digest(JsonNode value) throws IOException, GeneralSecurityException {
        var hash = MessageDigest.getInstance("SHA-256").digest(JSON.writeValueAsBytes(value));
        return Base64.getEncoder().encodeToString(hash);
    }

    private static void check(JsonNode key, JsonNode proof, ArrayNode message)
            throws IOException, GeneralSecurityException {
        // JDK EdECPoint expects the y coordinate in big-endian order and x parity separately.
        var raw = decode(key);
        boolean odd = (raw[31] & 128) != 0;
        raw[31] &= 127;
        var y = new byte[32];
        for (int i = 0; i < 32; i++) y[i] = raw[31 - i];
        var point = new EdECPoint(odd, new BigInteger(1, y));
        var publicKey = KeyFactory.getInstance("Ed25519").generatePublic(
                new EdECPublicKeySpec(NamedParameterSpec.ED25519, point));
        var verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(publicKey);
        verifier.update(JSON.writeValueAsBytes(message));
        require(verifier.verify(decode(proof)));
    }

    static JsonNode parse(String text) throws IOException {
        // A tree normalizes -0 to 0. Check the original tokens before building it.
        try (var parser = JSON.createParser(text)) {
            while (parser.nextToken() != null) {
                if (parser.currentToken() == JsonToken.VALUE_NUMBER_INT) {
                    require(!parser.getText().startsWith("-"));
                }
                require(parser.currentToken() != JsonToken.VALUE_NUMBER_FLOAT);
            }
        }
        return JSON.readTree(text);
    }

    static boolean accepts(byte[] raw, String sourcePin, String targetPin) {
        if (raw == null || raw.length == 0 || raw.length > 524288) return false;
        try {
            var text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString();
            var doc = typed(SCHEMA, parse(text));
            var store = doc.get("store");
            var revision = store.get("revision");
            var grant = store.get("grant");
            require(sourcePin.equals(revision.get("author").asText()));
            require(targetPin.equals(grant.get("recipient").asText()));
            require(digest(store).equals(doc.get("receipt").asText()));
            var scopes = List.of("staging/a/1", "production/a/1", "production/a/2", "production/b/1");
            var records = revision.get("records");
            for (int i = 0; i < scopes.size(); i++) {
                var s = records.get(i).get("scope");
                require(scopes.get(i).equals(s.get("environment").asText() + "/" +
                        s.get("entry").asText() + "/" + s.get("revision").asText()));
            }
            require(grant.get("scope").equals(records.get(2).get("scope")));
            for (var role : List.of("source", "target")) {
                var party = doc.get(role);
                var dir = party.get("directory");
                require(digest(dir.get("identity")).equals(role.equals("source") ? sourcePin : targetPin));
                check(dir.get("identity"), party.get("certificate"),
                        JSON.createArrayNode().add(revision.get("profile")).add("enroll").add(dir));
            }
            var keys = doc.at("/source/directory");
            var fingerprint = digest(revision);
            check(keys.get("writer"), store.get("authored"), JSON.createArrayNode().add("write").add(revision));
            check(keys.get("approver"), store.get("approved"),
                    JSON.createArrayNode().add("approve").add(fingerprint).add(store.get("authored")));
            check(keys.get("owner"), store.get("provisioned"),
                    JSON.createArrayNode().add("grant").add(fingerprint).add(store.get("approved")).add(grant));
            return true;
        } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }
}
