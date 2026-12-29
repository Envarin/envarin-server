package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.UUID;

/** Exact member-v1 public evidence. Both signatures are mandatory. */
record MemberProof(String fingerprint, String classicalPin, String pqPin, String encryptionPin, String evidence) {
    private static final String PROFILE = "envarin.poc/member-v1";
    private static final ObjectMapper JSON = new ObjectMapper();

    private static void require(boolean valid) {
        if (!valid) throw new IllegalArgumentException();
    }

    private static byte[] binary(JsonNode node, int size) {
        require(node.isTextual());
        var bytes = Base64.getDecoder().decode(node.textValue());
        require(bytes.length == size && Base64.getEncoder().encodeToString(bytes).equals(node.textValue()));
        return bytes;
    }

    private static ObjectNode keys(JsonNode input) {
        require(input.isObject() && input.size() == 2);
        binary(input.path("ed25519"), 32);
        binary(input.path("ml_dsa_65"), 1952);
        var ordered = JSON.createObjectNode();
        ordered.set("ed25519", input.get("ed25519"));
        ordered.set("ml_dsa_65", input.get("ml_dsa_65"));
        return ordered;
    }

    static String signingPin(JsonNode signing) throws IOException {
        return digest(JSON.writeValueAsBytes(keys(signing)));
    }

    static String contactPin(JsonNode contact) throws IOException {
        try {
            require(contact.isObject() && contact.size() == 2);
            var signing = keys(contact.path("signing"));
            binary(contact.path("encryption"), 1216);
            return digest(JSON.writeValueAsBytes(JSON.createArrayNode().add(signing).add(contact.get("encryption"))));
        } catch (IllegalArgumentException ex) {
            throw new jakarta.ws.rs.BadRequestException();
        }
    }

    static String digest(byte[] raw) {
        try {
            return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(raw));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static void verify(JsonNode key, JsonNode signatures, byte[] message) {
        require(signatures.isObject() && signatures.size() == 2);
        var classical = new Ed25519Signer();
        classical.init(false, new Ed25519PublicKeyParameters(binary(key.path("ed25519"), 32)));
        classical.update(message, 0, message.length);
        require(classical.verifySignature(binary(signatures.path("ed25519"), 64)));
        var pq = new MLDSASigner();
        pq.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, binary(key.path("ml_dsa_65"), 1952)));
        pq.update(message, 0, message.length);
        require(pq.verifySignature(binary(signatures.path("ml_dsa_65"), 3309)));
    }

    static MemberProof check(byte[] raw, String purpose, UUID membership, String nonce, String rootPin)
            throws IOException {
        require(raw != null && raw.length > 0 && raw.length <= 32768);
        var text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString();
        var doc = Transcript.parse(text);
        require(doc.isObject() && doc.size() == 6 && nonce.equals(doc.path("nonce").textValue()));
        var root = keys(doc.path("root"));
        var signing = keys(doc.path("signing"));
        var encryption = doc.path("encryption");
        var encryptionPin = digest(binary(encryption, 1216));
        require(rootPin.equals(digest(JSON.writeValueAsBytes(root))));
        for (String part : new String[]{"ed25519", "ml_dsa_65"}) {
            require(!signing.get(part).equals(root.get(part)));
        }
        var message = JSON.createArrayNode().add(PROFILE).add(purpose).add(membership.toString()).add(nonce)
                .add(root).add(signing).add(encryption);
        verify(signing, doc.path("proof"), JSON.writeValueAsBytes(message));
        if ("enroll".equals(purpose)) {
            var cert = JSON.createArrayNode().add(PROFILE).add("certify").add(message);
            verify(root, doc.path("certificate"), JSON.writeValueAsBytes(cert));
        } else {
            require("activate".equals(purpose) && doc.path("certificate").isNull());
        }
        return new MemberProof(digest(JSON.writeValueAsBytes(JSON.createArrayNode().add(signing).add(encryption))),
                digest(binary(signing.get("ed25519"), 32)), digest(binary(signing.get("ml_dsa_65"), 1952)),
                encryptionPin, text);
    }
}
