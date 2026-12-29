package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.List;

/** Only the customer verifier holds this signing key. Never accept a key from the presenter. */
final class IndependentProof {
    static PublicKey key(String encoded) throws GeneralSecurityException {
        var der = TpmQuote.binary(encoded);
        var key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der));
        TpmQuote.require(MessageDigest.isEqual(der,key.getEncoded()));
        return key;
    }

    static boolean required(JsonNode fields) {
        return fields.size()>=15 && !fields.get(14).asText().equals("-");
    }

    static boolean verify(JsonNode f, JsonNode evidence, String receipt, String digest) throws Exception {
        if (!required(f)) return !evidence.has("verdict");
        if (!evidence.path("verdict").isTextual()) return false;
        var verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(key(f.get(14).asText()));
        verifier.update(WorkloadTrust.JSON.writeValueAsBytes(List.of("envarin.poc/attestation-v1",
                evidence.get("nonce").asText(),receipt,f.get(7).asText(),f.get(8).asText(),
                f.get(9).asText(),f.get(10).asText(),digest)));
        return verifier.verify(TpmQuote.binary(evidence.get("verdict").asText()));
    }
}
