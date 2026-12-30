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

    // Health is optional for legacy relays. If present, bind the report to
    // this exact signed verdict and the measurement before retaining it.
    static boolean health(JsonNode policy, JsonNode evidence, String baseline, long now) throws Exception {
        var report = evidence.path("health");
        var f = report.path("fields");
        if (!required(policy) || !report.isObject() || report.size()!=2 || !f.isArray()
                || f.size()!=12 || !report.path("signature").isTextual()) return false;
        for (var item : f) if (!item.isTextual()) return false;
        if (!f.get(0).asText().equals("envarin.poc/verifier-health-v1")
                || !f.get(1).asText().equals(baseline) || !f.get(4).equals(policy.get(10))) return false;
        for (int i : new int[]{3,6,8,10,11})
            if (!f.get(i).asText().matches("[1-9][0-9]{9,10}")) return false;
        for (int i : new int[]{5,7,9})
            if (!f.get(i).asText().matches("[0-9a-f]{64}")) return false;
        long at = f.get(3).asLong();
        if (at>now+60 || at<now-180) return false;
        var verdict = TpmQuote.binary(evidence.path("verdict").asText());
        var digest = MessageDigest.getInstance("SHA-256").digest(verdict);
        if (!f.get(2).asText().equals(java.util.HexFormat.of().formatHex(digest))) return false;
        var verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(key(policy.get(14).asText()));
        verifier.update(WorkloadTrust.JSON.writeValueAsBytes(f));
        return verifier.verify(TpmQuote.binary(report.path("signature").asText()));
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
