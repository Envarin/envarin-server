package io.envarin.server;

import java.security.*;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class IndependentProofTest {
    @Test
    void requiresExactPinnedStatement() throws Exception {
        var json = WorkloadTrust.JSON;
        var generator = KeyPairGenerator.getInstance("Ed25519");
        var key = generator.generateKeyPair();
        var encoder = Base64.getEncoder();
        var fields = json.createArrayNode();
        for (int i=0;i<7;i++) fields.add("-");
        fields.add("device").add("ak").add("7").add("baseline").add("45");
        var evidence = json.createObjectNode().put("nonce","challenge");
        assertTrue(IndependentProof.verify(fields,evidence,"grant","quote"));
        fields.add("ci").add("0").add(encoder.encodeToString(key.getPublic().getEncoded()));
        assertFalse(IndependentProof.verify(fields,evidence,"grant","quote"));
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(key.getPrivate());
        signer.update(json.writeValueAsBytes(List.of("envarin.poc/attestation-v1",
                "challenge","grant","device","ak","7","baseline","quote")));
        evidence.put("verdict",encoder.encodeToString(signer.sign()));
        assertTrue(IndependentProof.verify(fields,evidence,"grant","quote"));
        assertFalse(IndependentProof.verify(fields,evidence,"other","quote"));
        assertFalse(IndependentProof.verify(fields,evidence,"grant","changed"));
        assertFalse(IndependentProof.verify(fields,evidence.deepCopy().put("nonce","next"),"grant","quote"));
        for (int i : new int[]{7,8,9,10}) {
            var changed = fields.deepCopy();
            changed.set(i,json.getNodeFactory().textNode("different"));
            assertFalse(IndependentProof.verify(changed,evidence,"grant","quote"));
        }
        var staged = fields.deepCopy().add("new-image").add("1800000000").add("1800003600");
        assertTrue(IndependentProof.required(staged));
        assertFalse(IndependentProof.verify(staged,json.createObjectNode(),"grant","quote"));
        assertTrue(IndependentProof.verify(staged,evidence,"grant","quote"));
        staged.set(10,staged.get(15));
        assertFalse(IndependentProof.verify(staged,evidence,"grant","quote"));
        fields.remove(14);
        fields.add(encoder.encodeToString(generator.generateKeyPair().getPublic().getEncoded()));
        assertFalse(IndependentProof.verify(fields,evidence,"grant","quote"));
        fields.remove(14);
        fields.add("-");
        assertFalse(IndependentProof.verify(fields,evidence,"grant","quote"));
    }

    @Test
    void healthRequiresThePinnedSignerAndCurrentVerdict() throws Exception {
        var json = WorkloadTrust.JSON;
        var key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var encoder = Base64.getEncoder();
        var policy = json.createArrayNode();
        for (int i=0;i<14;i++) policy.add("a".repeat(64));
        policy.add(encoder.encodeToString(key.getPublic().getEncoded()));
        var verdict = new byte[64];
        var evidence = json.createObjectNode().put("verdict",encoder.encodeToString(verdict));
        var report = evidence.putObject("health");
        var fields = report.putArray("fields").add("envarin.poc/verifier-health-v1").add("policy")
            .add(java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(verdict)))
            .add("1800000000").add(policy.get(10));
        for (int i=0;i<3;i++) fields.add("b".repeat(64)).add("1800000100");
        fields.add("1800000050");
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(key.getPrivate());
        signer.update(json.writeValueAsBytes(fields));
        report.put("signature",encoder.encodeToString(signer.sign()));
        assertTrue(IndependentProof.health(policy,evidence,"policy",1800000000));
        assertFalse(IndependentProof.health(policy,evidence,"other",1800000000));
        assertFalse(IndependentProof.health(policy,evidence,"policy",1800000999));
        verdict[0]=1;
        assertFalse(IndependentProof.health(policy,evidence.deepCopy().put("verdict",encoder.encodeToString(verdict)),"policy",1800000000));
        fields.set(11,json.getNodeFactory().textNode("1800000800"));
        assertFalse(IndependentProof.health(policy,evidence,"policy",1800000000));
    }
}
