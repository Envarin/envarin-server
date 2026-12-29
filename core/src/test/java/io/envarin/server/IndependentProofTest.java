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
}
