package io.envarin.server;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class MemberProofTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String PROFILE = "envarin.poc/member-v1";

    private static String encode(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static final class Signer {
        final Ed25519PrivateKeyParameters classical = new Ed25519PrivateKeyParameters(new SecureRandom());
        final MLDSAPrivateKeyParameters pq = new MLDSAPrivateKeyParameters(
                MLDSAParameters.ml_dsa_65, new SecureRandom().generateSeed(32));

        ObjectNode publicKeys() {
            return JSON.createObjectNode().put("ed25519", encode(classical.generatePublicKey().getEncoded()))
                    .put("ml_dsa_65", encode(pq.getPublicKeyParameters().getEncoded()));
        }

        ObjectNode sign(byte[] data) throws Exception {
            var ed = new Ed25519Signer();
            ed.init(true, classical);
            ed.update(data, 0, data.length);
            var ml = new MLDSASigner();
            ml.init(true, pq);
            ml.update(data, 0, data.length);
            return JSON.createObjectNode().put("ed25519", encode(ed.generateSignature()))
                    .put("ml_dsa_65", encode(ml.generateSignature()));
        }
    }

    @Test void bothSignersBindTheExactSelection() throws Exception {
        var root = new Signer();
        var device = new Signer();
        var id = UUID.randomUUID();
        var nonce = encode(new SecureRandom().generateSeed(32));
        var encryption = encode(new SecureRandom().generateSeed(1216));
        var pin = MemberProof.digest(JSON.writeValueAsBytes(root.publicKeys()));
        var message = JSON.createArrayNode().add(PROFILE).add("enroll").add(id.toString()).add(nonce)
                .add(root.publicKeys()).add(device.publicKeys()).add(encryption);
        var cert = JSON.createArrayNode().add(PROFILE).add("certify").add(message);
        var doc = JSON.createObjectNode().put("nonce",nonce).put("encryption",encryption);
        doc.set("root",root.publicKeys());
        doc.set("signing",device.publicKeys());
        doc.set("proof",device.sign(JSON.writeValueAsBytes(message)));
        doc.set("certificate",root.sign(JSON.writeValueAsBytes(cert)));
        var raw = JSON.writeValueAsBytes(doc);
        assertNotNull(MemberProof.check(raw,"enroll",id,nonce,pin));
        assertThrows(IllegalArgumentException.class, () -> MemberProof.check(raw,"activate",id,nonce,pin));
        assertThrows(IllegalArgumentException.class, () -> MemberProof.check(raw,"enroll",UUID.randomUUID(),nonce,pin));
        assertThrows(IllegalArgumentException.class, () -> MemberProof.check(raw,"enroll",id,"other",pin));
        assertThrows(IllegalArgumentException.class, () -> MemberProof.check(raw,"enroll",id,nonce,"other"));
        for (String part : new String[]{"ed25519", "ml_dsa_65"}) {
            for (String field : new String[]{"proof", "certificate"}) {
                var altered = doc.deepCopy();
                var other = field.equals("proof") ? "certificate" : "proof";
                ((ObjectNode) altered.get(field)).set(part, doc.get(other).get(part));
                assertThrows(IllegalArgumentException.class,
                        () -> MemberProof.check(JSON.writeValueAsBytes(altered),"enroll",id,nonce,pin));
            }
        }
    }
}
