package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.security.*;
import java.util.*;
import org.junit.jupiter.api.Test;

import static io.envarin.server.WorkloadTrust.JSON;
import static org.junit.jupiter.api.Assertions.*;

class WavePermitTest {
    private static String key(KeyPair pair) {
        return Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
    }

    private static String sign(KeyPair pair,Object... data) throws Exception {
        var signature=Signature.getInstance("Ed25519");
        signature.initSign(pair.getPrivate());
        signature.update(JSON.writeValueAsBytes(data));
        return Base64.getEncoder().encodeToString(signature.sign());
    }

    private static String hash(JsonNode data) throws Exception {
        return MemberProof.digest(JSON.writeValueAsBytes(data));
    }

    private final UUID head=UUID.randomUUID();
    private final KeyPair controller,first,second,verifier;
    private final String alice=UUID.randomUUID().toString(),bob=UUID.randomUUID().toString();
    private final ObjectNode doc=JSON.createObjectNode().put("actor","owner");
    private final ArrayNode fields=doc.putArray("fields"),policy=doc.putArray("governance");
    private final long now=1800000000L;

    WavePermitTest() throws Exception {
        var gen=KeyPairGenerator.getInstance("Ed25519");
        controller=gen.generateKeyPair();
        first=gen.generateKeyPair();
        second=gen.generateKeyPair();
        verifier=gen.generateKeyPair();
        policy.add("envarin.fleet/policy-v1").add("project").add("env").add("owner").add(key(controller))
            .add("2").add(alice).add(key(first)).add(bob).add(key(second));
        fields.add("project").add("env").add("plan").add("rollout").add("group").add("baseline")
            .add("1").add("1").add("10").add("60").add("1799999000").add("1800001000");
        var stages=doc.putArray("stages");
        for (int i=0;i<3;i++) {
            var f=stages.addObject().putArray("fields");
            for (int j=0;j<14;j++) f.add("device"+i);
            f.add(key(verifier));
            fields.add(hash(f));
        }
        fields.add(hash(policy));
    }

    private ObjectNode permit(int age, int soak, KeyPair observer,boolean duplicate) throws Exception {
        var permit=JSON.createObjectNode();
        permit.set("plan",fields);
        var observations=permit.putArray("observations");
        var o=observations.addArray().add(fields.get(12)).add(Long.toString(now-age-soak)).add(Long.toString(now-age));
        o.add(sign(observer,"envarin.fleet/observation-v1",hash(fields),o.get(0),o.get(1),o.get(2)));
        var r=permit.putArray("report").add("envarin.fleet/health-v1").add(hash(policy)).add(hash(fields))
            .add(head.toString()).add("1").add("2").add(Long.toString(now)).add(Long.toString(now+20))
            .add(hash(observations));
        var votes=permit.putArray("approvals");
        votes.addArray().add(alice).add(sign(first,"envarin.fleet/approve-v1",alice,r));
        if (duplicate) votes.add(votes.get(0));
        else votes.addArray().add(bob).add(sign(second,"envarin.fleet/approve-v1",bob,r));
        return permit.put("signature",sign(controller,"envarin.fleet/release-v1",r,votes));
    }

    @Test
    void enforcesFreshnessAndSoakEvenWhenEverythingIsSigned() throws Exception {
        var ok=permit(40,10,verifier,false);
        assertEquals(2,WavePermit.verify(doc,ok,head,1,now));
        for (var bad:List.of(permit(41,10,verifier,false),permit(0,9,verifier,false),
                permit(0,10,first,false),permit(0,10,verifier,true))) {
            assertThrows(IllegalArgumentException.class,()->WavePermit.verify(doc,bad,head,1,now));
        }
    }

    @Test
    void deniesReplayAndMissingOrWrongController() throws Exception {
        var ok=permit(0,10,verifier,false);
        assertThrows(IllegalArgumentException.class,()->WavePermit.verify(doc,ok,UUID.randomUUID(),1,now));
        assertThrows(IllegalArgumentException.class,()->WavePermit.verify(doc,ok,head,2,now));
        assertThrows(IllegalArgumentException.class,()->WavePermit.verify(doc,ok,head,1,now+20));
        ok.put("signature",sign(first,"envarin.fleet/release-v1",ok.get("report"),ok.get("approvals")));
        assertThrows(IllegalArgumentException.class,()->WavePermit.verify(doc,ok,head,1,now));
        ok.remove("signature");
        assertThrows(IllegalArgumentException.class,()->WavePermit.verify(doc,ok,head,1,now));
    }
}
