package io.envarin.server;

import com.fasterxml.jackson.databind.JsonNode;
import java.security.*;
import java.util.*;

import static io.envarin.server.WorkloadTrust.JSON;
import static io.envarin.server.TpmQuote.require;

/** All signatures use compact arrays of ASCII strings. Keys come from the owner-signed plan. */
final class WavePermit {
    private static String hash(JsonNode data) throws Exception {
        return MemberProof.digest(JSON.writeValueAsBytes(data));
    }

    private static void strings(JsonNode a,int size) {
        require(a.isArray() && a.size()==size);
        for (var field:a) require(field.isTextual() && field.asText().matches("[!-~]{1,128}"));
    }

    private static void check(String key,String signature,Object... fields) throws Exception {
        var verifier=Signature.getInstance("Ed25519");
        verifier.initVerify(IndependentProof.key(key));
        verifier.update(JSON.writeValueAsBytes(fields));
        require(verifier.verify(TpmQuote.binary(signature)));
    }

    static Map<String,String> policy(JsonNode p,JsonNode f,String pin) throws Exception {
        require(p.size()>=8 && p.size()<=38 && p.size()%2==0);
        strings(p,p.size());
        require(p.get(0).asText().equals("envarin.fleet/policy-v1") && p.get(1).equals(f.get(0))
            && p.get(2).equals(f.get(1)) && p.get(3).asText().equals(pin)
            && hash(p).equals(f.get(f.size()-1).asText()));
        var keys=new HashSet<PublicKey>();
        keys.add(IndependentProof.key(p.get(4).asText()));
        var admins=new HashMap<String,String>();
        for (int i=6;i<p.size();i+=2) {
            var id=p.get(i).asText();
            var key=p.get(i+1).asText();
            require(UUID.fromString(id).toString().equals(id)
                && admins.put(id,key)==null && keys.add(IndependentProof.key(key)));
        }
        require(p.get(5).asText().matches("[1-9][0-9]?") && p.get(5).asInt()<=admins.size());
        return admins;
    }

    static int verify(JsonNode doc,JsonNode permit,UUID head,int released,long now) throws Exception {
        var f=doc.path("fields");
        var p=doc.path("governance");
        var stages=doc.path("stages");
        var admins=policy(p,f,doc.path("actor").asText());
        var r=permit.path("report");
        var observations=permit.path("observations");
        var approvals=permit.path("approvals");
        require(permit.isObject() && permit.size()==5 && f.equals(permit.path("plan"))
            && permit.path("signature").isTextual() && released<stages.size());
        strings(r,9);
        int through=Math.min(stages.size(),released+f.get(released==0?6:7).asInt());
        require(r.get(0).asText().equals("envarin.fleet/health-v1") && hash(p).equals(r.get(1).asText())
            && hash(f).equals(r.get(2).asText()) && head.toString().equals(r.get(3).asText())
            && Integer.toString(released).equals(r.get(4).asText())
            && Integer.toString(through).equals(r.get(5).asText())
            && r.get(6).asText().matches("[1-9][0-9]{9}") && r.get(7).asText().matches("[1-9][0-9]{9}")
            && observations.isArray() && observations.size()==released && hash(observations).equals(r.get(8).asText()));
        long issued=r.get(6).asLong(),expires=r.get(7).asLong();
        require(issued>=f.get(10).asLong() && issued<=now && now<expires
            && expires<=Math.min(issued+300,f.get(11).asLong()));
        require(approvals.isArray() && approvals.size()>=p.get(5).asInt() && approvals.size()<=admins.size());
        check(p.get(4).asText(),permit.get("signature").asText(),"envarin.fleet/release-v1",r,approvals);
        for (var approval:approvals) {
            strings(approval,2);
            var id=approval.get(0).asText();
            var key=admins.remove(id);
            require(key!=null);
            check(key,approval.get(1).asText(),"envarin.fleet/approve-v1",id,r);
        }
        for (int i=0;i<released;i++) {
            var o=observations.get(i);
            strings(o,4);
            require(o.get(0).equals(f.get(12+i)) && o.get(1).asText().matches("[1-9][0-9]{9}")
                && o.get(2).asText().matches("[1-9][0-9]{9}"));
            long first=o.get(1).asLong(),last=o.get(2).asLong();
            require(first>=f.get(10).asLong() && first+f.get(8).asInt()<=last
                && last<=issued && expires<=last+f.get(9).asInt());
            check(stages.get(i).get("fields").get(14).asText(),o.get(3).asText(),
                "envarin.fleet/observation-v1",r.get(2),o.get(0),o.get(1),o.get(2));
        }
        return through;
    }
}
