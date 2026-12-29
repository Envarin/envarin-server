"""Disposable Keycloak realm with real TokenRequest and a local GitHub issuer fixture."""
import argparse
from contextlib import contextmanager
import hashlib
import base64
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time
from urllib import request, parse, error
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]))
from federation.clients import issuer, bind

POD = "system:serviceaccount:default:worker"
GH = "https://token.actions.githubusercontent.com"
SUB = "repo:example/service:ref:refs/heads/main"
AUD = "https://id.example.invalid/realms/envarin"
HTTP = request.build_opener(request.ProxyHandler({}))


def public(key):
    return base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def fixture(key, sub=SUB, audience=AUD, age=0):
    def enc(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=")
    now = int(time.time())-age
    body = dict(iss=GH, sub=sub, aud=audience, iat=now, nbf=now-2, exp=now+180, jti=str(uuid4()))
    signed = enc(b'{"alg":"RS256","typ":"JWT"}') + b"." + enc(json.dumps(body).encode())
    return (signed+b"."+enc(key.sign(signed,padding.PKCS1v15(),hashes.SHA256()))).decode()


def install(directory, pod, actions):
    realm=json.loads((HERE/"envarin-realm.json").read_text())
    realm["clients"]=[c for c in realm["clients"] if c["clientId"] in ("lab-agent","lab-schema")]
    realm["users"]=[u for u in realm["users"] if u.get("serviceAccountClientId") in ("lab-agent","lab-schema")]
    issuer(realm,"cluster","https://lab.invalid",AUD,kubernetes=True,public_key=public(pod))
    issuer(realm,"actions",GH,AUD,kubernetes=False,public_key=public(actions))
    bind(realm,"lab-agent","cluster",POD)
    bind(realm,"lab-schema","actions",SUB)
    profile=directory/"federated-realm.json"
    profile.write_text(json.dumps(realm))
    return profile


def exchange(url, client, assertion, allowed):
    form = parse.urlencode(dict(client_id=client,grant_type="client_credentials",
        client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion=assertion)).encode()
    try:
        with HTTP.open(url+"/protocol/openid-connect/token",form,timeout=8) as response:
            result=json.load(response)
    except error.HTTPError as ex:
        if allowed or ex.code not in (400,401):
            raise RuntimeError(f"Unexpected token denial for {client} ({ex.code})") from None
        return
    if not allowed:
        raise RuntimeError("Unexpected token grant")
    encoded=result["access_token"].split(".")[1]
    claims=json.loads(base64.urlsafe_b64decode(encoded+"==="))
    scope, suffix=("envarin.agent","7") if client=="lab-agent" else ("envarin.schema","6")
    if not (claims["azp"]==client and claims["iss"]==url and "envarin-api" in claims["aud"]
            and claims["sub"]=="00000000-0000-4000-8000-00000000000"+suffix
            and result["expires_in"]<=120 and scope in claims["scope"].split()):
        raise RuntimeError("Unexpected service identity")


@contextmanager
def leased_realm(client):
    sys.path.insert(0,str(client/"integrations/rotation"))
    from test_leases import DatabaseLeaseTest
    fixture=DatabaseLeaseTest("test_expiry_and_cleanup")
    try:
        fixture.setUp()
        realm=json.loads((HERE/"envarin-realm.json").read_text())
        deployer=next(c for c in realm["clients"] if c["clientId"]=="lab-deployer")
        realm["clients"].append(dict(deployer,clientId="lab-leased"))
        realm["users"].append(dict(id="00000000-0000-4000-8000-000000000009",
            username="service-account-lab-leased",enabled=True,serviceAccountClientId="lab-leased"))
        key=serialization.load_pem_private_key((fixture.home/"tls.key").read_bytes(),None)
        issuer(realm,"cluster","https://lab.invalid",AUD,kubernetes=True,public_key=public(key))
        bind(realm,"lab-leased","cluster",POD)
        (fixture.home/"lease-realm.json").write_text(json.dumps(realm))
        projected=fixture.home/"keycloak.jwt"
        projected.write_text(fixture.issue(AUD))
        fixture.settings=dict(binding="sha256:"+hashlib.sha256(fixture.profile.read_bytes()).hexdigest(),
            profile=str(fixture.profile),program=str(fixture.program),port=str(fixture.port),
            projected=str(projected))
        yield fixture
    finally:
        fixture.doCleanups()


def run(client):
    sys.path.insert(0,str(client/"integrations/rotation"))
    from test_kubernetes import KubernetesTest
    from destinations import api
    cluster=KubernetesTest("test_api")
    try:
        cfg=cluster.start_api()
        path="/api/v1/namespaces/default/serviceaccounts"
        api(cfg,"POST",path,dict(apiVersion="v1",kind="ServiceAccount",metadata=dict(name="worker")))
        def issue(audience):
            token=api(cfg,"POST",path+"/worker/token",dict(
                apiVersion="authentication.k8s.io/v1",kind="TokenRequest",
                spec=dict(audiences=[audience],expirationSeconds=600)))
            return token["status"]["token"]
        key=serialization.load_pem_private_key((cluster.home/"tls.key").read_bytes(),None)
        actions=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        profile=install(cluster.home,key,actions)
        def docker(*args):
            return sp.check_output(["docker",*args],text=True).strip()
        container=docker("run","-d","-p","127.0.0.1::8080","-v",
            f"{profile}:/opt/keycloak/data/import/envarin-realm.json:ro",
            "quay.io/keycloak/keycloak:26.8.1","start-dev","--import-realm","--features=client-auth-federated")
        cluster.addCleanup(docker,"rm","-f",container)
        url="http://"+docker("port",container,"8080/tcp")+"/realms/envarin"
        for i in range(90):
            if i%6==5 and docker("inspect","--format","{{.State.Running}}",container)!="true":
                print(docker("logs","--tail","10",container)[-1400:])
                raise RuntimeError("Keycloak stopped")
            try:
                HTTP.open(url+"/.well-known/openid-configuration",timeout=1).close()
                break
            except OSError:
                time.sleep(.5)
        else:
            raise RuntimeError("Keycloak did not start")
        pod=issue(AUD)
        exchange(url,"lab-agent",pod,True)
        exchange(url,"lab-agent",pod,True)
        exchange(url,"lab-schema",pod,False)
        exchange(url,"lab-agent",issue("vault"),False)
        jwt=fixture(actions)
        exchange(url,"lab-schema",jwt,True)
        exchange(url,"lab-schema",jwt,False)
        for bad in (fixture(actions,sub=SUB+"-other"),fixture(actions,audience="vault"),
                    fixture(actions,age=600),fixture(key)):
            exchange(url,"lab-schema",bad,False)
        # Exercise the actual Dart exchange with a projected volume symlink.
        projected=cluster.home/"token-link"
        source=cluster.home/"service.jwt"
        source.write_text(pod)
        projected.symlink_to(source)
        def authenticate(machine, jwt, expected):
            env={"PATH":os.environ["PATH"],"HOME":os.environ["HOME"]}
            if machine=="lab-agent":
                env["ENVARIN_KUBERNETES_TOKEN_FILE"]=str(projected)
            result=sp.run(["dart",f"--packages={client}/apps/cli/.dart_tool/package_config.json",
                           HERE/"federation.dart",url,machine],env=env,input=jwt+"\n",
                          capture_output=True,text=True,timeout=25)
            if result.returncode!=expected or result.stdout or (jwt and jwt in result.stderr):
                raise RuntimeError(f"Dart exchange for {machine} returned {result.returncode}")
        authenticate("lab-agent","",0)
        source.write_text(issue("vault"))
        authenticate("lab-agent","",1)
        assertion=fixture(actions)
        authenticate("lab-schema",assertion,0)
        authenticate("lab-schema",assertion,1)
        print("PASS  Projected service account and single-use CI assertions, audience, subject, signature, expiry, grants")
    finally:
        cluster.doCleanups()


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--client",required=True,type=Path)
    run(parser.parse_args().client.resolve())
