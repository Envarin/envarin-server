"""Supply three pinned test AKs and a synthetic verifier. Keep simulator state isolated from any host TPM."""
import base64
import hashlib
import secrets
import json
import os
import shlex
import shutil
import subprocess as sp


def prepare(lease, client, home, issuer, api):
    from machine_fixture import profile
    container = sp.check_output([
        "docker","run","-d","--network","none","-v",f"{client}/integrations/protection:/tests:ro",
        "envarin-protection-test","swtpm","socket","--tpm2","--tpmstate","dir=/tmp",
        "--ctrl","type=unixio,path=/tmp/sim.ctrl","--server","type=unixio,path=/tmp/sim",
        "--flags","not-need-init,startup-clear"],text=True).strip()
    lease.addCleanup(sp.run, ["docker","rm","-f",container], capture_output=True)
    cmd = [shutil.which("docker"),"exec","-i",container,"python","-B","simulator.py"]
    keys = json.loads(sp.check_output([*cmd,"init"],stdin=sp.DEVNULL,timeout=20))
    if len(set(keys))!=3:
        raise RuntimeError("Duplicate fixture AK")
    # Two synthetic inventory records never get access to a service account.
    import cryptography.hazmat.primitives.asymmetric.rsa as rsa
    from cryptography.hazmat.primitives import serialization
    reserve = [dict(pin=base64.b64encode(secrets.token_bytes(32)).decode(),ak=base64.b64encode(
        rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()) for _ in range(2)]
    def adapter(name, command):
        helper=home/name
        helper.write_text("#!/bin/sh\nexport HOME="+shlex.quote(os.environ["HOME"])+
                          "\nexport PATH="+shlex.quote(os.environ["PATH"])+"\nexec "+shlex.join(command)+' "$@"\n')
        helper.chmod(0o700)
        return str(helper)
    helper=adapter("sim-quote",cmd)
    verifier=adapter("sim-verifier",[*cmd[:-1],"attestation_service.py","relay","/tmp/relay.json"])
    # In the lab only, emulate three separate customer custodians on this host.
    import governance as g
    from uuid import uuid4
    import time
    def artifact(name):
        return home/("trust.json."+name)
    controller = home/"controller"
    controller.mkdir(mode=0o700)
    def fleet_policy(project, env, owner):
        policy = [g.POLICY, project, env, owner, g.generate(home/"controller.pem"), "2"]
        for i in range(2):
            policy.extend([str(uuid4()), g.generate(home/f"admin{i}.pem")])
        g.v.write(artifact("policy"), g.compact(policy))
    lease.fleet_policy = fleet_policy

    def fleet_permit(n):
        p = g.load(artifact("policy"))
        req = g.load(artifact(f"request{n}"))
        if n:
            stage = req["stages"][0][3]
            observation = sp.check_output([cmd[0],"exec",container,"cat",f"/tmp/state/{stage}.health"])
            g.v.write(home/(stage+".health"), observation)
        proposal = g.propose(p, req, home, int(time.time()))
        approvals = [g.approve(p, proposal, person, g.v.signing_key(home/f"admin{i}.pem"), int(time.time()))
                     for i, person in enumerate(p[6::2])]
        permit = g.release(p, proposal, approvals, g.v.signing_key(home/"controller.pem"), controller)
        g.v.write(artifact(f"permit{n}"), g.compact(permit))
        # Also challenge server-side quorum enforcement with a valid controller signature.
        permit["approvals"] = approvals[:1]
        permit["signature"] = g.v.b64(g.v.signing_key(home/"controller.pem").sign(
            g.compact([g.RELEASE, permit["report"], permit["approvals"]])))
        g.v.write(artifact(f"permit{n}.invalid"), g.compact(permit))
    lease.fleet_permit = fleet_permit

    def cert_pins():
        return json.loads(sp.check_output([*cmd[:-1],"-c",
            "import json,test_service;from pathlib import Path;"
            "s,c=test_service.credentials(Path('/tmp'));"
            "print(json.dumps(dict(server=c['peer_sha256'],client=s['peer_sha256'])))"],
            stdin=sp.DEVNULL,timeout=20))
    lease.cert_pins=cert_pins
    def install(config=None):
        data = config or dict(packet=g.load(artifact("signed")), governance=dict(
            governance=g.load(artifact("policy")),authorization=g.load(artifact("permit0"))))
        sp.run([*cmd[:-1],"-c","import json,sys,test_service;from pathlib import Path;"
                "test_service.install(Path('/tmp'),**json.load(sys.stdin))"],
               input=g.compact(data),check=True,timeout=20)
        sp.run([cmd[0],"exec","-d",container,"python","-B","attestation_service.py",
                "serve","/tmp/server.json"],check=True,timeout=10)
    lease.install_ci=install
    def stale_crl():
        sp.run([cmd[0],"exec",container,"cp","/tmp/stale","/tmp/crls"],check=True,timeout=10)
    lease.stale_crl=stale_crl
    def advance():
        lease.drift()
        sp.run([*cmd[:-1],"-c","import test_service; test_service.advance()"],
               stdin=sp.DEVNULL,check=True,timeout=10)
    lease.advance_ci=advance
    lease.bind_ci=lambda pin: sp.check_output(
        [*cmd[:-1],"-c","import sys,test_verifier; print(test_verifier.setup(sys.stdin.read())[1])"],
        input=pin,text=True,timeout=20).strip()
    lease.drift = lambda: sp.run([*cmd, "drift"],stdin=sp.DEVNULL,check=True,timeout=10)
    future=home/"replacement"
    future.mkdir()
    path, directory=profile(future,issuer,api,"lab-leased")
    digest=lambda value: hashlib.sha256(value).digest()
    first=digest(bytes(32)+bytes.fromhex("55"*32))
    lease.settings["trust"]=dict(helper=helper,verifier=verifier,keys=keys,reserve=reserve, old=digest(bytes(32)).hex(),
        new=digest(first).hex(),updated=digest(digest(first+bytes.fromhex("55"*32))).hex(),
        profile=str(path),directory=str(directory),file=str(home/"trust.json"))
