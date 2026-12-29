"""Supply three pinned test AKs and a synthetic verifier. Keep simulator state isolated from any host TPM."""
import hashlib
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
    def adapter(name, command):
        helper=home/name
        helper.write_text("#!/bin/sh\nexport HOME="+shlex.quote(os.environ["HOME"])+
                          "\nexport PATH="+shlex.quote(os.environ["PATH"])+"\nexec "+shlex.join(command)+' "$@"\n')
        helper.chmod(0o700)
        return str(helper)
    helper=adapter("sim-quote",cmd)
    verifier=adapter("sim-verifier",[*cmd[:-1],"attestation_service.py","relay","/tmp/relay.json"])
    def install():
        sp.run([*cmd[:-1],"test_service.py","install"],
               input=(home/"trust.json.signed").read_bytes(),check=True,timeout=20)
        sp.run([cmd[0],"exec","-d",container,"python","-B","attestation_service.py",
                "serve","/tmp/server.json"],check=True,timeout=10)
    lease.install_ci=install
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
    lease.settings["trust"]=dict(helper=helper,verifier=verifier,keys=keys, old=digest(bytes(32)).hex(),
        new=digest(first).hex(),updated=digest(digest(first+bytes.fromhex("55"*32))).hex(),
        profile=str(path),directory=str(directory),file=str(home/"trust.json"))
