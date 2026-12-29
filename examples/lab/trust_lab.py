"""Supply two pinned test AKs. Keep simulator state isolated from any host TPM."""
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
    if keys[0]==keys[1]:
        raise RuntimeError("Duplicate fixture AK")
    helper=home/"sim-quote"
    helper.write_text("#!/bin/sh\nexport HOME="+shlex.quote(os.environ["HOME"])+
                      "\nexport PATH="+shlex.quote(os.environ["PATH"])+"\nexec "+shlex.join(cmd)+' "$@"\n')
    helper.chmod(0o700)
    lease.drift = lambda: sp.run([*cmd, "drift"],stdin=sp.DEVNULL,check=True,timeout=10)
    future=home/"replacement"
    future.mkdir()
    path, directory=profile(future,issuer,api,"lab-leased")
    digest=lambda value: hashlib.sha256(value).digest()
    lease.settings["trust"]=dict(helper=str(helper), keys=keys, old=digest(bytes(32)).hex(),
        new=digest(digest(bytes(32)+bytes.fromhex("55"*32))).hex(),
        profile=str(path),directory=str(directory),file=str(home/"trust.json"))
