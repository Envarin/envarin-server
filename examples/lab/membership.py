"""Trusted synthetic enrollment fixture. No access tokens are exposed to the harness."""
import base64
import http.cookiejar
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import secrets
import select
import subprocess as sp
import tempfile
from urllib import error, parse, request
from uuid import uuid4

HERE = Path(__file__).resolve().parent
SUBJECT = "00000000-0000-4000-8000-000000000003"


class LoginForm(HTMLParser):
    action = None

    def handle_starttag(self, name, attrs):
        if name == "form" and dict(attrs).get("id") == "kc-form-login":
            self.action = dict(attrs)["action"]


def authorize(issuer, link, password, username="lab-member", *, web_origin=None):
    """Submit only the temporary Keycloak realm's login form, like a browser."""
    if not link.startswith(issuer + "/protocol/openid-connect/auth?"):
        raise ValueError("Unexpected authorization endpoint")
    query = parse.parse_qs(parse.urlsplit(link).query)
    if query["code_challenge_method"] != ["S256"] or "code_verifier" in query:
        raise ValueError("Expected S256 PKCE")
    # Match browsers' secure-context treatment of loopback for this lab issuer
    # only. Never return realm cookies to the native redirect listener.
    class LabCookies(http.cookiejar.DefaultCookiePolicy):
        def return_ok(self, cookie, req):
            return req.full_url.startswith(issuer + "/") and super().return_ok(cookie, req)

    jar = http.cookiejar.CookieJar(LabCookies(secure_protocols=("https", "http")))
    class FragmentReturn(request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if web_origin and newurl.startswith(web_origin + "/#"):
                return None
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    browser = request.build_opener(request.ProxyHandler({}), request.HTTPCookieProcessor(jar), FragmentReturn())
    form = LoginForm()
    with browser.open(link, timeout=10) as page:
        form.feed(page.read().decode())
    if not form.action or not form.action.startswith(issuer + "/login-actions/"):
        raise ValueError("Unexpected sign-in form")
    callback = query["redirect_uri"][0]
    if not callback.startswith("http://127.0.0.1:"):
        raise ValueError("Expected loopback redirect")
    if web_origin:
        if callback != web_origin + "/" or query["response_mode"] != ["fragment"]:
            raise ValueError("Unexpected web callback")
    else:
        try:
            browser.open(callback + "?state=incorrect&code=sample", timeout=5)
        except error.HTTPError as ex:
            if ex.code != 400:
                raise
        else:
            raise ValueError("Unexpected callback state accepted")
    form_data = parse.urlencode({"username": username, "password": password}).encode()
    origin = issuer.split('/realms/')[0]
    login = request.Request(form.action, form_data, {"Origin": origin, "Referer": link})
    try:
        page = browser.open(login, timeout=10)
    except error.HTTPError as ex:
        location = ex.headers.get("Location", "")
        if web_origin and ex.code == 302 and location.startswith(web_origin + "/#"):
            return parse.urlsplit(location).fragment
        notice = re.search(r'<p class="instruction">([^<>]+)</p>', ex.read().decode())
        raise RuntimeError(notice.group(1) if notice else "Login form rejected") from ex
    with page as result:
        if result.url.split("?")[0] != callback:
            raise ValueError("Login did not return to the native client")


def vault(binary, directory, root, unlock):
    def call(op, passwords):
        cmd = [binary, "vault", "member", op, directory, "laptop"]
        raw = "\n".join(passwords) + '\n{"op":"info"}\n'
        output = sp.run(cmd, input=raw, text=True, stdout=sp.PIPE, check=True, timeout=15).stdout
        return json.loads(output)["ok"]
    info = call("init", [root])
    call("add", [root, unlock])
    pin = info["identity"]
    if len(base64.b64decode(pin, validate=True)) != 32:
        raise ValueError("Invalid root fingerprint")
    return pin


def test(client, issuer, url, slot, password, sql, restart, interactive):
    binary = client / "target/release/envarin-device"
    sp.run(["cargo", "build", "--release", "--locked", "--bin", "envarin-device"], cwd=client, check=True)
    sp.run(["dart", "pub", "get", "--enforce-lockfile"], cwd=client / "apps/cli", check=True)
    api, path = url.split("/v1/")
    env = {**os.environ, "ENVARIN_POC_DEVICE": str(binary)}
    with tempfile.TemporaryDirectory() as temp:
        org, direct, supplier = [str(uuid4()) for _ in range(3)]
        identities = []
        for label, identity in [("direct", direct), ("supplier", supplier)]:
            root, unlock = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
            directory = str(Path(temp) / label)
            pin = vault(binary, directory, root, unlock)
            identities.append(dict(id=identity, pin=pin, directory=directory, root=root, unlock=unlock))
        sql(f"""BEGIN;
            INSERT INTO organization(id, display_name) VALUES ('{org}', 'Deployment partner');
            INSERT INTO membership(id, issuer, subject, organization_id, display_name, root_pin, expires_at)
            VALUES ('{direct}','{issuer}','{SUBJECT}',NULL,'Direct collaborator','{identities[0]["pin"]}',now()+interval '1 hour'),
                   ('{supplier}','{issuer}','{SUBJECT}','{org}','Partner member','{identities[1]["pin"]}',now()+interval '1 hour');
            INSERT INTO delivery_grant(slot_id,relationship_id,issuer,subject,client_id,action,expires_at)
            VALUES ('{slot}','{direct}','{issuer}','{SUBJECT}','envarin-cli','consume',now()+interval '1 hour'),
                   ('{slot}','{supplier}','{issuer}','{SUBJECT}','envarin-cli','publish',now()+interval '1 hour');
            COMMIT;""")
        if interactive:
            print("Temporary local Keycloak account lab-member", password, flush=True)
            for identity in identities:
                print(Path(identity['directory']).name, 'vault', identity['directory'], 'label laptop',
                      'device password', identity['unlock'], 'relationship password', identity['root'], flush=True)
            sp.run(["dart", client / "apps/cli/bin/envarin.dart", "connect", issuer, api], check=True, env=env)
            return
        cmd = ["dart", f"--packages={client}/apps/cli/.dart_tool/package_config.json", HERE / "membership.dart"]
        with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, text=True, env=env) as peer:
            try:
                def send(value):
                    peer.stdin.write(json.dumps(value) + "\n")
                    peer.stdin.flush()
                send(dict(issuer=issuer, api=api, identities=identities, path="/v1/"+path))
                while peer.poll() is None:
                    if not select.select([peer.stdout], [], [], 40)[0]:
                        raise RuntimeError("Interactive lab timed out")
                    message = peer.stdout.readline().strip()
                    if not message:
                        break
                    if message.startswith("http://"):
                        authorize(issuer, message, password)
                    elif message == "restart":
                        restart()
                        send(True)
                    elif message == "expire-challenge":
                        sql(f"UPDATE selection_challenge SET expires_at=now() WHERE membership_id='{direct}';")
                        send(True)
                    elif message == "suspend":
                        sql(f"UPDATE organization SET suspended_at=now() WHERE id='{org}';")
                        send(True)
                    elif message == "expire":
                        sql(f"UPDATE membership SET expires_at=now() WHERE id='{direct}';")
                        send(True)
                    elif message.startswith("PASS"):
                        print(message)
                        if peer.wait(timeout=10) == 0:
                            return
                    else:
                        raise RuntimeError("Unexpected test event")
                raise RuntimeError("Interactive exchange failed")
            finally:
                if peer.poll() is None:
                    peer.kill()
