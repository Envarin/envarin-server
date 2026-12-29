"""Configure an Envarin service client in an offline Keycloak realm import."""
import argparse
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit


def https(value):
    url = urlsplit(value)
    return (url.scheme=="https" and url.hostname and url.username is None
            and not url.query and not url.fragment)


def issuer(realm, alias, external, audience, *, kubernetes, jwks=None, public_key=None):
    if (not re.fullmatch(r"[a-zA-Z0-9._-]+",alias) or not https(audience) or not https(external)
            or bool(jwks) == bool(public_key) or (jwks and not https(jwks))
            or any(p["alias"] == alias or p["config"].get("issuer") == external
                   for p in realm.get("identityProviders", []))):
        raise ValueError("Invalid or duplicate assertion issuer")
    config = dict(issuer=external, clientId=audience, validateSignature="true",
                  supportsClientAssertions="true", allowClientIdAsAudience="true",
                  supportsClientAssertionReuse="true" if kubernetes else "false",
                  fedClientAssertionMaxExp="600" if kubernetes else "300",
                  useJwksUrl="true" if jwks else "false")
    if jwks:
        config["jwksUrl"] = jwks
    else:
        config["publicKeySignatureVerifier"] = public_key
    realm.setdefault("identityProviders", []).append(dict(
        alias=alias, providerId="oidc", enabled=True, hideOnLogin=True,
        linkOnly=True, config=config))


def bind(realm, client, alias, subject):
    """Preserve the client and service user IDs so existing grants remain scoped."""
    if not subject or "*" in subject or not any(p["alias"] == alias for p in realm["identityProviders"]):
        raise ValueError("Expected an exact external identity")
    [entry] = [c for c in realm["clients"] if c["clientId"] == client]
    if (entry.get("protocol")!="openid-connect" or not entry.get("serviceAccountsEnabled") or entry.get("publicClient") or
            entry.get("standardFlowEnabled") or entry.get("directAccessGrantsEnabled")
            or entry.get("fullScopeAllowed", True)):
        raise ValueError("Expected a scoped machine client")
    for c in realm["clients"]:
        attributes = c.get("attributes", {})
        if (attributes.get("jwt.credential.issuer") == alias
                and attributes.get("jwt.credential.sub") == subject):
            raise ValueError("Duplicate federated identity")
    entry.pop("secret", None)
    entry["clientAuthenticatorType"] = "federated-jwt"
    entry.setdefault("attributes", {}).update({
        "jwt.credential.issuer": alias, "jwt.credential.sub": subject,
        "access.token.lifespan": "120",
    })


def configure(realm, plan):
    """The local operator selects the trust roots. Do not fetch metadata from a JWT."""
    if set(plan) != {"audience","providers"} or not plan["providers"]:
        raise ValueError("Missing or unexpected settings")
    assigned=set()
    for spec in plan["providers"]:
        kind, alias = spec["kind"], spec["alias"]
        if kind == "github":
            if set(spec) != {"kind","alias","clients"}:
                raise ValueError("GitHub issuer and keys are fixed")
            external = "https://token.actions.githubusercontent.com"
            jwks = external+"/.well-known/jwks"
        elif kind == "kubernetes":
            if set(spec) != {"kind","alias","clients","issuer","jwks"}:
                raise ValueError("Expected protected Kubernetes issuer settings")
            external, jwks = spec["issuer"], spec["jwks"]
            if external == "https://token.actions.githubusercontent.com":
                raise ValueError("Wrong trust policy")
        else:
            raise ValueError("Unknown provider")
        issuer(realm,alias,external,plan["audience"],kubernetes=kind=="kubernetes",jwks=jwks)
        if not spec["clients"]:
            raise ValueError("Expected one or more service accounts")
        for client,subject in spec["clients"].items():
            if client in assigned:
                raise ValueError("Ambiguous service account")
            if kind=="kubernetes" and not re.fullmatch(r"system:serviceaccount:[a-z0-9-]+:[a-z0-9.-]+",subject):
                raise ValueError("Expected namespace and service account")
            if kind=="github" and (not subject.startswith("repo:") or subject.endswith(":pull_request")):
                raise ValueError("Expected a protected repository subject")
            bind(realm,client,alias,subject)
            assigned.add(client)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description="Prepare an offline Keycloak realm import")
    for arg in ("realm","plan","output"):
        parser.add_argument(arg,type=Path)
    args=parser.parse_args()
    realm=json.loads(args.realm.read_bytes())
    configure(realm,json.loads(args.plan.read_bytes()))
    with os.fdopen(os.open(args.output,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"w") as out:
        json.dump(realm,out,indent=2)
