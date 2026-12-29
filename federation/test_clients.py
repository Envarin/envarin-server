import json
from pathlib import Path
import unittest
from clients import configure

HERE=Path(__file__).parent


class RealmTest(unittest.TestCase):
    def setUp(self):
        self.realm=json.loads((HERE.parent/"examples/lab/envarin-realm.json").read_bytes())
        self.plan=json.loads((HERE/"example.json").read_bytes())

    def test_exact_client_changes(self):
        users=json.dumps(self.realm["users"])
        configure(self.realm,self.plan)
        self.assertEqual(users,json.dumps(self.realm["users"]))
        clients={c["clientId"]:c for c in self.realm["clients"]}
        self.assertIn("secret",clients["lab-witness"])
        self.assertNotIn("secret",clients["lab-agent"])
        self.assertEqual(clients["lab-schema"]["clientAuthenticatorType"],"federated-jwt")
        self.assertIn("envarin.schema",clients["lab-schema"]["defaultClientScopes"])
        self.assertEqual([p["config"]["supportsClientAssertionReuse"]
                          for p in self.realm["identityProviders"]],["true","false"])

    def test_duplicate_client(self):
        self.plan["providers"][1]["clients"]["lab-agent"]="repo:example/other:environment:prod"
        with self.assertRaises(ValueError):
            configure(self.realm,self.plan)

    def test_unscoped_subject(self):
        self.plan["providers"][0]["clients"]["lab-agent"]="system:serviceaccount:default:*"
        with self.assertRaises(ValueError):
            configure(self.realm,self.plan)

    def test_wrong_issuer(self):
        self.plan["providers"][1]["jwks"]="https://example.invalid"
        with self.assertRaises(ValueError):
            configure(self.realm,self.plan)
