import base64
import json
import os
import unittest
from unittest.mock import patch

import server


def jwt_with_role(role):
    header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps({"role": role}).encode()).decode().rstrip("=")
    return f"{header}.{payload}.signature"


class PublicAuthConfigTests(unittest.TestCase):
    def config(self, url, key, vercel=""):
        return patch.dict(os.environ, {
            "SUPABASE_URL": url,
            "SUPABASE_ANON_KEY": key,
            "VERCEL": vercel,
        })

    def test_legacy_anon_jwt_is_returned(self):
        key = jwt_with_role("anon")
        with self.config("https://project.supabase.co", key):
            self.assertEqual(server.public_auth_config(), {
                "supabaseUrl": "https://project.supabase.co",
                "supabaseAnonKey": key,
            })

    def test_publishable_key_is_returned(self):
        key = "sb_publishable_example"
        with self.config("https://project.supabase.co/", key):
            self.assertEqual(server.public_auth_config()["supabaseAnonKey"], key)

    def test_service_role_and_secret_keys_are_never_returned(self):
        for key in (jwt_with_role("service_role"), "sb_secret_example"):
            with self.subTest(key=key[:16]), self.config("https://project.supabase.co", key):
                self.assertEqual(server.public_auth_config(), {"supabaseUrl": "", "supabaseAnonKey": ""})

    def test_production_requires_https(self):
        with self.config("http://localhost:54321", "sb_publishable_example", vercel="1"):
            self.assertEqual(server.public_auth_config(), {"supabaseUrl": "", "supabaseAnonKey": ""})

    def test_rejects_url_credentials_and_query_parameters(self):
        key = "sb_publishable_example"
        for url in ("https://user:pass@project.supabase.co", "https://project.supabase.co?token=x"):
            with self.subTest(url=url), self.config(url, key):
                self.assertEqual(server.public_auth_config(), {"supabaseUrl": "", "supabaseAnonKey": ""})


if __name__ == "__main__":
    unittest.main()
