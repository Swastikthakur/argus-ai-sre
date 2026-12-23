"""Private relay policy tests, no actual network or secrets."""

import json
import os
import tempfile
import shutil
from pathlib import Path
import unittest
from unittest.mock import patch

from argus import local_model


class LocalModelTests(unittest.TestCase):
    def setUp(self):
        self.env = {
            "ARGUS_PRODUCTION": "1",
            "ARGUS_PUBLIC_DEMO": "0",
            "ARGUS_LOCAL_MODEL_RELAY_TOKEN": "0123456789abcdef" * 4,
        }
        self.body = {
            "model": local_model.MODEL,
            "messages": [{"role": "system", "content": "fixture"}, {"role": "user", "content": "fixture"}],
            "max_tokens": 100,
        }

    def test_fixed_endpoint_bearer_tls_and_bounded_response(self):
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch.object(local_model.ssl, "create_default_context") as ssl_context,
            patch.object(local_model.http.client, "HTTPSConnection") as connection,
        ):
            reply = connection.return_value.getresponse.return_value
            reply.status = 200
            reply.read.return_value = b'{"choices":[]}'
            self.assertEqual(local_model.complete(self.body), {"choices": []})
            ssl_context.assert_called_once_with(cafile="/run/private-idp/ca.crt")
            connection.assert_called_once_with(
                "host.lima.internal", 11435, timeout=30, context=ssl_context.return_value
            )
            args, kw = connection.return_value.request.call_args
            self.assertEqual(args, ("POST", "/v1/chat/completions"))
            self.assertEqual(kw["headers"]["Authorization"], "Bearer " + self.env["ARGUS_LOCAL_MODEL_RELAY_TOKEN"])
            self.assertEqual(json.loads(kw["body"]), self.body)
            reply.read.assert_called_once_with(local_model.MAX_RESULT + 1)
            connection.return_value.close.assert_called_once()

    def test_no_cloud_no_public_no_arbitrary_model(self):
        for overrides in (
            {"ARGUS_PUBLIC_DEMO": "1"},
            {"ARGUS_LLM_BASE_URL": "https://example.invalid"},
            {"ARGUS_LLM_API_KEY": "fixture"},
            {"ARGUS_LOCAL_MODEL_RELAY_TOKEN": "weak"},
        ):
            with (
                patch.dict(os.environ, self.env | overrides, clear=True),
                patch.object(local_model.ssl, "create_default_context"),
                patch.object(local_model.http.client, "HTTPSConnection") as connection,
            ):
                with self.assertRaises(RuntimeError):
                    local_model.complete(self.body)
                connection.assert_not_called()
        for overrides in (
            {"model": "other"},
            {"stream": True},
            {"max_tokens": 2001},
            {"tools": []},
            {"messages": [{"role": "system", "content": "x" * 13000}, {"role": "user", "content": "x"}]},
        ):
            with (
                patch.dict(os.environ, self.env, clear=True),
                patch.object(local_model.ssl, "create_default_context"),
                patch.object(local_model.http.client, "HTTPSConnection") as connection,
            ):
                with self.assertRaises(ValueError):
                    local_model.complete(self.body | overrides)
                connection.assert_not_called()

    def test_redirect_and_oversized_response_are_rejected(self):
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch.object(local_model.ssl, "create_default_context"),
            patch.object(local_model.http.client, "HTTPSConnection") as connection,
        ):
            reply = connection.return_value.getresponse.return_value
            reply.status = 302
            with self.assertRaises(RuntimeError):
                local_model.complete(self.body)
            reply.status = 200
            reply.read.return_value = b"x" * (local_model.MAX_RESULT + 1)
            with self.assertRaises(ValueError):
                local_model.complete(self.body)
            self.assertEqual(connection.call_count, 2)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_private_compose_requires_explicit_opt_in_and_distinct_secret(self):
        from scripts import prepare_local_argus, private_compose

        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "fixture"
            prepare_local_argus.prepare(target)
            cfg = private_compose.read_config(target / "private.env")
            cfg["ARGUS_LOCAL_OIDC_BOOTSTRAP_USER"] = cfg["ARGUS_LOCAL_OIDC_BOOTSTRAP_PASSWORD"] = ""
            cfg["ARGUS_OIDC_ORG_CREATORS"] = '["synthetic-fixture-owner"]'
            self.assertTrue(private_compose.validate(cfg, local_oidc=True))
            with self.assertRaisesRegex(ValueError, "explicit --local-model"):
                private_compose.validate(cfg, local_oidc=True, local_model=True)
            cfg["ARGUS_LOCAL_MODEL_RELAY_TOKEN"] = self.env["ARGUS_LOCAL_MODEL_RELAY_TOKEN"]
            with self.assertRaisesRegex(ValueError, "explicit --local-model"):
                private_compose.validate(cfg, local_oidc=True)
            with self.assertRaisesRegex(ValueError, "never bootstrap"):
                private_compose.validate(cfg, local_oidc=True, local_model=True, bootstrap=True)
            self.assertTrue(private_compose.validate(cfg, local_oidc=True, local_model=True))
            with patch.dict(
                os.environ,
                {
                    "ARGUS_LLM_BASE_URL": "https://example.invalid",
                    "ARGUS_PROVIDER": "groq",
                    "ARGUS_LOCAL_MODEL_RELAY_TOKEN": "override",
                },
            ):
                derived = private_compose.compose_environment(cfg, True)
                for key in ("ARGUS_LLM_BASE_URL", "ARGUS_PROVIDER", "ARGUS_LOCAL_MODEL_RELAY_TOKEN"):
                    self.assertNotIn(key, derived)
            cfg["ARGUS_LOCAL_MODEL_RELAY_TOKEN"] = cfg["ARGUS_AUDIT_KEY"]
            with self.assertRaisesRegex(ValueError, "distinct|independently"):
                private_compose.validate(cfg, local_oidc=True, local_model=True)
