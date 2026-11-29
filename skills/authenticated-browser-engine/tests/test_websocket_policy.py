import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from model import new_ledger, validate_plan
from websocket_policy import websocket_http_url, route_websocket


PLAN = {
    "base_url": "https://app.lab.example.test",
    "allowed_origins": ["https://app.lab.example.test"],
    "roles": [{
        "id": "member", "login_url": "/login",
        "authenticated_selector": "#menu",
        "username_selector": "#username", "password_selector": "#password",
        "submit_selector": "#sign-in",
        "username_env": "ARTEX_TEST_T42_USER",
        "password_env": "ARTEX_TEST_T42_PASSWORD",
    }],
    "protected_paths": ["/account"],
    "max_requests": 3,
}


class FakeSocket:
    def __init__(self, url="wss://app.lab.example.test/ws?token=SECRET"):
        self.url = url
        self.closed = []
        self.callback = None
        self.remote = None
        self.sent = []

    def close(self, **kwargs):
        self.closed.append(kwargs)

    def connect_to_server(self):
        self.remote = FakeSocket(url=self.url)
        return self.remote

    def on_message(self, callback):
        self.callback = callback

    def send(self, message):
        self.sent.append(message)


class WebSocketPolicyTests(unittest.TestCase):
    def test_upgrade_canonicalization(self):
        self.assertEqual(
            websocket_http_url("wss://app.lab.example.test/ws?token=SECRET"),
            "https://app.lab.example.test/ws?token=SECRET")
        self.assertIsNone(websocket_http_url("file:///etc/passwd"))
        self.assertIsNone(websocket_http_url("wss://user:pass@app.lab.example.test/ws"))

    def test_default_deny_never_dials_remote_or_consumes_quota(self):
        ledger = new_ledger(validate_plan(PLAN))
        ws = FakeSocket()
        route_websocket(ws, ledger, {"websocket_policy": "block"})
        self.assertTrue(ws.closed)
        self.assertIsNone(ws.remote)
        self.assertEqual(ledger.requests, 0)

    def test_bounded_websocket_requires_operator_approval(self):
        plan = {**PLAN, "websocket_policy": "bounded"}
        with self.assertRaises(ValueError):
            validate_plan(plan)
        validated = validate_plan({
            **plan, "operator_approved_websocket": True,
            "max_websocket_frames": 2,
            "max_websocket_message_bytes": 100,
        })
        self.assertEqual(validated["max_websocket_frames"], 2)

    def test_out_of_scope_websocket_never_connects(self):
        ledger = new_ledger(validate_plan(PLAN))
        ws = FakeSocket("wss://app.lab.example.test.evil.test/ws")
        route_websocket(ws, ledger, {"websocket_policy": "bounded",
                                     "max_websocket_frames": 2,
                                     "max_websocket_message_bytes": 100})
        self.assertTrue(ws.closed)
        self.assertIsNone(ws.remote)

    def test_outbound_frames_use_shared_request_budget(self):
        ledger = new_ledger(validate_plan(PLAN))
        settings = {"websocket_policy": "bounded",
                    "max_websocket_frames": 4,
                    "max_websocket_message_bytes": 100}
        ws = FakeSocket()
        route_websocket(ws, ledger, settings)
        self.assertIsNotNone(ws.remote)
        self.assertEqual(ledger.requests, 1)
        ws.callback("first")
        ws.callback("second")
        self.assertEqual(ws.remote.sent, ["first", "second"])
        self.assertEqual(ledger.requests, 3)
        ws.callback("third")
        self.assertTrue(ws.closed)
        self.assertEqual(ws.remote.sent, ["first", "second"])
        self.assertNotIn("SECRET", str(ws.closed))

    def test_limits_apply_to_both_directions(self):
        ledger = new_ledger(validate_plan(PLAN))
        ws = FakeSocket()
        route_websocket(ws, ledger, {"websocket_policy": "bounded",
                                     "max_websocket_frames": 1,
                                     "max_websocket_message_bytes": 4})
        ws.remote.callback("ok")
        self.assertEqual(ws.sent, ["ok"])
        ws.callback("more")
        self.assertTrue(ws.closed)


if __name__ == "__main__":
    unittest.main()
