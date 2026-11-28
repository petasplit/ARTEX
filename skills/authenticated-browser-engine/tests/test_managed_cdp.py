import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from managed_cdp import managed_cdp_endpoint, connect_managed

GOOD = "ws://127.0.0.1:45021/cdp/" + "a" * 64 + "/devtools/browser"

class ManagedCDPAdmissionTests(unittest.TestCase):
    def test_exact_artex_token_endpoint(self):
        self.assertEqual(managed_cdp_endpoint({"ARTEX_BROWSER_MANAGED_CDP_ENDPOINT": GOOD}), GOOD)

    def test_reject_external_or_unguarded_browser_endpoints(self):
        for url in (
            "ws://example.com:45021/cdp/" + "a"*64 + "/devtools/browser",
            "ws://localhost:45021/cdp/" + "a"*64 + "/devtools/browser",
            "ws://127.0.0.1:45021/devtools/browser/" + "a"*64,
            "ws://127.0.0.1:45021/cdp/" + "z"*64 + "/devtools/browser",
            GOOD + "?debug=1",
            GOOD.replace("ws://", "wss://"),
            "ws://user:password@127.0.0.1:45021/cdp/" + "a"*64 + "/devtools/browser",
            "ws://127.0.0.1:0/cdp/" + "a"*64 + "/devtools/browser",
            "",
        ):
            with self.subTest(url=url[:50]):
                with self.assertRaises(ValueError):
                    managed_cdp_endpoint({"ARTEX_BROWSER_MANAGED_CDP_ENDPOINT": url})

    def test_only_valid_endpoint_passed_to_playwright(self):
        calls=[]
        class Chromium:
            def connect_over_cdp(self, uri, timeout):
                calls.append((uri,timeout))
                return "connected"
        class Playwright:
            chromium=Chromium()
        self.assertEqual(connect_managed(Playwright(), {"ARTEX_BROWSER_MANAGED_CDP_ENDPOINT": GOOD}), "connected")
        self.assertEqual(calls, [(GOOD, 10000)])

    def test_bad_endpoint_never_connects(self):
        class Chromium:
            def connect_over_cdp(self, *args, **kwargs):
                raise AssertionError("must not connect")
        class Playwright:
            chromium=Chromium()
        with self.assertRaises(ValueError):
            connect_managed(Playwright(), {"ARTEX_BROWSER_MANAGED_CDP_ENDPOINT": "ws://127.0.0.1:9999/"})
if __name__ == "__main__":
    unittest.main()
