"""Local-only Playwright SSO popup and encrypted session restoration smoke tests."""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from crawl import run


class AppHandler(BaseHTTPRequestHandler):
    idp_origin = ""

    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path == "/login":
            content = f"""<!doctype html><button id="start-sso" onclick="window.open('{self.idp_origin}/idp-login', 'sso-popup')">Sign in</button>"""
            self._html(200, content)
            return
        if self.path.startswith("/callback?"):
            self.send_response(302)
            self.send_header("Set-Cookie", "test-session=ok; HttpOnly; SameSite=Lax")
            self.send_header("Location", "/dashboard")
            self.end_headers()
            return
        if self.path in ("/dashboard", "/settings") and "test-session=ok" in self.headers.get("Cookie", ""):
            self._html(200, '<div id="user-menu">authenticated</div><a href="/settings">settings</a>')
            return
        self.send_response(302)
        self.send_header("Location", "/login")
        self.end_headers()

    def _html(self, status, content):
        body=content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type","text/html")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class IdpHandler(BaseHTTPRequestHandler):
    app_origin = ""

    def log_message(self, *_):
        pass

    def do_GET(self):
        body=b'''<form action="/idp-login" method="POST">
          <input id="idp-user" name="user"/>
          <input id="idp-pass" name="password" type="password"/>
          <button id="idp-submit">Sign in</button>
        </form>'''
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        size=min(int(self.headers.get("Content-Length","0")),1024)
        values=parse_qs(self.rfile.read(size).decode("utf-8"))
        if values.get("user")!=["tester@example.test"] or values.get("password")!=["test-password"]:
            self.send_response(403)
            self.end_headers()
            return
        url=self.app_origin+"/callback?ticket=smoke"
        body=('<script>window.opener.location.href = '+repr(url)+';window.close();</script>').encode()
        self.send_response(200)
        self.send_header("Content-Type","text/html")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class AuthenticatedPopupSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=ThreadingHTTPServer(("127.0.0.1",0),AppHandler)
        cls.idp=ThreadingHTTPServer(("127.0.0.1",0),IdpHandler)
        cls.app_origin=f"http://127.0.0.1:{cls.app.server_port}"
        cls.idp_origin=f"http://127.0.0.1:{cls.idp.server_port}"
        AppHandler.idp_origin=cls.idp_origin
        IdpHandler.app_origin=cls.app_origin
        cls.threads=[]
        for server in (cls.app,cls.idp):
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            cls.threads.append(thread)

    @classmethod
    def tearDownClass(cls):
        for server in (cls.app,cls.idp):
            server.shutdown()
            server.server_close()
        for thread in cls.threads:
            thread.join(timeout=3)

    def _plan(self, directory: str):
        return {
            "base_url":self.app_origin,
            "allowed_origins":[self.app_origin],
            "roles":[{
                "id":"member", "login_url":"/login",
                "authenticated_selector":"#user-menu",
                "sso":{
                    "operator_approved":True,
                    "allowed_idp_origins":[self.idp_origin],
                    "trigger_selector":"#start-sso",
                    "username_selector":"#idp-user",
                    "password_selector":"#idp-pass",
                    "submit_selector":"#idp-submit",
                    "username_env":"ARTEX_TEST_IDP_USER",
                    "password_env":"ARTEX_TEST_IDP_PASSWORD",
                }
            }],
            "protected_paths":["/dashboard","/settings"],
            "max_pages_per_role":8,"max_requests":100,"min_delay_ms":100,
            "navigation_timeout_ms":10000,
            "session_vault":{
                "enabled":True, "operator_approved":True,
                "directory":directory, "ttl_seconds":3600,
            },
        }

    def test_sso_popup_and_role_bound_encrypted_restore(self):
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("cryptography unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            original = {key:os.environ.get(key) for key in (
                "ARTEX_TEST_IDP_USER","ARTEX_TEST_IDP_PASSWORD","ARTEX_BROWSER_VAULT_KEY")}
            os.environ.update({
                "ARTEX_TEST_IDP_USER":"tester@example.test",
                "ARTEX_TEST_IDP_PASSWORD":"test-password",
                "ARTEX_BROWSER_VAULT_KEY":base64.b64encode(b"Z"*32).decode(),
            })
            try:
                plan=self._plan(str(Path(tmp)/"vault"))
                first=run(plan)
                self.assertTrue(first["coverage_complete"],first["gaps"])
                self.assertEqual(first["sessions"][0]["state"],"authenticated")
                self.assertFalse(first["sessions"][0].get("restored",False))
                vault_files=list((Path(tmp)/"vault").glob("*.vault"))
                self.assertEqual(len(vault_files),1)
                ciphertext=vault_files[0].read_bytes()
                self.assertNotIn(b"test-session",ciphertext)
                self.assertNotIn(b"test-password",ciphertext)
                # Clear the login credentials. Successful second run must
                # restore an already authenticated browser session.
                os.environ.pop("ARTEX_TEST_IDP_USER",None)
                os.environ.pop("ARTEX_TEST_IDP_PASSWORD",None)
                second=run(plan)
                self.assertTrue(second["coverage_complete"],second["gaps"])
                self.assertTrue(second["sessions"][0].get("restored",False))
                # Wrong key must refuse to restore and not silently use login.
                os.environ["ARTEX_BROWSER_VAULT_KEY"]=base64.b64encode(b"Y"*32).decode()
                blocked=run(plan)
                self.assertFalse(blocked["coverage_complete"])
                self.assertEqual(blocked["sessions"][0]["blocker"],"session_vault_unavailable")
            finally:
                for key,value in original.items():
                    if value is None: os.environ.pop(key,None)
                    else: os.environ[key]=value

if __name__=="__main__":
    unittest.main()
