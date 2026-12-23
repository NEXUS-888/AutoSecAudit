"""
Flaws that a scan of OWASP Juice Shop missed or got wrong, rebuilt as small fixture apps:
a JavaScript front end that answers every unknown address with its home page.
"""

import json
import time
import unittest

from flask import Flask, Response, jsonify, request

from core.crawler import WebCrawler, extract_js_endpoints
from plugins.api_abuse_plugin import APIAbuseScanner
from plugins.sqli_plugin import SQLiScanner
from testbed.testsupport import run_fixture_server

HOME = "<!DOCTYPE html><html><head><title>Shop</title></head><body>" + "<p>Welcome to the shop</p>" * 60 + \
       '<script src="/main.js"></script></body></html>'

# The call styles found in Juice Shop's own bundle
BUNDLE = """
search(e){return this.http.get(`${this.hostServer}/rest/products/search?q=${e}`).pipe(x)}
login(e){return this.http.post(this.hostServer+"/rest/user/login",e).pipe(x)}
question(e){return this.http.get(this.hostServer+"/rest/user/security-question?email="+e)}
change(e){return this.http.get(this.hostServer+"/rest/user/change-password?current="+e.current)}
share="https://twitter.com/intent/tweet?text=";cdn="//cdn.example.com/lib?v=1";
"""


class JavaScriptCalls(unittest.TestCase):
    def setUp(self):
        self.found = {(e.method, e.path): e.params for e in extract_js_endpoints(BUNDLE, "/main.js")}

    def test_parameter_in_a_template_string_is_found(self):
        self.assertEqual(self.found.get(("GET", "/rest/products/search")), ["q"])

    def test_parameter_in_a_joined_string_is_found(self):
        self.assertEqual(self.found.get(("GET", "/rest/user/security-question")), ["email"])

    def test_method_is_kept_when_the_host_comes_first(self):
        self.assertIn(("POST", "/rest/user/login"), self.found)
        self.assertNotIn(("GET", "/rest/user/login"), self.found)

    def test_password_change_address_is_never_attacked(self):
        self.assertFalse([p for _, p in self.found if "change-password" in p])

    def test_other_sites_are_ignored(self):
        self.assertFalse([p for _, p in self.found if "twitter" in p or "cdn" in p or "intent" in p])

    def test_huge_minified_file_is_read_quickly(self):
        start = time.monotonic()
        extract_js_endpoints("a" * 1_000_000 + ".get(" * 50_000 + "`${" * 50_000)
        self.assertLess(time.monotonic() - start, 5)


def _shop():
    """Search and login are injectable, the way Juice Shop's are."""
    app = Flask("shop")

    @app.get("/main.js")
    def bundle():
        return Response(BUNDLE, mimetype="application/javascript")

    @app.get("/rest/products/search")
    def search():
        q = request.args.get("q", "")
        if "--" in q:
            return Response("<title>Error: SQLITE_ERROR: incomplete input</title>", status=500)
        return jsonify(status="success", data=[])

    @app.post("/rest/user/login")
    def login():
        data = request.get_json(silent=True) or request.form
        if data.get("email", "").startswith("' OR 1=1--"):
            return jsonify(authentication={"token": "abc", "umail": "admin@shop.test"})
        return Response("Invalid email or password.", status=401)

    @app.route("/api/<path:_>", methods=["GET", "POST"])
    def api(_):
        return Response("<title>Error: Unexpected path</title>", status=500)

    @app.route("/", defaults={"_": ""}, methods=["GET", "POST"])
    @app.route("/<path:_>", methods=["GET", "POST"])
    def home(_):
        return HOME
    return app


class ShopIsScanned(unittest.TestCase):
    def test_crawler_hands_the_search_parameter_to_the_scanners(self):
        with run_fixture_server(_shop()) as srv:
            found = WebCrawler(max_pages=5).crawl(srv.base_url).get_injectable_endpoints()
        self.assertIn(("/rest/products/search", "q"), {(e["path"], e["param"]) for e in found})

    def test_search_and_login_injection_are_found(self):
        with run_fixture_server(_shop()) as srv:
            scanner = SQLiScanner(mock_mode=False)
            scanner.configure(srv.base_url)
            scanner.set_discovered_endpoints([{"path": "/rest/products/search", "param": "q", "method": "GET"}])
            scanner.run()
        kinds = {(r["endpoint"].split("?")[0], r["type"]) for r in scanner.results}
        self.assertIn(("/rest/products/search", "error_based"), kinds)
        self.assertIn(("/rest/user/login", "login_bypass"), kinds)

    def test_home_page_is_not_reported_as_api_documentation(self):
        with run_fixture_server(_shop()) as srv:
            scanner = APIAbuseScanner(mock_mode=False)
            scanner.configure(srv.base_url)
            scanner._discover_endpoints(srv.base_url, "127.0.0.1", 80)
        self.assertEqual([r["title"] for r in scanner.results], [])

    def test_real_api_documentation_is_still_reported(self):
        app = _shop()
        app.add_url_rule("/openapi.json", "spec", lambda: Response(json.dumps({"openapi": "3.0.0", "paths": {}}), mimetype="application/json"))
        with run_fixture_server(app) as srv:
            scanner = APIAbuseScanner(mock_mode=False)
            scanner.configure(srv.base_url)
            scanner._discover_endpoints(srv.base_url, "127.0.0.1", 80)
        self.assertEqual([r["endpoint"] for r in scanner.results], ["/openapi.json"])


class ErrorText(unittest.TestCase):
    def test_sqlite_error_without_brackets_counts(self):
        self.assertTrue(SQLiScanner._check_sql_errors('Error: SQLITE_ERROR: near ";": syntax error'))

    def test_ordinary_text_does_not(self):
        self.assertIsNone(SQLiScanner._check_sql_errors("Our SQLite error handling guide explains near misses"))


if __name__ == "__main__":
    unittest.main()
