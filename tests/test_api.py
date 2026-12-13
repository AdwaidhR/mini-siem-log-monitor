import io
import os
import tempfile
import unittest

from siem.app import create_app


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.client = create_app(os.path.join(self.tmp.name, "t.db")).test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def load(self):
        r = self.client.post("/api/load-sample")
        self.assertEqual(r.status_code, 200)
        return r.get_json()

    def test_empty_state(self):
        s = self.client.get("/api/summary").get_json()
        self.assertEqual((s["events_total"], s["alerts_total"], s["timeline"]), (0, 0, []))

    def test_sample_data_produces_expected_detections(self):
        self.load()
        rules = {a["rule_id"] for a in self.client.get("/api/alerts").get_json()}
        expected = {"ssh_bruteforce", "ssh_password_spray", "ssh_compromise", "root_ssh_login", "off_hours_login", "sudo_failures",
                    "sensitive_sudo", "new_user_created", "web_sql_injection", "web_path_traversal", "web_cross_site_scripting",
                    "web_log4shell_jndi_lookup", "web_scanner_useragent", "web_dir_scan", "web_login_bruteforce"}
        self.assertEqual(rules, expected)
        s = self.client.get("/api/summary").get_json()
        self.assertEqual((s["events_total"], s["alerts_total"], s["by_severity"]["critical"]), (480, 17, 1))

    def test_no_false_positives_on_benign_internal_users(self):
        self.load()
        alerts = self.client.get("/api/alerts").get_json()
        self.assertFalse([a for a in alerts if a["src_ip"] == "10.0.4.31" or a["user"] == "carol"])
        self.assertFalse([a for a in alerts if (a["src_ip"] or "").startswith("198.18.")])

    def test_reingest_is_idempotent(self):
        self.load()
        second = self.load()
        self.assertTrue(all(f["duplicate"] for f in second["files"]))
        self.assertEqual(self.client.get("/api/summary").get_json()["events_total"], 480)

    def test_filters(self):
        self.load()
        crit = self.client.get("/api/alerts?severity=critical").get_json()
        self.assertEqual(len(crit), 1)
        self.assertEqual(len(self.client.get("/api/alerts?q=192.0.2.44").get_json()), 2)
        ev = self.client.get("/api/events?type=ssh_accepted&limit=5").get_json()
        self.assertTrue(0 < len(ev) <= 5 and all(e["etype"] == "ssh_accepted" for e in ev))

    def test_triage_status_persists_across_reanalysis(self):
        self.load()
        a = self.client.get("/api/alerts?severity=critical").get_json()[0]
        r = self.client.patch(f"/api/alerts/{a['id']}", json={"status": "acknowledged"})
        self.assertEqual(r.get_json()["status"], "acknowledged")
        extra = "Mar 15 10:00:00 web01 sshd[1]: Failed password for root from 203.0.113.200 port 22 ssh2\n" * 6
        self.client.post("/api/ingest", data={"file": (io.BytesIO(extra.encode()), "more.log"), "year": "2026"})
        self.assertEqual(self.client.get(f"/api/alerts/{a['id']}").get_json()["status"], "acknowledged")

    def test_error_handling(self):
        self.assertEqual(self.client.post("/api/ingest").status_code, 400)
        bad = self.client.post("/api/ingest", data={"file": (io.BytesIO(b"not a log\n"), "x.log")})
        self.assertEqual(bad.status_code, 400)
        self.assertIn("Unrecognised", bad.get_json()["error"])
        self.assertEqual(self.client.get("/api/alerts/nope").status_code, 404)
        self.assertEqual(self.client.patch("/api/alerts/nope", json={"status": "closed"}).status_code, 404)
        self.load()
        a = self.client.get("/api/alerts").get_json()[0]
        self.assertEqual(self.client.patch(f"/api/alerts/{a['id']}", json={"status": "bogus"}).status_code, 400)

    def test_reset(self):
        self.load()
        self.client.post("/api/reset")
        self.assertEqual(self.client.get("/api/summary").get_json()["events_total"], 0)

    def test_security_headers_and_static_assets(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(self.client.get("/static/app.js").status_code, 200)

    def test_xss_payload_in_request_is_detected(self):
        line = '192.0.2.1 - - [14/Mar/2026:10:00:00 +0000] "GET /<script>alert(1)</script> HTTP/1.1" 200 5 "-" "x"\n'
        self.client.post("/api/ingest", data={"file": (io.BytesIO(line.encode()), "x.log")})
        self.assertEqual(self.client.get("/api/alerts").get_json()[0]["rule_id"], "web_cross_site_scripting")
        self.assertEqual(self.client.get("/").mimetype, "text/html")


if __name__ == "__main__":
    unittest.main()
