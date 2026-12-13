import unittest

from siem.parsers import detect_format, parse_auth_line, parse_lines, parse_nginx_line


class AuthParserTests(unittest.TestCase):
    def test_failed_password_valid_user(self):
        e = parse_auth_line("Mar 14 02:10:02 web01 sshd[14185]: Failed password for root from 198.51.100.23 port 55585 ssh2", 2026)
        self.assertEqual((e.etype, e.user, e.src_ip), ("ssh_failed", "root", "198.51.100.23"))
        self.assertEqual(e.ts, "2026-03-14T02:10:02")
        self.assertFalse(e.extra["invalid_user"])

    def test_failed_password_invalid_user(self):
        e = parse_auth_line("Mar  4 09:41:18 web01 sshd[1]: Failed password for invalid user admin from 203.0.113.77 port 4222 ssh2", 2026)
        self.assertEqual((e.user, e.ts), ("admin", "2026-03-04T09:41:18"))
        self.assertTrue(e.extra["invalid_user"])

    def test_accepted(self):
        e = parse_auth_line("Mar 14 02:14:21 web01 sshd[9]: Accepted publickey for alice from 10.0.4.17 port 51022 ssh2: RSA SHA256:x", 2026)
        self.assertEqual((e.etype, e.extra["method"]), ("ssh_accepted", "publickey"))

    def test_sudo_command_and_failure(self):
        c = parse_auth_line("Mar 14 02:12:22 web01 sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/cat /etc/shadow", 2026)
        self.assertEqual((c.etype, c.user, c.extra["command"]), ("sudo_command", "deploy", "/bin/cat /etc/shadow"))
        f = parse_auth_line("Mar 14 14:22:10 web01 sudo: pam_unix(sudo:auth): authentication failure; logname=bob uid=1002 euid=0 tty=/dev/pts/2 ruser=bob rhost=  user=bob", 2026)
        self.assertEqual((f.etype, f.user), ("sudo_auth_failure", "bob"))

    def test_useradd(self):
        e = parse_auth_line("Mar 14 02:13:28 web01 useradd[4412]: new user: name=support, UID=1005, GID=1005, home=/home/support, shell=/bin/bash", 2026)
        self.assertEqual((e.etype, e.user, e.extra["uid"]), ("user_added", "support", 1005))

    def test_irrelevant_and_malformed_lines_are_ignored(self):
        self.assertIsNone(parse_auth_line("Mar 14 00:17:01 web01 CRON[835]: pam_unix(cron:session): session opened for user root", 2026))
        self.assertIsNone(parse_auth_line("this is not a log line", 2026))
        self.assertIsNone(parse_auth_line("Foo 99 99:99:99 web01 sshd[1]: Failed password for x from 1.2.3.4 port 1 ssh2", 2026))
        self.assertIsNone(parse_auth_line("", 2026))


class NginxParserTests(unittest.TestCase):
    LINE = '192.0.2.44 - - [14/Mar/2026:11:03:02 +0000] "GET /products?id=1\' HTTP/1.1" 500 153 "-" "sqlmap/1.7.2"'

    def test_parse(self):
        e = parse_nginx_line(self.LINE)
        self.assertEqual((e.src_ip, e.ts, e.extra["status"], e.extra["method"]), ("192.0.2.44", "2026-03-14T11:03:02", 500, "GET"))
        self.assertEqual(e.extra["ua"], "sqlmap/1.7.2")

    def test_timezone_is_normalised_to_utc(self):
        e = parse_nginx_line('1.2.3.4 - - [14/Mar/2026:11:03:02 +0530] "GET / HTTP/1.1" 200 - "-" "x"')
        self.assertEqual(e.ts, "2026-03-14T05:33:02")
        self.assertEqual(e.extra["size"], 0)

    def test_garbage(self):
        self.assertIsNone(parse_nginx_line("garbage"))


class FormatTests(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(detect_format([NginxParserTests.LINE]), "nginx")
        self.assertEqual(detect_format(["Mar 14 02:10:02 web01 sshd[1]: Failed password for root from 1.1.1.1 port 1 ssh2"]), "auth")

    def test_unknown_and_empty(self):
        with self.assertRaises(ValueError):
            detect_format(["hello world"])
        with self.assertRaises(ValueError):
            detect_format(["", "  "])

    def test_parse_lines_stats(self):
        lines = ["Mar 14 02:10:02 web01 sshd[1]: Failed password for root from 1.1.1.1 port 1 ssh2",
                 "Mar 14 02:10:03 web01 CRON[2]: something else", ""]
        events, stats, fmt = parse_lines(lines, "auto", 2026)
        self.assertEqual((len(events), stats, fmt), (1, {"lines": 2, "parsed": 1, "ignored": 1}, "auth"))

    def test_bad_format_name(self):
        with self.assertRaises(ValueError):
            parse_lines(["x"], "csv")


if __name__ == "__main__":
    unittest.main()
