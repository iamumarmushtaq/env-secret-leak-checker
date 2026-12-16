import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import env_secret_leak_checker as eslc

EX = os.path.join(os.path.dirname(__file__), "..", "examples", "demo-project")

# Fake tokens are assembled at runtime so no literal in this repo looks like a real credential.
FAKE_GITHUB = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" * 2
FAKE_SLACK = "xo" + "xb-" + "1234567890-abcdefghijkl"
FAKE_STRIPE = "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
FAKE_GOOGLE = "AI" + "za" + "SyD" + "-fake" * 6 + "XX"  # 4 + 35 chars
FAKE_PEM = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"


def rules(text):
    return [f["rule"] for f in eslc.scan_text(text)]


def make(d, files):
    for rel, text in files.items():
        full = os.path.join(d, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(text)


def run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = eslc.main(argv)
    return code, buf.getvalue()


class RuleTests(unittest.TestCase):
    def test_provider_patterns(self):
        self.assertEqual(rules(f"token = '{FAKE_GITHUB}'"), ["github-token"])
        self.assertEqual(rules(f"SLACK={FAKE_SLACK}"), ["slack-token"])
        self.assertEqual(rules(f"stripe.api_key = \"{FAKE_STRIPE}\""), ["stripe-live-key"])
        self.assertEqual(rules(f"key: {FAKE_GOOGLE}"), ["google-api-key"])
        self.assertEqual(rules(FAKE_PEM), ["private-key"])
        self.assertEqual(rules("url = 'mysql://root:Pa55w0rdX@db/app'"), ["url-credentials"])

    def test_generic_assignments_need_entropy_and_skip_placeholders(self):
        self.assertEqual(rules('DB_PASSWORD="q7Lm2Xv9Rz4Tp8Kw"'), ["generic-secret"])
        for quiet in ('password = "changeme"', 'API_KEY=${API_KEY}', 'secret = os.environ["SECRET"]',
                      'token: <your-token-here>', 'password = "aaaaaaaaaaaa"', 'pwd_min_length = 12',
                      'secret-cli = "secret_cli.main:run_app"', 'url: postgres://user:pass@db/app'):
            self.assertEqual(rules(quiet), [], quiet)

    def test_values_are_always_masked(self):
        f = eslc.scan_text(f"GITHUB_TOKEN={FAKE_GITHUB}")[0]
        self.assertEqual(f["masked"], f"{FAKE_GITHUB[:4]}… ({len(FAKE_GITHUB)} chars)")
        self.assertNotIn(FAKE_GITHUB, json.dumps(eslc.scan_text(f"GITHUB_TOKEN={FAKE_GITHUB}")))

    def test_inline_allow_comment(self):
        self.assertEqual(rules(f"token = '{FAKE_GITHUB}'  # secret-ok test fixture"), [])


class ScanTests(unittest.TestCase):
    def test_skips_dirs_binaries_big_files_and_secretignore(self):
        with tempfile.TemporaryDirectory() as d:
            make(d, {"node_modules/x/index.js": f"k='{FAKE_STRIPE}'", ".git/config": f"k={FAKE_SLACK}",
                     "big.txt": f"k={FAKE_SLACK}\n" + "x" * 2000, "fixtures/a.txt": f"k={FAKE_SLACK}",
                     ".secretignore": "fixtures/\n", "app.py": "print('hi')\n"})
            with open(os.path.join(d, "blob.dat"), "wb") as fh:
                fh.write(b"\0\1" + FAKE_SLACK.encode())
            rep = eslc.scan([d], max_bytes=1000)
            self.assertEqual(rep["findings"], [])
            self.assertEqual(rep["skipped"], {"binary": 1, "too large": 1, ".secretignore": 1})

    def test_env_not_gitignored_warning(self):
        with tempfile.TemporaryDirectory() as d:
            make(d, {".env": "DEBUG=1\n", ".env.example": "DEBUG=\n", ".gitignore": "*.log\n"})
            self.assertEqual([w["file"] for w in eslc.scan([d])["warnings"]], [".env"])
            make(d, {".gitignore": ".env\n"})
            self.assertEqual(eslc.scan([d])["warnings"], [])

    def test_example_project_and_exit_codes(self):
        rep = eslc.scan([EX])
        self.assertEqual(sorted({f["rule"] for f in rep["findings"]}),
                         ["aws-access-key-id", "aws-secret-access-key", "generic-secret", "jwt", "url-credentials"])
        self.assertEqual(rep["skipped"], {".secretignore": 1})
        self.assertEqual(run([EX])[0], 1)
        with tempfile.TemporaryDirectory() as d:
            make(d, {"README.md": "nothing to see\n"})
            self.assertEqual(run([d])[0], 0)
            self.assertEqual(run([os.path.join(d, "missing")])[0], 2)


if __name__ == "__main__":
    unittest.main()
