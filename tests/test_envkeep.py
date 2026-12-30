"""End-to-end tests for envkeep. Stdlib only:  python3 -m unittest discover tests

Every test runs the real `envkeep` script as a subprocess against a throwaway
config directory, vault and Keychain namespace, so nothing here can read or
change a real vault.
"""
import base64
import hashlib
import hmac
import json
import re
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENVKEEP = str(ROOT / "envkeep")
PASSPHRASE = "correct horse battery"


def totp_now(secret: str) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return f"{code % 1_000_000:06d}"


class Machine:
    """One user's envkeep install: its own config dir, key and vault checkout."""

    def __init__(self, root: Path, name: str, service: str):
        self.cfg_home = root / f"{name}-cfg"
        self.cfg_dir = self.cfg_home / "envkeep"
        self.vault = root / f"{name}-vault"
        self.env = dict(
            os.environ,
            XDG_CONFIG_HOME=str(self.cfg_home),
            ENVKEEP_KEYCHAIN_SERVICE=service,
            ENVKEEP_NO_TTY="1",
            ENVKEEP_NO_AUTO_BACKUP="1",      # tests that want it switch it back on
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
            GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
        )
        self.servers = []

    def run(self, *args, stdin=None, cwd=None):
        return subprocess.run(
            [sys.executable, ENVKEEP, *args], env=self.env, text=True, cwd=cwd,
            input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
            capture_output=True, timeout=120)

    def ok(self, *args, stdin=None, cwd=None) -> str:
        r = self.run(*args, stdin=stdin, cwd=cwd)
        if r.returncode != 0:
            raise AssertionError(f"envkeep {' '.join(args)} failed:\n{r.stdout}{r.stderr}")
        return r.stdout

    def init(self):
        self.ok("init", "--vault-dir", str(self.vault))
        return self

    def set(self, name, value):
        self.ok("set", name, stdin=value)

    def get(self, name) -> str:
        return self.ok("get", name).rstrip("\n")

    def config(self) -> dict:
        return json.loads((self.cfg_dir / "config.json").read_text())

    def gui(self) -> "Gui":
        g = Gui(self)
        self.servers.append(g)
        return g

    def close(self):
        for g in self.servers:
            g.stop()


class Gui:
    """A running `envkeep gui` server and a tiny client for its JSON API."""

    def __init__(self, machine: Machine):
        self.proc = subprocess.Popen(
            [sys.executable, ENVKEEP, "gui", "--no-open", "--port", "0"],
            env=machine.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, text=True)
        self.base = self.token = None
        deadline = time.time() + 20
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                break
            if "http://127.0.0.1:" in line:
                url = line.strip()
                self.base, self.token = url.split("/?token=")
                break
        if not self.base:
            raise AssertionError("the GUI server did not print its URL")

    def call(self, path, body=None, token=True, host=None):
        """-> (status, parsed JSON or raw text)."""
        req = urllib.request.Request(self.base + path)
        if token:
            req.add_header("X-Auth", self.token)
        if host:
            req.add_header("Host", host)
        if body is not None:
            req.data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                status, raw = r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read().decode()
            e.close()
        try:
            return status, json.loads(raw)
        except json.JSONDecodeError:
            return status, raw

    def ok(self, path, body=None):
        status, j = self.call(path, body)
        if status != 200:
            raise AssertionError(f"{path} -> {status} {j}")
        return j

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.proc.stdout.close()


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="envkeep-test-"))
        self.service = f"envkeep-test-{os.getpid()}-{int(time.time() * 1000)}"
        self.machines = []
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for m in self.machines:
            m.close()
        if shutil.which("security"):      # nothing of ours stays in the Keychain
            for suffix, account in (("-totp", "secret"), ("-unlock", "passphrase")):
                subprocess.run(["security", "delete-generic-password", "-s",
                                self.service + suffix, "-a", account], capture_output=True)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def machine(self, name="a") -> Machine:
        m = Machine(self.tmp, name, self.service)
        self.machines.append(m)
        return m


# --------------------------------------------------------------------------- #

class Build(unittest.TestCase):
    def test_embedded_page_matches_its_source(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "build.py"), "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class Cli(Case):
    def setUp(self):
        super().setUp()
        self.m = self.machine().init()

    def test_rename_keeps_value_and_metadata(self):
        self.m.set("app/OLD", "v1")
        self.m.ok("tag", "app/OLD", "prod")
        self.m.ok("note", "app/OLD", "keep me")
        self.m.ok("mv", "app/OLD", "other/NEW")
        self.assertEqual(self.m.get("other/NEW"), "v1")
        self.assertEqual(self.m.ok("note", "other/NEW").strip(), "keep me")
        self.assertIn("other/NEW", self.m.ok("list", "--tag", "prod"))
        self.assertNotEqual(self.m.run("get", "app/OLD").returncode, 0)

    def test_rename_refuses_to_overwrite(self):
        self.m.set("app/A", "a")
        self.m.set("app/B", "b")
        r = self.m.run("mv", "app/A", "app/B")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("already exists", r.stderr)
        # a name that only differs in case/separators is the same secret on read
        self.assertNotEqual(self.m.run("mv", "app/A", "APP b").returncode, 0)
        self.assertEqual(self.m.get("app/A"), "a")
        self.assertEqual(self.m.get("app/B"), "b")

    def test_a_write_that_would_lock_you_out_is_refused(self):
        self.m.set("app/K", "v")
        other = self.machine("b").init()
        stranger = other.ok("pubkey").strip()
        (self.m.vault / "recipients.txt").write_text(f"someone = {stranger}\n")
        r = self.m.run("set", "app/K2", stdin="x")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing to write", r.stderr)
        (self.m.vault / "recipients.txt").write_text(f"me = {self.m.ok('pubkey').strip()}\n")
        self.assertEqual(self.m.get("app/K"), "v")          # the good vault survived


class Flexible(Case):
    """Secrets that are not one line of text: several lines, only fields, only a note."""

    PEM = "-----BEGIN KEY-----\nline one\nline two\n-----END KEY-----"

    def setUp(self):
        super().setUp()
        self.m = self.machine().init()

    def test_multi_line_values_fields_and_notes_round_trip(self):
        self.m.set("app/PEM", self.PEM)
        self.assertEqual(self.m.get("app/PEM"), self.PEM)
        self.m.ok("field", "app/PEM", "CHAIN", "--set", stdin=self.PEM + "\n")
        self.assertEqual(self.m.ok("get", "app/PEM", "--field", "CHAIN"), self.PEM)
        note = "first line\n\nthird line, after a blank one"
        self.m.ok("note", "app/PEM", "--stdin", stdin=note + "\n")
        self.assertEqual(self.m.ok("note", "app/PEM").rstrip("\n"), note)

    def test_an_entry_can_be_only_fields(self):
        self.m.ok("field", "app/LOGIN", "USERNAME", "--set", "--create", stdin="ops")
        self.m.ok("field", "app/LOGIN", "PASSWORD", "--set", stdin="hunter2")
        self.assertEqual(self.m.ok("get", "app/LOGIN", "--field", "PASSWORD"), "hunter2")
        r = self.m.run("get", "app/LOGIN")
        self.assertNotEqual(r.returncode, 0)             # never a silent empty read
        self.assertIn("--field", r.stderr)
        self.assertIn("(none)", self.m.ok("show", "app/LOGIN"))
        # without --create a new name is still an error, not a new entry
        self.assertNotEqual(
            self.m.run("field", "app/TYPO", "K", "--set", stdin="v").returncode, 0)
        # removing the last thing it holds is refused
        self.m.ok("field", "app/LOGIN", "USERNAME", "--rm")
        self.assertNotEqual(self.m.run("field", "app/LOGIN", "PASSWORD", "--rm").returncode, 0)

    def test_an_entry_can_be_only_a_note(self):
        self.m.ok("note", "app/RUNBOOK", "--create", "--stdin", stdin="step 1\nstep 2\n")
        self.assertEqual(self.m.ok("note", "app/RUNBOOK").rstrip("\n"), "step 1\nstep 2")
        self.assertIn("app/RUNBOOK", self.m.ok("list"))
        self.assertNotEqual(self.m.run("note", "app/RUNBOOK", "--clear").returncode, 0)

    def test_env_skips_entries_without_a_value_and_dotenv_survives_a_round_trip(self):
        values = {"PLAIN": "abc123", "SPACED": "two words # not a comment",
                  "PEM": self.PEM, "QUOTED": "it's"}
        for k, v in values.items():
            self.m.set(f"app/{k}", v)
        self.m.ok("note", "app/RUNBOOK", "--create", "only a note")
        dotenv = self.m.ok("env", "app", "--dotenv")
        self.assertNotIn("RUNBOOK", dotenv)
        self.assertNotIn("RUNBOOK", self.m.ok("env", "app"))
        src = self.tmp / "proj"
        src.mkdir()
        (src / ".env").write_text(dotenv)
        self.m.ok("import", str(src), "--apply")
        for k, v in values.items():
            self.assertEqual(self.m.get(f"proj/{k}"), v, k)
        # and the shell form evaluates to the same values
        out = subprocess.run(["bash", "-c", 'eval "$1"; printf %s "$PEM"', "_",
                              self.m.ok("env", "app")], capture_output=True, text=True)
        self.assertEqual(out.stdout, self.PEM)

    def test_the_app_can_save_an_entry_with_no_value(self):
        g = self.m.gui()
        g.ok("/api/set", {"name": "app/LOGIN", "value": "",
                          "fields": {"USER": "ops", "KEY": self.PEM}, "notes": "", "tags": []})
        meta = g.ok("/api/list")["meta"]["app/LOGIN"]
        self.assertEqual((meta["value"], meta["fields"]), (False, ["KEY", "USER"]))
        self.assertEqual(g.ok("/api/reveal?name=app%2FLOGIN")["fields"]["KEY"], self.PEM)
        self.assertEqual(g.call("/api/set", {"name": "app/EMPTY", "value": "",
                                             "tags": ["x"]})[0], 400)


class FakeBucket:
    """A stand-in for R2: an S3-style HTTP server that keeps objects in memory
    and rejects any request whose signature it cannot reproduce."""

    KEY_ID, SECRET, BUCKET = "testkeyid", "test-secret-access-key", "vault-backups"

    def __init__(self, sigv4):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from urllib.parse import parse_qs, unquote, urlsplit
        import threading
        self.objects, self.requests = {}, []
        bucket = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, code, body=b"", ctype="application/xml"):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def handle_any(self):
                u = urlsplit(self.path)
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                signed = {"host": self.headers["Host"],
                          "x-amz-content-sha256": self.headers.get("x-amz-content-sha256", ""),
                          "x-amz-date": self.headers.get("x-amz-date", "")}
                want = sigv4(self.command, self.headers["Host"], u.path, u.query, signed,
                             hashlib.sha256(body).hexdigest(), bucket.KEY_ID, bucket.SECRET,
                             "auto", signed["x-amz-date"])
                if self.headers.get("Authorization") != want:
                    return self.reply(403, b"<Error><Code>SignatureDoesNotMatch</Code>"
                                           b"<Message>bad signature</Message></Error>")
                parts = u.path.lstrip("/").split("/", 1)
                if parts[0] != bucket.BUCKET:
                    return self.reply(404, b"<Error><Code>NoSuchBucket</Code></Error>")
                key = unquote(parts[1]) if len(parts) > 1 else ""
                bucket.requests.append((self.command, key))
                if self.command == "PUT":
                    bucket.objects[key] = body
                    return self.reply(200)
                if self.command == "DELETE":
                    bucket.objects.pop(key, None)
                    return self.reply(204)
                if key:
                    if key not in bucket.objects:
                        return self.reply(404, b"<Error><Code>NoSuchKey</Code></Error>")
                    return self.reply(200, bucket.objects[key], "application/octet-stream")
                q = parse_qs(u.query)
                prefix = q.get("prefix", [""])[0]
                folders = sorted({prefix + k[len(prefix):].split("/", 1)[0] + "/"
                                  for k in bucket.objects
                                  if k.startswith(prefix) and "/" in k[len(prefix):]})
                xml = "<ListBucketResult><IsTruncated>false</IsTruncated>" + "".join(
                    f"<CommonPrefixes><Prefix>{f}</Prefix></CommonPrefixes>" for f in folders
                ) + "</ListBucketResult>"
                self.reply(200, xml.encode())

            do_GET = do_PUT = do_DELETE = handle_any

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.endpoint = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


def load_envkeep_module():
    import importlib.machinery
    import importlib.util
    sys.dont_write_bytecode = True
    loader = importlib.machinery.SourceFileLoader("envkeep_under_test", ENVKEEP)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class Backup(Case):
    def setUp(self):
        super().setUp()
        self.mod = load_envkeep_module()
        self.bucket = FakeBucket(self.mod.sigv4)
        self.addCleanup(self.bucket.stop)
        self.m = self.machine().init()
        self.m.env["ENVKEEP_BACKUP_SECRET"] = FakeBucket.SECRET
        self.m.set("app/KEY", "s3cret")

    def setup_backup(self, *extra):
        return self.m.run("backup", "setup", "--endpoint", self.bucket.endpoint,
                          "--bucket", FakeBucket.BUCKET, "--key-id", FakeBucket.KEY_ID, *extra)

    def test_signature_matches_the_published_aws_example(self):
        # "Example: GET Object" from the Amazon S3 Signature Version 4 documentation
        empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        auth = self.mod.sigv4(
            "GET", "examplebucket.s3.amazonaws.com", "/test.txt", "",
            {"host": "examplebucket.s3.amazonaws.com", "range": "bytes=0-9",
             "x-amz-content-sha256": empty, "x-amz-date": "20130524T000000Z"},
            empty, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "us-east-1", "20130524T000000Z")
        self.assertTrue(auth.endswith(
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"), auth)

    def test_snapshot_holds_only_ciphertext_and_restores_byte_for_byte(self):
        self.assertEqual(self.setup_backup().returncode, 0)
        self.assertNotIn(FakeBucket.SECRET, (self.m.cfg_dir / "config.json").read_text())
        out = self.m.ok("backup")
        self.assertIn("vault.age", out)
        names = sorted(k.rsplit("/", 1)[1] for k in self.bucket.objects)
        self.assertEqual(names, ["manifest.json", "recipients.txt", "vault.age"])
        blob = b"".join(self.bucket.objects.values())
        self.assertNotIn(b"s3cret", blob)
        self.assertNotIn(b"AGE-SECRET-KEY", blob)
        self.assertTrue(all(k.startswith("envkeep/") for k in self.bucket.objects))

        snaps = self.m.ok("backup", "list").split()
        self.assertEqual(len(snaps), 1)
        dest = self.tmp / "restored"
        self.m.ok("backup", "restore", "--to", str(dest))
        self.assertEqual((dest / "vault.age").read_bytes(), (self.m.vault / "vault.age").read_bytes())
        self.assertEqual((dest / "vault.age").stat().st_mode & 0o777, 0o600)
        # a restore never lands on top of existing files
        self.assertNotEqual(self.m.run("backup", "restore", "--to", str(dest)).returncode, 0)
        # the restored vault opens with the same key
        shutil.copy(dest / "vault.age", self.m.vault / "vault.age")
        self.assertEqual(self.m.get("app/KEY"), "s3cret")

    def test_an_unprotected_key_is_never_uploaded(self):
        self.assertEqual(self.setup_backup("--with-key").returncode, 0)
        r = self.m.run("backup", "--with-key")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("never", r.stderr)
        self.assertEqual(self.bucket.objects, {})
        out = self.m.run("backup")                 # configured to include it: skipped, said so
        self.assertEqual(out.returncode, 0)
        self.assertIn("left out", out.stderr)
        self.assertFalse(any("identity" in k for k in self.bucket.objects))

    def test_a_protected_key_is_uploaded_only_encrypted(self):
        g = self.m.gui()
        g.ok("/api/protect-key", {"passphrase": PASSPHRASE})
        self.assertEqual(self.setup_backup("--with-key").returncode, 0)
        self.m.ok("backup")
        key = [v for k, v in self.bucket.objects.items() if k.endswith("identity.enc")]
        self.assertEqual(len(key), 1)
        self.assertTrue(key[0].startswith(b"-----BEGIN AGE ENCRYPTED FILE-----"))
        self.assertNotIn(b"AGE-SECRET-KEY", b"".join(self.bucket.objects.values()))

    def test_a_vault_that_is_not_ciphertext_is_refused(self):
        self.assertEqual(self.setup_backup().returncode, 0)
        (self.m.vault / "vault.age").write_text('{"secrets": {"app/KEY": "s3cret"}}')
        r = self.m.run("backup")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not an age-encrypted file", r.stderr)
        self.assertEqual(self.bucket.objects, {})

    def test_bad_credentials_and_tampering_are_caught(self):
        self.m.env["ENVKEEP_BACKUP_SECRET"] = "the wrong secret"
        r = self.setup_backup()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("403", r.stderr)
        self.assertNotIn("backup", self.m.config())           # nothing saved
        self.m.env["ENVKEEP_BACKUP_SECRET"] = FakeBucket.SECRET
        self.assertEqual(self.setup_backup().returncode, 0)
        self.m.ok("backup")
        victim = next(k for k in self.bucket.objects if k.endswith("vault.age"))
        self.bucket.objects[victim] += b"x"
        r = self.m.run("backup", "restore", "--to", str(self.tmp / "r2"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("checksum", r.stderr)

    def test_the_app_can_set_up_and_run_a_backup(self):
        self.assertEqual(self.setup_backup().returncode, 0)
        g = self.m.gui()
        self.assertTrue(g.ok("/api/backup")["configured"])
        r = g.ok("/api/backup/run", {})
        self.assertEqual(r["files"], ["recipients.txt", "vault.age"])
        self.assertTrue(r["last"])
        self.assertIn(("backup", r["id"], "gui"),
                      [(e["action"], e["name"], e["source"]) for e in g.ok("/api/log")["entries"]])


FAKE_WRANGLER = """#!/usr/bin/env python3
# a stand-in for `wrangler r2 object put|get|delete BUCKET/KEY --file F --remote`
import os, shutil, sys
a = sys.argv[1:]
if a[:1] == ["--version"]:
    print("4.0.0"); sys.exit(0)
store = os.environ["FAKE_R2_DIR"]
verb, target = a[2], a[3]
path = os.path.join(store, target.replace("/", "__"))
if "--remote" not in a:
    print("ERROR would have used local storage"); sys.exit(1)
if verb == "put":
    shutil.copy(a[a.index("--file") + 1], path)
elif verb == "get":
    if not os.path.exists(path):
        print("ERROR The specified key does not exist."); sys.exit(1)
    shutil.copy(path, a[a.index("--file") + 1])
elif verb == "delete":
    os.path.exists(path) and os.unlink(path)
"""


class BackupThroughWrangler(Case):
    def setUp(self):
        super().setUp()
        bindir = self.tmp / "bin"
        bindir.mkdir()
        (bindir / "wrangler").write_text(FAKE_WRANGLER)
        (bindir / "wrangler").chmod(0o755)
        self.store = self.tmp / "r2"
        self.store.mkdir()
        self.m = self.machine().init()
        self.m.env["PATH"] = f"{bindir}{os.pathsep}{self.m.env['PATH']}"
        self.m.env["FAKE_R2_DIR"] = str(self.store)
        self.m.set("app/KEY", "s3cret")

    def test_setup_backup_list_and_restore_without_any_key(self):
        self.m.ok("backup", "setup", "--wrangler", "--bucket", "vault-backups")
        cfg = self.m.config()["backup"]
        self.assertEqual(cfg["transport"], "wrangler")
        self.assertNotIn("key_id", cfg)
        self.assertEqual(os.listdir(self.store), [])           # the probe was cleaned up
        self.m.ok("backup")
        self.m.set("app/SECOND", "2")
        time.sleep(1.1)                                        # snapshot ids are per second
        self.m.ok("backup")
        snaps = self.m.ok("backup", "list").split()
        self.assertEqual(len(snaps), 2)
        blob = b"".join(p.read_bytes() for p in self.store.iterdir())
        self.assertNotIn(b"s3cret", blob)
        self.assertNotIn(b"AGE-SECRET-KEY", blob)
        dest = self.tmp / "restored"
        self.m.ok("backup", "restore", "--to", str(dest), "--snapshot", snaps[0])
        first = dest / "vault.age"
        self.assertNotEqual(first.read_bytes(), (self.m.vault / "vault.age").read_bytes())
        latest = self.tmp / "latest"
        self.m.ok("backup", "restore", "--to", str(latest))
        self.assertEqual((latest / "vault.age").read_bytes(),
                         (self.m.vault / "vault.age").read_bytes())
        # the saved command still works from a bare PATH, as in the Mac app
        self.m.env["PATH"] = "/usr/bin:/bin"
        self.assertEqual(len(self.m.ok("backup", "list").split()), 2)

    def test_setup_fails_cleanly_when_the_bucket_cannot_be_written(self):
        self.store.chmod(0o500)
        self.addCleanup(lambda: self.store.chmod(0o700))
        r = self.m.run("backup", "setup", "--wrangler", "--bucket", "vault-backups")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("backup", self.m.config())


class Rotation(Case):
    def test_rotate_identity_keeps_every_secret_readable(self):
        m = self.machine().init()
        m.set("app/K", "v")
        before = m.ok("pubkey").strip()
        m.ok("rotate-identity")
        after = m.ok("pubkey").strip()
        self.assertNotEqual(before, after)
        recipients = (m.vault / "recipients.txt").read_text()
        self.assertIn(after, recipients)
        self.assertNotIn(before, recipients)
        self.assertEqual(m.get("app/K"), "v")

    def test_members_gain_and_lose_access(self):
        a = self.machine("a").init()
        a.set("app/K", "v")
        b = self.machine("b").init()                     # only to mint b's key
        b_key = b.ok("pubkey").strip()
        a.ok("add-member", "bee", b_key)
        shutil.copy(a.vault / "vault.age", b.vault / "vault.age")
        self.assertEqual(b.get("app/K"), "v")
        a.ok("remove-member", "bee")
        shutil.copy(a.vault / "vault.age", b.vault / "vault.age")
        r = b.run("get", "app/K")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("failed to decrypt", r.stderr)


class TeamSync(Case):
    """Two machines sharing the vault through a git remote."""

    def setUp(self):
        super().setUp()
        self.a = self.machine("a").init()
        self.a.set("app/FIRST", "1")
        remote = self.tmp / "remote.git"
        self.git(None, "init", "--bare", "-b", "main", str(remote))
        self.git(self.a.vault, "init", "-b", "main")
        self.git(self.a.vault, "add", "vault.age", "recipients.txt")
        self.git(self.a.vault, "commit", "-m", "start")
        self.git(self.a.vault, "remote", "add", "origin", str(remote))
        self.git(self.a.vault, "push", "-u", "origin", "main")
        # b joins: a adds b's key, b clones the vault
        self.b = self.machine("b").init()
        b_key = self.b.ok("pubkey").strip()
        self.a.ok("add-member", "bee", b_key)
        shutil.rmtree(self.b.vault)
        self.git(None, "clone", str(remote), str(self.b.vault))

    def git(self, cwd, *args):
        cmd = ["git"] + (["-C", str(cwd)] if cwd else []) + list(args)
        r = subprocess.run(cmd, env=self.a.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_writes_from_both_machines_all_survive(self):
        self.b.set("app/FROM_B", "b")
        self.a.set("app/FROM_A", "a")            # must pull b's write first
        self.assertEqual(self.b.run("sync").returncode, 0)
        for m in (self.a, self.b):
            self.git(m.vault, "pull", "--ff-only")
            self.assertEqual(m.get("app/FIRST"), "1")
            self.assertEqual(m.get("app/FROM_A"), "a")
            self.assertEqual(m.get("app/FROM_B"), "b")

    def test_diverged_history_stops_the_write(self):
        self.a.set("app/FROM_A", "a")                         # remote moves on
        self.git(self.b.vault, "commit", "--allow-empty", "-m", "local only")
        before = (self.b.vault / "vault.age").read_bytes()
        r = self.b.run("set", "app/FROM_B", stdin="b")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not fast-forward", r.stderr)
        self.assertEqual((self.b.vault / "vault.age").read_bytes(), before)


class GuiServer(Case):
    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.m.set("app/KEY", "s3cret")
        self.g = self.m.gui()

    def test_the_page_and_api_need_the_token(self):
        self.assertEqual(self.g.call("/", token=False)[0], 403)
        self.assertEqual(self.g.call("/api/list", token=False)[0], 403)
        self.assertEqual(self.g.call("/api/set", {"name": "x", "value": "y"}, token=False)[0], 403)
        status, page = self.g.call("/?token=" + self.g.token, token=False)
        self.assertEqual(status, 200)
        self.assertIn(self.g.token, page)
        self.assertNotIn("__TOKEN__", page)

    def test_a_foreign_host_header_is_rejected(self):
        self.assertEqual(self.g.call("/api/list", host="evil.example:80")[0], 421)

    def test_list_never_carries_values(self):
        self.m.ok("field", "app/KEY", "USER", "--set", stdin="field-value")
        raw = json.dumps(self.g.ok("/api/list"))
        self.assertIn("app/KEY", raw)
        self.assertIn("USER", raw)
        self.assertNotIn("s3cret", raw)
        self.assertNotIn("field-value", raw)

    def test_reveal_returns_value_and_shape_and_is_logged(self):
        j = self.g.ok("/api/reveal?name=app%2FKEY")
        self.assertEqual(j["value"], "s3cret")
        self.assertIn("6 chars", j["shape"])
        self.assertEqual(self.g.call("/api/reveal?name=nope")[0], 404)
        entries = self.g.ok("/api/log?tail=50")["entries"]
        self.assertIn(("reveal", "app/KEY", "gui"),
                      [(e["action"], e["name"], e["source"]) for e in entries])
        self.assertNotIn("s3cret", json.dumps(entries))

    def test_metadata_can_change_without_sending_the_value(self):
        self.g.ok("/api/set", {"name": "app/KEY", "tags": ["Prod"], "notes": "n",
                               "fields": {"USER": "u"}})
        self.assertEqual(self.m.get("app/KEY"), "s3cret")
        j = self.g.ok("/api/reveal?name=app%2FKEY")
        self.assertEqual((j["tags"], j["notes"], j["fields"]), (["prod"], "n", {"USER": "u"}))
        # a brand-new secret still needs a value
        self.assertEqual(self.g.call("/api/set", {"name": "app/NEW"})[0], 400)

    def test_set_refuses_a_near_duplicate_name(self):
        status, j = self.g.call("/api/set", {"name": "APP key", "value": "x"})
        self.assertEqual(status, 400)
        self.assertIn("already exists", j["error"])

    def test_rename_and_delete(self):
        self.m.set("app/OTHER", "o")
        self.assertEqual(self.g.ok("/api/rename", {"from": "app/KEY", "to": "web/KEY"})["name"],
                         "web/KEY")
        self.assertEqual(self.m.get("web/KEY"), "s3cret")
        status, j = self.g.call("/api/rename", {"from": "web/KEY", "to": "app/OTHER"})
        self.assertEqual(status, 400)
        self.g.ok("/api/delete", {"name": "web/KEY"})
        self.assertEqual(self.g.ok("/api/list")["secrets"], ["app/OTHER"])

    def test_a_fatal_error_is_reported_not_dropped(self):
        other = self.machine("b").init()
        (self.m.vault / "recipients.txt").write_text(f"x = {other.ok('pubkey').strip()}\n")
        status, j = self.g.call("/api/set", {"name": "app/Z", "value": "z"})
        self.assertEqual(status, 400)
        self.assertIn("refusing to write", j["error"])

    def test_two_factor_gates_reveal(self):
        secret = self.g.ok("/api/totp/setup", {})["secret"]
        self.assertEqual(self.g.call("/api/totp/enable", {"code": "000000"})[0], 400)
        self.g.ok("/api/totp/enable", {"code": totp_now(secret)})
        self.assertTrue(self.g.ok("/api/lock", {})["gated"])
        status, j = self.g.call("/api/reveal?name=app%2FKEY")
        self.assertEqual((status, j["error"]), (401, "locked"))
        self.assertEqual(self.g.call("/api/totp/unlock", {"code": "000000"})[0], 400)
        self.g.ok("/api/totp/unlock", {"code": totp_now(secret)})
        self.assertEqual(self.g.ok("/api/reveal?name=app%2FKEY")["value"], "s3cret")


class Passphrase(Case):
    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.m.set("app/KEY", "s3cret")
        self.g = self.m.gui()
        self.enc = self.m.cfg_dir / "identity.enc"
        self.plain = self.m.cfg_dir / "identity.txt"

    def test_protect_lock_unlock_unprotect(self):
        self.assertEqual(self.g.call("/api/protect-key", {"passphrase": "short"})[0], 400)
        self.assertTrue(self.plain.exists())
        self.g.ok("/api/protect-key", {"passphrase": PASSPHRASE})
        self.assertFalse(self.plain.exists())
        self.assertTrue(self.enc.read_text().startswith("-----BEGIN AGE ENCRYPTED FILE-----"))
        self.assertEqual(self.enc.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.m.get("app/KEY"), "s3cret")        # session still open

        self.g.ok("/api/lock", {})
        self.assertTrue(self.g.ok("/api/status")["key_locked"])
        self.assertEqual(self.g.call("/api/list")[0], 401)
        r = self.m.run("get", "app/KEY")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("envkeep: channel: TTY", r.stderr)
        self.assertFalse((self.m.cfg_dir / ".session-identity").exists())

        self.assertEqual(self.g.call("/api/unlock-key", {"passphrase": "wrong one!"})[0], 400)
        self.assertFalse((self.m.cfg_dir / ".session-identity").exists())
        self.g.ok("/api/unlock-key", {"passphrase": PASSPHRASE})
        self.assertEqual(self.m.get("app/KEY"), "s3cret")
        self.m.set("app/WHILE_UNLOCKED", "w")

        self.assertEqual(self.g.call("/api/unprotect-key", {"passphrase": "wrong one!"})[0], 400)
        self.assertFalse(self.plain.exists())
        self.g.ok("/api/unprotect-key", {"passphrase": PASSPHRASE})
        self.assertTrue(self.plain.exists())
        self.assertFalse(self.enc.exists())
        self.assertEqual(self.m.get("app/WHILE_UNLOCKED"), "w")

    def test_key_file_from_the_old_openssl_scheme_unlocks_and_is_upgraded(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl not installed")
        r = subprocess.run(
            ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-salt",
             "-in", str(self.plain), "-out", str(self.enc), "-pass", "stdin"],
            input=(PASSPHRASE + "\n").encode(), capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.plain.unlink()
        cfg = self.m.config()
        cfg["key_protected"] = True
        (self.m.cfg_dir / "config.json").write_text(json.dumps(cfg))
        self.assertTrue(self.enc.read_bytes().startswith(b"Salted__"))
        self.g.stop()                    # the server read its config at startup
        self.g = self.m.gui()

        self.assertEqual(self.g.call("/api/unlock-key", {"passphrase": "not the one"})[0], 400)
        self.assertTrue(self.enc.read_bytes().startswith(b"Salted__"))   # untouched
        self.g.ok("/api/unlock-key", {"passphrase": PASSPHRASE})
        self.assertEqual(self.m.get("app/KEY"), "s3cret")
        self.assertTrue(self.enc.read_text().startswith("-----BEGIN AGE ENCRYPTED FILE-----"))
        # and the upgraded file opens with the same passphrase
        self.g.ok("/api/lock", {})
        self.g.ok("/api/unlock-key", {"passphrase": PASSPHRASE})
        self.assertEqual(self.m.get("app/KEY"), "s3cret")


@unittest.skipUnless(sys.platform == "darwin" and shutil.which("security"),
                     "needs the macOS Keychain")
class KeychainCache(Case):
    """Runs in its own Keychain service name, so real cached secrets are untouched."""

    def setUp(self):
        super().setUp()
        if not shutil.which("security"):
            self.skipTest("no macOS Keychain here")
        self.m = self.machine().init()
        probe = subprocess.run(
            ["security", "add-generic-password", "-U", "-s", self.service, "-a", "probe",
             "-w", "x"], capture_output=True)
        if probe.returncode != 0:
            self.skipTest("the login Keychain is not writable here")
        subprocess.run(["security", "delete-generic-password", "-s", self.service,
                        "-a", "probe"], capture_output=True)
        self.addCleanup(lambda: self.m.run("lock"))

    def cached(self, name):
        r = subprocess.run(["security", "find-generic-password", "-s", self.service,
                            "-a", name, "-w"], capture_output=True, text=True)
        if r.returncode != 0:
            return None
        raw = r.stdout.rstrip("\n")        # envkeep stores values base64-wrapped
        return base64.b64decode(raw[4:]).decode() if raw.startswith("b64:") else raw

    def test_sync_fills_the_cache_and_lock_empties_it(self):
        self.m.set("app/KEY", "v1")
        self.m.ok("config", "cache", "keychain")
        self.m.ok("sync")
        self.assertEqual(self.cached("app/KEY"), "v1")
        self.assertEqual(self.m.get("app/KEY"), "v1")
        self.m.set("app/KEY", "v2")                      # a write keeps the cache right
        self.assertEqual(self.m.get("app/KEY"), "v2")
        self.m.ok("mv", "app/KEY", "app/MOVED")
        self.assertIsNone(self.cached("app/KEY"))
        self.assertEqual(self.m.get("app/MOVED"), "v2")
        self.m.ok("lock")
        self.assertIsNone(self.cached("app/MOVED"))
        self.assertEqual(self.m.get("app/MOVED"), "v2")  # falls back to the vault

    def test_storing_a_value_from_a_real_terminal_does_not_prompt(self):
        # `security` asks the terminal for the value when it has one, which left
        # `envkeep unlock --remember` hanging at "password data for new item:"
        code = ("import importlib.machinery as m, importlib.util as u, sys;"
                "sys.dont_write_bytecode = True;"
                f"l = m.SourceFileLoader('ek', {ENVKEEP!r});"
                "mod = u.module_from_spec(u.spec_from_loader('ek', l)); l.exec_module(mod);"
                "mod.kc_set('from-a-tty', 'multi\\nline value');"
                "print('STORED', mod.kc_get('from-a-tty') == 'multi\\nline value')")
        r = subprocess.run(["script", "-q", "/dev/null", sys.executable, "-c", code],
                           env=self.m.env, stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=30)
        self.addCleanup(lambda: subprocess.run(
            ["security", "delete-generic-password", "-s", self.service, "-a", "from-a-tty"],
            capture_output=True))
        self.assertIn("STORED True", r.stdout)
        self.assertNotIn("password data", r.stdout)

    def test_a_stale_cache_is_not_trusted(self):
        self.m.set("app/KEY", "old")
        self.m.ok("config", "cache", "keychain")
        self.m.ok("sync")
        # another machine changes the vault behind this cache's back
        other = self.machine("b")
        shutil.copytree(self.m.cfg_home, other.cfg_home)
        cfg = other.config()
        cfg["cache"] = "none"
        (other.cfg_dir / "config.json").write_text(json.dumps(cfg))
        other.vault = self.m.vault
        other.set("app/KEY", "new")
        self.assertEqual(self.m.get("app/KEY"), "new")


class RotateSafely(Case):
    def test_a_failed_rotation_leaves_the_old_key_working(self):
        m = self.machine().init()
        m.set("app/K", "v")
        before = m.ok("pubkey").strip()
        recipients = (m.vault / "recipients.txt").read_text()
        vault = (m.vault / "vault.age").read_bytes()
        m.env["ENVKEEP_TEST_FAIL_ROTATE"] = "1"
        r = m.run("rotate-identity")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Nothing was changed", r.stderr)
        del m.env["ENVKEEP_TEST_FAIL_ROTATE"]
        self.assertEqual(m.ok("pubkey").strip(), before)
        self.assertEqual((m.vault / "recipients.txt").read_text(), recipients)
        self.assertEqual((m.vault / "vault.age").read_bytes(), vault)
        self.assertEqual(m.get("app/K"), "v")
        m.set("app/AFTER", "still writable")
        self.assertEqual(m.get("app/AFTER"), "still writable")

    def test_a_passphrase_protected_key_survives_a_failed_rotation(self):
        m = self.machine().init()
        m.set("app/K", "v")
        g = m.gui()
        g.ok("/api/protect-key", {"passphrase": PASSPHRASE})
        # no terminal to ask for the new passphrase: must stop before any change
        recipients = (m.vault / "recipients.txt").read_text()
        enc = (m.cfg_dir / "identity.enc").read_bytes()
        r = m.run("rotate-identity")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((m.vault / "recipients.txt").read_text(), recipients)
        self.assertEqual((m.cfg_dir / "identity.enc").read_bytes(), enc)
        self.assertEqual(m.get("app/K"), "v")


class RunCommand(Case):
    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.m.set("app/API_KEY", "s3cret-value")
        self.m.set("app/db/URL", "postgres://x")
        self.m.set("other/TOKEN", "not-for-app")

    def py(self, code):
        return [sys.executable, "-c", code]

    def test_the_command_sees_the_secrets_and_nothing_is_printed(self):
        out = self.m.ok("run", "app", "--", *self.py(
            "import os;print(os.environ['API_KEY']==\"s3cret-value\","
            "os.environ['db_URL'],'TOKEN' in os.environ)"))
        self.assertEqual(out.split(), ["True", "postgres://x", "False"])
        r = self.m.run("run", "app", "--", *self.py("pass"))
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("s3cret-value", r.stdout + r.stderr)

    def test_the_exit_code_and_arguments_pass_through(self):
        r = self.m.run("run", "app", "--", *self.py("import sys;print(sys.argv[1:]);sys.exit(7)"),
                       "--flag", "a b")
        self.assertEqual(r.returncode, 7)
        self.assertIn("['--flag', 'a b']", r.stdout)

    def test_several_projects_and_a_missing_one(self):
        out = self.m.ok("run", "app,other", "--", *self.py("import os;print(os.environ['TOKEN'])"))
        self.assertEqual(out.strip(), "not-for-app")
        r = self.m.run("run", "nope", "--", *self.py("pass"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no secrets under", r.stderr)
        self.assertNotEqual(self.m.run("run", "app").returncode, 0)

    def test_it_is_logged_without_values(self):
        self.m.ok("run", "app", "--", *self.py("pass"))
        log = (self.m.cfg_dir / "access.log").read_text()
        self.assertIn("\trun\tapp (2)", log)
        self.assertNotIn("s3cret-value", log)


class UndoAndHistory(Case):
    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.m.set("app/KEY", "first-value")

    def test_a_removed_secret_can_be_brought_back(self):
        self.m.ok("field", "app/KEY", "USER=me")
        self.m.ok("rm", "app/KEY")
        self.assertNotEqual(self.m.run("get", "app/KEY").returncode, 0)
        self.assertNotIn("app/KEY", self.m.ok("list"))
        self.assertIn("app/KEY", self.m.ok("trash"))
        self.m.ok("undelete", "app key")
        self.assertEqual(self.m.get("app/KEY"), "first-value")
        self.assertEqual(self.m.ok("get", "app/KEY", "--field", "USER").strip(), "me")
        self.assertNotIn("app/KEY", self.m.ok("trash"))

    def test_purge_is_final(self):
        self.m.ok("rm", "app/KEY", "--purge")
        self.assertNotEqual(self.m.run("undelete", "app/KEY").returncode, 0)
        self.m.set("app/TWO", "x")
        self.m.ok("rm", "app/TWO")
        self.m.ok("rm", "app/TWO", "--purge")          # purge something already removed
        self.assertNotEqual(self.m.run("undelete", "app/TWO").returncode, 0)

    def test_restore_refuses_to_overwrite_a_new_secret_of_the_same_name(self):
        self.m.ok("rm", "app/KEY")
        self.m.set("app/KEY", "replacement")
        r = self.m.run("undelete", "app/KEY")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.m.get("app/KEY"), "replacement")

    def test_earlier_values_are_kept_and_history_never_prints_them(self):
        self.m.set("app/KEY", "second-value")
        self.m.set("app/KEY", "third-value")
        self.m.set("app/KEY", "third-value")           # no change: no new entry
        out = self.m.ok("history", "app/KEY")
        for v in ("first-value", "second-value", "third-value"):
            self.assertNotIn(v, out)
        self.assertEqual(out.count("until"), 2)
        self.assertEqual(self.m.ok("get", "app/KEY", "--previous", "1").strip(), "second-value")
        self.assertEqual(self.m.ok("get", "app/KEY", "--previous", "2").strip(), "first-value")
        self.assertNotEqual(self.m.run("get", "app/KEY", "--previous", "3").returncode, 0)
        self.assertEqual(self.m.get("app/KEY"), "third-value")

    def test_history_is_capped(self):
        for i in range(8):
            self.m.set("app/KEY", f"value-{i}")
        self.assertEqual(self.m.ok("history", "app/KEY").count("until"), 5)

    def test_rotation_reminders(self):
        self.assertIn("nothing is due", self.m.run("due").stderr)
        self.m.ok("remind", "app/KEY", "7")
        self.assertIn("app/KEY", self.m.ok("due"))
        self.assertIn("nothing is due", self.m.run("due", "--within", "3").stderr)
        self.m.ok("remind", "app/KEY", "off")
        self.assertIn("nothing is due", self.m.run("due").stderr)
        self.assertNotEqual(self.m.run("remind", "app/KEY", "soon").returncode, 0)
        self.assertEqual(self.m.get("app/KEY"), "first-value")

    def test_the_app_can_delete_restore_and_show_history(self):
        self.m.set("app/KEY", "second-value")
        g = self.m.gui()
        meta = g.ok("/api/list")["meta"]["app/KEY"]
        self.assertEqual(meta["history"], 1)
        self.assertTrue(meta["changed"])
        self.assertNotIn("first-value", json.dumps(g.ok("/api/list")))
        past = g.ok("/api/reveal?name=app%2FKEY")["history"]
        self.assertEqual([h["value"] for h in past], ["first-value"])

        g.ok("/api/set", {"name": "app/KEY", "rotate_days": 30})
        meta = g.ok("/api/list")["meta"]["app/KEY"]
        self.assertEqual(meta["rotate_days"], 30)
        self.assertRegex(meta["due"], r"^\d{4}-\d\d-\d\d$")
        self.assertEqual(self.m.get("app/KEY"), "second-value")

        g.ok("/api/delete", {"name": "app/KEY"})
        listing = g.ok("/api/list")
        self.assertEqual(listing["secrets"], [])
        self.assertEqual([t["name"] for t in listing["trash"]], ["app/KEY"])
        self.assertEqual(g.call("/api/delete", {"name": "app/KEY"})[0], 400)
        self.assertEqual(g.ok("/api/undelete", {"name": "app/KEY"})["name"], "app/KEY")
        self.assertEqual(self.m.get("app/KEY"), "second-value")
        g.ok("/api/delete", {"name": "app/KEY"})
        g.ok("/api/purge", {"name": "app/KEY"})
        self.assertEqual(g.ok("/api/list")["trash"], [])
        self.assertEqual(g.call("/api/undelete", {"name": "app/KEY"})[0], 400)


class PageHardening(Case):
    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.g = self.m.gui()

    def fetch(self, path):
        try:
            with urllib.request.urlopen(self.g.base + path, timeout=30) as r:
                return r.status, r.headers, r.read().decode()
        except urllib.error.HTTPError as e:
            out = e.code, e.headers, e.read().decode()
            e.close()
            return out

    def test_only_the_pages_own_script_may_run(self):
        status, headers, page = self.fetch("/?token=" + self.g.token)
        self.assertEqual(status, 200)
        csp = headers["Content-Security-Policy"]
        nonce = re.search(r"script-src 'nonce-([^']+)'", csp).group(1)
        self.assertIn(f'<script nonce="{nonce}">', page)
        self.assertNotIn("__NONCE__", page)
        self.assertIn("default-src 'none'", csp)
        self.assertIn("connect-src 'self'", csp)
        self.assertNotIn("unsafe-inline'; script", csp)
        self.assertNotIn("unsafe-eval", csp)
        # nothing in the page relies on inline handlers, which the policy blocks
        self.assertIsNone(re.search(r"<[^>]+\son[a-z]+=", page))
        other = self.fetch("/?token=" + self.g.token)[1]["Content-Security-Policy"]
        self.assertNotIn(nonce, other)

    def test_without_the_token_the_page_gives_nothing_away(self):
        status, headers, page = self.fetch("/")
        self.assertEqual(status, 403)
        self.assertNotIn(self.g.token, page)
        self.assertIn("Content-Security-Policy", headers)

    def test_settings_changed_from_the_cli_are_not_overwritten_by_the_app(self):
        self.m.ok("config", "autolock", "42")
        self.g.ok("/api/config", {"key": "log", "value": True})
        self.assertEqual(self.m.config()["autolock"], 42)

    def test_the_access_log_rolls_over(self):
        mod = load_envkeep_module()
        log = self.m.cfg_dir / "access.log"
        log.write_text("x" * (mod.LOG_MAX_BYTES + 10))
        self.m.ok("list")
        self.m.set("app/K", "v")
        self.assertLess(log.stat().st_size, 10_000)
        self.assertTrue((self.m.cfg_dir / "access.log.1").exists())


class AutomaticUnlock(Case):
    """The passphrase in the Keychain: agents keep working, Lock still locks."""

    def setUp(self):
        super().setUp()
        if not shutil.which("security"):
            self.skipTest("no macOS Keychain here")
        self.m = self.machine().init()
        self.m.set("app/KEY", "s3cret")
        self.g = self.m.gui()
        self.g.ok("/api/protect-key", {"passphrase": PASSPHRASE})
        self.addCleanup(lambda: subprocess.run(
            ["security", "delete-generic-password", "-s", self.service + "-unlock",
             "-a", "passphrase"], capture_output=True))

    def expire(self):
        (self.m.cfg_dir / ".session-identity").unlink(missing_ok=True)
        (self.m.cfg_dir / ".session-exp").unlink(missing_ok=True)

    def test_an_expired_session_reopens_without_anyone_typing(self):
        self.assertEqual(self.g.call("/api/auto-unlock", {"on": True, "passphrase": "wrong one!"})[0], 400)
        self.assertNotIn("auto_unlock", self.m.config())
        self.g.ok("/api/auto-unlock", {"on": True, "passphrase": PASSPHRASE})
        self.assertNotIn(PASSPHRASE, (self.m.cfg_dir / "config.json").read_text())
        self.expire()
        self.assertEqual(self.m.get("app/KEY"), "s3cret")         # no terminal, no prompt
        self.expire()
        self.assertFalse(self.g.ok("/api/status")["key_locked"])
        self.assertIn("automatic", (self.m.cfg_dir / "access.log").read_text())

    def test_lock_holds_until_a_person_unlocks(self):
        self.g.ok("/api/auto-unlock", {"on": True, "passphrase": PASSPHRASE})
        self.m.ok("lock")                      # an agent's shell: cannot hold it shut
        self.assertEqual(self.m.get("app/KEY"), "s3cret")
        self.g.ok("/api/lock", {})             # a person, in the app
        self.assertNotEqual(self.m.run("get", "app/KEY").returncode, 0)
        self.assertTrue(self.g.ok("/api/status")["key_locked"])
        self.assertIn("passphrase-locked", self.m.run("ping").stdout + self.m.run("ping").stderr)
        self.g.ok("/api/unlock-key", {"passphrase": PASSPHRASE})
        self.expire()
        self.assertEqual(self.m.get("app/KEY"), "s3cret")

    def test_turning_it_off_forgets_the_passphrase(self):
        self.g.ok("/api/auto-unlock", {"on": True, "passphrase": PASSPHRASE})
        self.g.ok("/api/auto-unlock", {"on": False})
        found = subprocess.run(["security", "find-generic-password", "-s",
                                self.service + "-unlock", "-a", "passphrase"],
                               capture_output=True)
        self.assertNotEqual(found.returncode, 0)
        self.expire()
        self.assertNotEqual(self.m.run("get", "app/KEY").returncode, 0)


class BackupByItself(Backup):
    def wait_for(self, check, seconds=30):
        end = time.time() + seconds
        while time.time() < end:
            if check():
                return True
            time.sleep(0.3)
        return False

    def snapshots(self):
        return {k.split("/")[1] for k in self.bucket.objects if k.endswith("manifest.json")}

    def test_a_change_is_backed_up_in_the_background(self):
        self.assertEqual(self.setup_backup().returncode, 0)
        del self.m.env["ENVKEEP_NO_AUTO_BACKUP"]
        self.m.set("app/NEW", "x")
        self.assertTrue(self.wait_for(lambda: len(self.snapshots()) >= 1))
        state = self.m.cfg_dir / ".backup-state"
        self.assertTrue(self.wait_for(state.exists))
        self.assertTrue(json.loads(state.read_text())["ok"])
        self.assertNotIn(b"AGE-SECRET-KEY", b"".join(self.bucket.objects.values()))

    def test_it_can_be_switched_off(self):
        self.assertEqual(self.setup_backup().returncode, 0)
        del self.m.env["ENVKEEP_NO_AUTO_BACKUP"]
        self.m.ok("backup", "auto", "off")
        self.m.set("app/NEW", "x")
        time.sleep(3)
        self.assertEqual(self.snapshots(), set())

    def test_a_failed_background_backup_is_reported(self):
        self.assertEqual(self.setup_backup().returncode, 0)
        del self.m.env["ENVKEEP_NO_AUTO_BACKUP"]
        self.bucket.stop()
        self.m.set("app/NEW", "x")
        state = self.m.cfg_dir / ".backup-state"
        self.assertTrue(self.wait_for(state.exists))
        self.assertFalse(json.loads(state.read_text())["ok"])
        g = self.m.gui()
        self.assertTrue(g.ok("/api/list")["backup"]["error"])
        self.assertEqual(self.m.get("app/NEW"), "x")             # the write itself stood

    def test_old_snapshots_are_pruned(self):
        self.assertEqual(self.setup_backup().returncode, 0)
        self.m.ok("backup", "keep", "2")
        for _ in range(3):
            self.m.ok("backup")
            time.sleep(1.1)                    # snapshot ids are per second
        self.assertEqual(len(self.snapshots()), 2)
        self.assertEqual(len(self.m.ok("backup", "list").split()), 2)
        self.assertEqual(len(self.bucket.objects), 6)


class SyncState(TeamSync):
    def test_the_outcome_of_a_sync_is_recorded_for_the_app(self):
        self.a.set("app/SECOND", "2")
        state = json.loads((self.a.cfg_dir / ".sync-state").read_text())
        self.assertEqual((state["ok"], state["remote"]), (True, True))
        # a push that is refused must not be silent
        hook = self.tmp / "remote.git" / "hooks" / "pre-receive"
        hook.write_text("#!/bin/sh\necho refused >&2\nexit 1\n")
        hook.chmod(0o755)
        self.a.set("app/THIRD", "3")
        state = json.loads((self.a.cfg_dir / ".sync-state").read_text())
        self.assertFalse(state["ok"])
        self.assertIn("push failed", state["error"])
        g = self.a.gui()
        self.assertFalse(g.ok("/api/list")["sync"]["ok"])
        self.assertEqual(self.a.get("app/THIRD"), "3")


class WhoAsked(Case):
    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.m.set("app/KEY", "s3cret-value")

    def log(self):
        return [ln.split("\t") for ln in
                (self.m.cfg_dir / "access.log").read_text().splitlines()]

    def test_a_read_records_the_caller_and_the_folder(self):
        self.m.env["ENVKEEP_AGENT"] = "test-agent"
        work = self.tmp / "work"
        work.mkdir()
        self.m.ok("get", "app/KEY", cwd=work)
        last = self.log()[-1]
        self.assertEqual(last[2:4], ["get", "app/KEY"])
        self.assertTrue(last[4].startswith("test-agent in "))
        self.assertTrue(last[4].endswith("work"))
        self.assertNotIn("s3cret-value", (self.m.cfg_dir / "access.log").read_text())

    def test_without_a_label_the_calling_program_is_named(self):
        self.m.ok("get", "app/KEY")
        who = self.log()[-1][4]
        self.assertIn(" in ", who)
        self.assertFalse(who.startswith(" in"))

    def test_the_app_and_the_log_filter(self):
        self.m.env["ENVKEEP_AGENT"] = "agent-one"
        self.m.ok("get", "app/KEY")
        self.m.env["ENVKEEP_AGENT"] = "agent-two"
        self.m.ok("get", "app/KEY")
        only = self.m.ok("log", "--by", "agent-one")
        self.assertIn("agent-one", only)
        self.assertNotIn("agent-two", only)
        g = self.m.gui()
        g.ok("/api/reveal?name=app%2FKEY")
        entries = g.ok("/api/log")["entries"]
        self.assertEqual(entries[-1]["who"], "the app")
        self.assertTrue(any(e["who"].startswith("agent-two in ") for e in entries))


class RepoProject(Case):
    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.m.set("app/API_KEY", "s3cret-value")
        self.m.set("shared/REGION", "eu-west-1")
        self.repo = self.tmp / "repo"
        (self.repo / "src" / "deep").mkdir(parents=True)

    def py(self, code):
        return [sys.executable, "-c", code]

    def test_run_and_env_take_the_project_from_the_file(self):
        r = self.m.run("run", "--", *self.py("pass"), cwd=self.repo)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("envkeep use", r.stderr)
        self.m.ok("use", "app,shared", cwd=self.repo)
        text = (self.repo / ".envkeep").read_text()
        self.assertIn("project = app,shared", text)
        self.assertNotIn("s3cret-value", text)
        deep = self.repo / "src" / "deep"
        out = self.m.ok("run", "--", *self.py(
            "import os;print(os.environ['API_KEY'], os.environ['REGION'])"), cwd=deep)
        self.assertEqual(out.split(), ["s3cret-value", "eu-west-1"])
        env = self.m.ok("env", "--dotenv", cwd=deep)
        self.assertIn("API_KEY=", env)
        self.assertIn("REGION=", env)
        self.assertEqual(self.m.ok("use", cwd=deep).split("\t")[0], "app,shared")
        # naming a project still wins
        out = self.m.ok("run", "shared", "--", *self.py(
            "import os;print('API_KEY' in os.environ)"), cwd=deep)
        self.assertEqual(out.strip(), "False")

    def test_a_bare_name_in_the_file_works_too(self):
        (self.repo / ".envkeep").write_text("# our project\napp\n")
        out = self.m.ok("run", "--", *self.py("import os;print(os.environ['API_KEY'])"),
                        cwd=self.repo)
        self.assertEqual(out.strip(), "s3cret-value")

    def test_list_as_json_has_everything_but_values(self):
        self.m.ok("field", "app/API_KEY", "USER=me")
        self.m.ok("tag", "app/API_KEY", "prod")
        raw = self.m.ok("list", "--json")
        self.assertNotIn("s3cret-value", raw)
        rows = {r["name"]: r for r in json.loads(raw)}
        self.assertEqual(sorted(rows), ["app/API_KEY", "shared/REGION"])
        row = rows["app/API_KEY"]
        self.assertEqual((row["project"], row["key"], row["fields"], row["tags"],
                          row["has_value"]), ("app", "API_KEY", ["USER"], ["prod"], True))
        self.assertEqual(json.loads(self.m.ok("list", "nope", "--json")), [])


class LeakScan(Case):
    VALUE = "sk_live_9f8e7d6c5b4a3210"

    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.m.set("app/API_KEY", self.VALUE)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()

    def git(self, *args, ok=True):
        r = subprocess.run(["git", "-C", str(self.repo), *args], env=self.m.env,
                           capture_output=True, text=True)
        if ok:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def test_a_value_in_a_file_is_found_and_never_printed(self):
        (self.repo / "clean.txt").write_text("nothing here\n")
        r = self.m.run("scan", str(self.repo))
        self.assertEqual(r.returncode, 0, r.stderr)
        (self.repo / "notes.md").write_text(f"line one\nline two\nkey: {self.VALUE}\n")
        r = self.m.run("scan", str(self.repo))
        self.assertEqual(r.returncode, 1)
        self.assertIn("notes.md:3", r.stdout)
        self.assertIn("the value of app/API_KEY", r.stdout)
        self.assertNotIn(self.VALUE, r.stdout + r.stderr)
        self.assertNotIn(self.VALUE, (self.m.cfg_dir / "access.log").read_text())

    def test_stdin_fields_and_earlier_values(self):
        self.m.ok("field", "app/LOGIN", "--create", "--set", "PASSWORD", stdin="hunter2-long-pw")
        self.m.ok("field", "app/LOGIN", "URL=https://dashboard.example.com/login")
        self.m.set("app/API_KEY", "sk_live_replacement_0001")
        r = self.m.run("scan", "-", stdin=f"old {self.VALUE}\npw hunter2-long-pw\n"
                                            "see https://dashboard.example.com/login\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("(stdin):1", r.stdout)
        self.assertIn("an earlier value of app/API_KEY", r.stdout)
        self.assertIn("the PASSWORD field of app/LOGIN", r.stdout)
        self.assertNotIn("URL field", r.stdout)            # an address is not a secret
        self.assertEqual(self.m.run("scan", "-", stdin="all clear\n").returncode, 0)

    def test_a_pem_pasted_in_part_is_found(self):
        pem = "-----BEGIN KEY-----\n" + "\n".join(
            f"MIIEvQIBADANBgkqhkiG9w0BAQEFAASC{i:04d}line" for i in range(4)) + "\n-----END KEY-----"
        self.m.set("app/TLS_KEY", pem)
        r = self.m.run("scan", "-", stdin="x MIIEvQIBADANBgkqhkiG9w0BAQEFAASC0002line y\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("app/TLS_KEY", r.stdout)

    def test_ignored_files_are_left_alone_unless_asked(self):
        self.git("init", "-q", "-b", "main")
        (self.repo / ".gitignore").write_text(".env\n")
        (self.repo / ".env").write_text(f"API_KEY={self.VALUE}\n")
        self.assertEqual(self.m.run("scan", cwd=self.repo).returncode, 0)
        r = self.m.run("scan", "--all", cwd=self.repo)
        self.assertEqual(r.returncode, 1)
        self.assertIn(".env:1", r.stdout)

    def test_the_commit_hook_stops_a_leak(self):
        shim = self.tmp / "bin"
        shim.mkdir()
        (shim / "envkeep").write_text(f"#!/bin/sh\nexec {sys.executable} {ENVKEEP} \"$@\"\n")
        (shim / "envkeep").chmod(0o755)
        self.m.env["PATH"] = f"{shim}{os.pathsep}{self.m.env['PATH']}"
        self.git("init", "-q", "-b", "main")
        self.m.ok("scan", "--install-hook", cwd=self.repo)
        self.m.ok("scan", "--install-hook", cwd=self.repo)          # safe to repeat
        (self.repo / "ok.txt").write_text("fine\n")
        self.git("add", "ok.txt")
        self.git("commit", "-qm", "clean")
        (self.repo / "config.js").write_text(f"const k = '{self.VALUE}'\n")
        self.git("add", "config.js")
        r = self.git("commit", "-qm", "leak", ok=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("config.js:1", r.stdout + r.stderr)
        self.assertNotIn(self.VALUE, r.stdout + r.stderr)
        # only what is staged counts: fix the staged copy and the commit goes through
        (self.repo / "config.js").write_text("const k = process.env.API_KEY\n")
        self.git("add", "config.js")
        self.git("commit", "-qm", "fixed")

    def test_someone_elses_hook_is_not_overwritten(self):
        self.git("init", "-q", "-b", "main")
        hook = self.repo / ".git" / "hooks" / "pre-commit"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\necho mine\n")
        r = self.m.run("scan", "--install-hook", cwd=self.repo)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(hook.read_text(), "#!/bin/sh\necho mine\n")


class MachineKeys(Case):
    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.m.set("app/API_KEY", "app-secret-1")
        self.m.set("other/TOKEN", "not-for-the-machine")
        self.key = self.tmp / "ci.key"
        self.m.ok("machine", "add", "ci", "app", "--key-out", str(self.key))
        self.bundle = self.m.vault / "machines" / "ci.age"

    def sandbox(self, *args, key=None, stdin=None):
        """envkeep as a sandbox has it: no config, no vault, just bundle + key."""
        env = {"PATH": os.environ["PATH"], "HOME": str(self.tmp / "nohome"),
               "XDG_CONFIG_HOME": str(self.tmp / "empty-config"),
               "ENVKEEP_BUNDLE": str(self.bundle),
               "ENVKEEP_MACHINE_KEY": key or self.key.read_text().strip()}
        return subprocess.run([sys.executable, ENVKEEP, *args], env=env, text=True,
                              input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
                              capture_output=True, timeout=60)

    def test_the_machine_reads_its_project_and_nothing_else(self):
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.bundle.read_text().startswith("-----BEGIN AGE ENCRYPTED FILE-----"))
        r = self.sandbox("get", "app/API_KEY")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "app-secret-1"), r.stderr)
        self.assertEqual(self.sandbox("list").stdout.split(), ["app/API_KEY"])
        self.assertNotEqual(self.sandbox("get", "other/TOKEN").returncode, 0)
        r = self.sandbox("run", "app", "--", sys.executable, "-c",
                         "import os;print(os.environ['API_KEY'], 'ENVKEEP_MACHINE_KEY' in os.environ)")
        self.assertEqual(r.stdout.split(), ["app-secret-1", "False"], r.stderr)

    def test_the_machine_cannot_write(self):
        r = self.sandbox("set", "app/NEW", stdin="x")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("read-only", r.stderr)
        self.assertNotEqual(self.sandbox("rm", "app/API_KEY").returncode, 0)

    def test_the_bundle_follows_the_vault_and_carries_no_history(self):
        self.m.set("app/API_KEY", "app-secret-2")
        self.m.set("app/ADDED", "later")
        self.assertEqual(self.sandbox("get", "app/API_KEY").stdout.strip(), "app-secret-2")
        self.assertEqual(self.sandbox("get", "app/ADDED").stdout.strip(), "later")
        plain = subprocess.run(["age", "-d", "-i", str(self.key), str(self.bundle)],
                               capture_output=True, text=True).stdout
        self.assertNotIn("app-secret-1", plain)            # the earlier value
        self.assertNotIn("not-for-the-machine", plain)
        self.assertEqual(self.m.ok("machine", "export", "ci"), self.bundle.read_text())

    def test_another_key_does_not_open_it_and_removal_deletes_the_bundle(self):
        other = self.tmp / "other.key"
        self.m.ok("machine", "add", "second", "other", "--key-out", str(other))
        r = self.sandbox("get", "app/API_KEY", key=other.read_text().strip())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("ci", self.m.ok("machine", "list"))
        self.m.ok("machine", "rm", "ci")
        self.assertFalse(self.bundle.exists())
        self.assertTrue((self.m.vault / "machines" / "second.age").exists())
        self.assertEqual(self.m.get("app/API_KEY"), "app-secret-1")

    def test_a_key_is_never_printed_into_a_transcript(self):
        r = self.m.run("machine", "add", "noisy", "app")       # no terminal, no --key-out
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("AGE-SECRET-KEY", r.stdout + r.stderr)
        self.assertNotIn("noisy", self.m.ok("machine", "list"))
        r = self.m.run("machine", "add", "ci", "app", "--key-out", str(self.tmp / "x.key"))
        self.assertNotEqual(r.returncode, 0)                   # the name is taken
        self.assertNotEqual(self.m.run("machine", "add", "Bad Name", "app", "--key-out",
                                       str(self.tmp / "y.key")).returncode, 0)

    def test_the_app_lists_and_removes_machines(self):
        g = self.m.gui()
        self.assertEqual(g.ok("/api/list")["machines"][0]["name"], "ci")
        self.assertEqual(g.ok("/api/list")["machines"][0]["projects"], ["app"])
        g.ok("/api/machine-remove", {"name": "ci"})
        self.assertEqual(g.ok("/api/list")["machines"], [])
        self.assertFalse(self.bundle.exists())


class McpServer(Case):
    VALUE = "mcp-secret-value-123"

    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.m.set("app/API_KEY", self.VALUE)
        self.m.set("other/TOKEN", "other-token-456789")
        self.n = 0

    def talk(self, *requests, cwd=None):
        """Send JSON-RPC requests, return (responses by id, raw output)."""
        lines = [json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                             "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                        "clientInfo": {"name": "t", "version": "0"}}}),
                 json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})]
        for method, params in requests:
            self.n += 1
            lines.append(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method,
                                     "params": params}))
        r = self.m.run("mcp", stdin="\n".join(lines) + "\n", cwd=cwd)
        self.assertEqual(r.returncode, 0, r.stderr)
        replies = [json.loads(ln) for ln in r.stdout.splitlines()]      # protocol only
        return {x["id"]: x for x in replies}, r.stdout

    def call(self, tool, arguments=None, cwd=None):
        replies, raw = self.talk(("tools/call", {"name": tool, "arguments": arguments or {}}),
                                 cwd=cwd)
        res = replies[self.n]["result"]
        return res["content"][0]["text"], res["isError"], raw

    def test_handshake_and_tool_list(self):
        replies, _ = self.talk(("tools/list", {}), ("ping", {}), ("nope/nothing", {}))
        self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "envkeep")
        self.assertEqual(len(replies), 4)                    # the notification got no reply
        tools = {t["name"] for t in replies[1]["result"]["tools"]}
        self.assertEqual(tools, {"list_secrets", "list_projects", "describe_secret",
                                 "run_with_secrets", "scan_for_leaks"})
        self.assertEqual(replies[2]["result"], {})
        self.assertEqual(replies[3]["error"]["code"], -32601)

    def test_listing_and_describing_never_carry_a_value(self):
        text, err, raw = self.call("list_secrets", {"project": "app"})
        self.assertFalse(err)
        self.assertEqual([r["name"] for r in json.loads(text)], ["app/API_KEY"])
        text, err, raw2 = self.call("describe_secret", {"name": "app api key"})
        self.assertIn("20 chars", json.loads(text)["shape"])
        text, err, raw3 = self.call("list_projects")
        self.assertEqual(json.loads(text), {"app": 1, "other": 1})
        self.assertNotIn(self.VALUE, raw + raw2 + raw3)
        self.assertTrue(self.call("describe_secret", {"name": "nope"})[1])
        self.assertTrue(self.call("no_such_tool")[1])

    def test_a_command_gets_the_value_and_the_reply_does_not(self):
        code = "import os,sys;print('key is', os.environ['API_KEY']);sys.stderr.write(os.environ['API_KEY']);sys.exit(3)"
        text, err, raw = self.call("run_with_secrets", {
            "command": [sys.executable, "-c", code], "project": "app"})
        self.assertFalse(err)
        self.assertIn("exit code: 3", text)
        self.assertIn("key is [redacted: the value of app/API_KEY]", text)
        self.assertNotIn(self.VALUE, raw)
        text, err, raw = self.call("run_with_secrets", {
            "command": "test -n \"$API_KEY\" && test -z \"$TOKEN\" && echo scoped", "project": "app"})
        self.assertIn("scoped", text)
        log = (self.m.cfg_dir / "access.log").read_text()
        self.assertIn("mcp\trun\tapp (1)", log)

    def test_the_project_comes_from_the_repo_and_a_missing_one_is_an_error(self):
        repo = self.tmp / "repo"
        repo.mkdir()
        text, err, _ = self.call("run_with_secrets", {"command": "echo hi", "cwd": str(repo)})
        self.assertTrue(err)
        self.assertIn(".envkeep", text)
        (repo / ".envkeep").write_text("project = other\n")
        text, err, _ = self.call("run_with_secrets", {
            "command": "echo ${#TOKEN}", "cwd": str(repo)})
        self.assertFalse(err)
        self.assertIn("18", text)

    def test_scan_and_timeout(self):
        folder = self.tmp / "files"
        folder.mkdir()
        (folder / "a.txt").write_text(f"x\n{self.VALUE}\n")
        text, err, raw = self.call("scan_for_leaks", {"path": str(folder)})
        self.assertIn("a.txt:2", text)
        self.assertIn("app/API_KEY", text)
        self.assertNotIn(self.VALUE, raw)
        text, err, _ = self.call("run_with_secrets", {
            "command": "sleep 5", "project": "app", "timeout_seconds": 1})
        self.assertIn("stopped after 1s", text)


class BackupVerify(Backup):
    def test_a_good_snapshot_is_proved_restorable(self):
        self.assertEqual(self.setup_backup().returncode, 0)
        self.m.ok("backup")
        out = self.m.ok("backup", "verify")
        self.assertIn("restores", out)
        self.assertIn("identical to the vault", out)
        self.assertNotIn("s3cret", out)
        self.assertTrue(json.loads((self.m.cfg_dir / ".backup-state").read_text())["verified"])
        self.assertNotIn("never", [ln for ln in self.m.ok("backup", "status").splitlines()
                                   if ln.startswith("checked")][0])
        self.m.set("app/NEWER", "x")
        self.assertIn("has changed since", self.m.ok("backup", "verify"))
        leftovers = [p for p in Path(tempfile.gettempdir()).glob("envkeep-verify-*")]
        self.assertEqual(leftovers, [])

    def test_a_damaged_or_foreign_snapshot_fails_the_check(self):
        self.assertEqual(self.setup_backup().returncode, 0)
        self.m.ok("backup")
        key = next(k for k in self.bucket.objects if k.endswith("vault.age"))
        good = self.bucket.objects[key]
        self.bucket.objects[key] = good[:-4] + b"XXXX"
        r = self.m.run("backup", "verify")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("checksum", r.stderr)
        # intact files, but encrypted to somebody else's key
        other = self.machine("b").init()
        other.set("x/Y", "z")
        foreign = (other.vault / "vault.age").read_bytes()
        self.bucket.objects[key] = foreign
        mkey = next(k for k in self.bucket.objects if k.endswith("manifest.json"))
        manifest = json.loads(self.bucket.objects[mkey])
        manifest["files"]["vault.age"]["sha256"] = hashlib.sha256(foreign).hexdigest()
        self.bucket.objects[mkey] = json.dumps(manifest).encode()
        r = self.m.run("backup", "verify")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not open it", r.stderr)

    def test_the_app_can_run_the_check(self):
        self.assertEqual(self.setup_backup().returncode, 0)
        self.m.ok("backup")
        g = self.m.gui()
        r = g.ok("/api/backup/verify", {})
        self.assertTrue(r["current"])
        self.assertTrue(r["verified"])



class Sweep(Case):
    """Where have vault values been written down outside the vault?"""

    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.home = self.tmp / "home"
        self.m.env["HOME"] = str(self.home)
        (self.home / ".claude" / "projects" / "p").mkdir(parents=True)
        self.m.set("app/STRIPE", "sk_live_abcDEF1234567890xyz")
        self.m.set("app/QUOTED", 'pw "q" \\ back 99')
        self.m.set("app/SAFE", "never-written-down-1")
        self.m.set("app/OLD", "first-value-000")
        self.m.set("app/OLD", "second-value-111")

    def test_finds_values_in_transcripts_history_and_env_files(self):
        transcript = self.home / ".claude" / "projects" / "p" / "t.jsonl"
        transcript.write_text(json.dumps(
            {"output": 'got sk_live_abcDEF1234567890xyz and pw "q" \\ back 99 first-value-000'}) + "\n")
        (self.home / ".zsh_history").write_text(": 1:0;export K=sk_live_abcDEF1234567890xyz\n")
        code = self.tmp / "code" / "proj"
        code.mkdir(parents=True)
        (code / ".env").write_text("OLD=second-value-111\n")
        (code / "notes.txt").write_text("never-written-down-1\n")     # not a .env file
        r = self.m.run("sweep", str(self.tmp / "code"), "--json")
        self.assertEqual(r.returncode, 1, r.stderr)
        out = json.loads(r.stdout)
        found = {f["name"]: f["places"] for f in out["found"]}
        self.assertEqual(sorted(found), ["app/OLD", "app/QUOTED", "app/STRIPE"])
        self.assertEqual(sorted(found["app/STRIPE"]),
                         ["claude transcripts and files", "shell history"])
        self.assertEqual(list(found["app/OLD"]), [".env file"])
        # a value JSON had to escape is still recognised inside the transcript
        self.assertIn("claude transcripts and files", found["app/QUOTED"])
        self.assertEqual(out["earlier_values_found"], ["app/OLD"])
        text = self.m.run("sweep", str(self.tmp / "code"), "--files")
        for value in ("sk_live_abcDEF1234567890xyz", "second-value-111", "first-value-000"):
            self.assertNotIn(value, r.stdout + r.stderr + text.stdout + text.stderr)
        self.assertIn("t.jsonl", text.stdout)

    def test_a_clean_computer_passes(self):
        (self.home / ".zsh_history").write_text("ls -la\nenvkeep run app -- npm test\n")
        r = self.m.run("sweep")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("No current vault value", r.stdout)

    def test_a_value_split_across_two_reads_is_still_found(self):
        mod = load_envkeep_module()
        needle = b"sk_live_abcDEF1234567890xyz"
        big = self.tmp / "big.log"
        with open(big, "wb") as fh:
            fh.write(b"x" * (mod.SWEEP_CHUNK - 10))
            fh.write(needle)                      # straddles the first chunk boundary
            fh.write(b"y" * 1000)
        finder = mod.ManyFinder([b"another-needle-entirely", needle], b"xxxxyyyy")
        found = set()
        finder.search_file(big, found)
        self.assertEqual(found, {1})

    def test_overlapping_and_neighbouring_values_are_all_found(self):
        mod = load_envkeep_module()
        needles = [b"abcdefgh12345678", b"defgh12345678XYZ", b"12345678", b"zzzzzzzzzz"]
        finder = mod.ManyFinder(needles, b"")
        found = set()
        finder.search(b"..abcdefgh12345678XYZ..", found)
        self.assertEqual(found, {0, 1, 2})


class Recovery(Case):
    """A new computer, the bucket and the passphrase are enough."""

    def setUp(self):
        super().setUp()
        self.mod = load_envkeep_module()
        self.bucket = FakeBucket(self.mod.sigv4)
        self.addCleanup(self.bucket.stop)
        self.m = self.machine().init()
        self.m.env["ENVKEEP_BACKUP_SECRET"] = FakeBucket.SECRET
        self.m.set("app/KEY", "the-one-to-get-back")
        g = self.m.gui()
        g.ok("/api/protect-key", {"passphrase": PASSPHRASE})
        self.m.ok("backup", "setup", "--endpoint", self.bucket.endpoint, "--bucket",
                  FakeBucket.BUCKET, "--key-id", FakeBucket.KEY_ID, "--with-key")
        self.m.ok("backup")

    def blank(self) -> Machine:
        b = self.machine("new")
        b.env["ENVKEEP_BACKUP_SECRET"] = FakeBucket.SECRET
        return b

    def recover(self, b, *extra):
        return b.run("recover", "--endpoint", self.bucket.endpoint, "--bucket",
                     FakeBucket.BUCKET, "--key-id", FakeBucket.KEY_ID,
                     "--vault-dir", str(b.vault), *extra)

    def test_a_blank_machine_gets_everything_back_with_only_the_passphrase(self):
        b = self.blank()
        r = self.recover(b)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("unlock --remember", r.stdout)
        self.assertEqual((b.cfg_dir / "identity.enc").stat().st_mode & 0o777, 0o600)
        self.assertFalse((b.cfg_dir / "identity.txt").exists())
        self.assertNotEqual(b.run("get", "app/KEY").returncode, 0)       # still locked
        g = b.gui()
        self.assertEqual(g.call("/api/unlock-key", {"passphrase": "not the passphrase"})[0], 400)
        g.ok("/api/unlock-key", {"passphrase": PASSPHRASE})
        self.assertEqual(b.get("app/KEY"), "the-one-to-get-back")
        # and it is a working install: it can write, and back up again
        b.set("app/NEW", "written-after-recovery")
        self.assertEqual(b.get("app/NEW"), "written-after-recovery")
        b.ok("backup")

    def test_recover_never_writes_over_a_vault_or_key_that_is_there(self):
        r = self.m.run("recover", "--endpoint", self.bucket.endpoint, "--bucket",
                       FakeBucket.BUCKET, "--key-id", FakeBucket.KEY_ID)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("already a vault", r.stderr)
        self.assertEqual(self.m.config()["vault_dir"], str(self.m.vault))

    def test_a_damaged_snapshot_is_refused_and_nothing_is_put_in_place(self):
        key = next(k for k in self.bucket.objects if k.endswith("/vault.age"))
        self.bucket.objects[key] = self.bucket.objects[key][:-1] + b"X"
        b = self.blank()
        r = self.recover(b)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("checksum", r.stderr)
        self.assertFalse((b.vault / "vault.age").exists())
        self.assertFalse((b.cfg_dir / "identity.enc").exists())

    def test_recover_from_a_folder_of_files(self):
        src = self.tmp / "copies"
        self.m.ok("backup", "restore", "--to", str(src))
        b = self.blank()
        r = b.run("recover", "--from", str(src), "--vault-dir", str(b.vault))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        g = b.gui()
        g.ok("/api/unlock-key", {"passphrase": PASSPHRASE})
        self.assertEqual(b.get("app/KEY"), "the-one-to-get-back")

    def test_the_sheet_says_how_and_holds_no_secret(self):
        out = self.tmp / "sheet.html"
        self.m.ok("recovery-sheet", "-o", str(out))
        page = out.read_text()
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        self.assertIn(f"--bucket {FakeBucket.BUCKET}", page)
        self.assertIn(f"--key-id {FakeBucket.KEY_ID}", page)
        self.assertIn("envkeep unlock --remember", page)
        for secret in ("the-one-to-get-back", PASSPHRASE, FakeBucket.SECRET, "AGE-SECRET-KEY"):
            self.assertNotIn(secret, page)
        self.assertNotIn('class="warn"', page)
        self.assertIn("recovery_sheet", self.m.config())

    def test_the_sheet_warns_when_the_backup_could_not_bring_the_vault_back(self):
        plain = self.machine("plain").init()
        out = self.tmp / "sheet2.html"
        r = plain.run("recovery-sheet", "-o", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("No offsite backup", out.read_text())
        self.assertIn("No offsite backup", r.stderr)


class BundleDelivery(Case):
    """A sandbox fetches its bundle with nothing but its key and an address."""

    def setUp(self):
        super().setUp()
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        self.mod = load_envkeep_module()
        self.bucket = FakeBucket(self.mod.sigv4)
        self.addCleanup(self.bucket.stop)
        self.m = self.machine().init()
        self.m.env["ENVKEEP_BACKUP_SECRET"] = FakeBucket.SECRET
        self.m.set("app/API_KEY", "app-secret-1")
        self.m.set("other/TOKEN", "not-for-the-machine")
        self.m.ok("backup", "setup", "--endpoint", self.bucket.endpoint, "--bucket",
                  FakeBucket.BUCKET, "--key-id", FakeBucket.KEY_ID)
        self.key = self.tmp / "ci.key"
        self.m.ok("machine", "add", "ci", "app", "--key-out", str(self.key))
        self.fid = self.mod.bundle_fetch_id(self.key.read_text())
        bucket, case = self.bucket, self
        case.up, case.served = True, []

        class Public(BaseHTTPRequestHandler):
            """What workers/bundles/worker.js does: one folder, exact names only."""
            def log_message(self, *a):
                pass

            def do_GET(self):
                m = re.fullmatch(r"/([0-9a-f]{40})\.age", self.path)
                body = bucket.objects.get(f"envkeep/machines/{m.group(1)}.age") if m else None
                case.served.append(self.path)
                if not case.up or body is None:
                    self.send_response(503 if not case.up else 404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.web = ThreadingHTTPServer(("127.0.0.1", 0), Public)
        self.url = f"http://127.0.0.1:{self.web.server_address[1]}/"
        threading.Thread(target=self.web.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (self.web.shutdown(), self.web.server_close()))

    def sandbox(self, *args, key=None):
        env = {"PATH": os.environ["PATH"], "HOME": str(self.tmp / "nohome"),
               "XDG_CONFIG_HOME": str(self.tmp / "empty-config"),
               "XDG_CACHE_HOME": str(self.tmp / "sandbox-cache"),
               "ENVKEEP_BUNDLE": self.url,
               "ENVKEEP_MACHINE_KEY": key or self.key.read_text().strip()}
        return subprocess.run([sys.executable, ENVKEEP, *args], env=env, text=True,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=60)

    def test_every_backup_uploads_the_bundle_and_the_sandbox_fetches_it(self):
        self.m.ok("backup")
        name = f"envkeep/machines/{self.fid}.age"
        self.assertIn(name, self.bucket.objects)
        self.assertTrue(self.bucket.objects[name].startswith(b"-----BEGIN AGE ENCRYPTED FILE"))
        self.assertNotIn("ci", name)                       # the name gives nothing away
        r = self.sandbox("get", "app/API_KEY")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "app-secret-1"), r.stderr)
        self.assertNotEqual(self.sandbox("get", "other/TOKEN").returncode, 0)
        # a change reaches the sandbox with the next backup
        self.m.set("app/API_KEY", "app-secret-2")
        self.m.ok("backup")
        self.assertEqual(self.sandbox("get", "app/API_KEY").stdout.strip(), "app-secret-2")
        self.assertIn("uploaded", self.m.ok("machine", "list"))

    def test_an_unchanged_bundle_is_not_sent_again(self):
        self.m.ok("backup")
        self.m.ok("backup")
        puts = [k for verb, k in self.bucket.requests if verb == "PUT" and "/machines/" in k]
        self.assertEqual(len(puts), 1)

    def test_another_key_finds_nothing_and_the_snapshots_are_not_served(self):
        self.m.ok("backup")
        other = self.tmp / "other.key"
        subprocess.run(["age-keygen", "-o", str(other)], capture_output=True, check=True)
        secret = next(ln for ln in other.read_text().splitlines() if ln.startswith("AGE-SECRET"))
        r = self.sandbox("get", "app/API_KEY", key=secret)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no bundle for this key", r.stderr)
        self.assertNotIn("app-secret-1", r.stdout + r.stderr)

    def test_the_last_copy_is_used_when_the_address_is_down(self):
        self.m.ok("backup")
        self.assertEqual(self.sandbox("get", "app/API_KEY").returncode, 0)
        self.up = False
        r = self.sandbox("get", "app/API_KEY")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "app-secret-1"), r.stderr)
        self.assertIn("using the copy from", r.stderr)

    def test_removing_the_machine_takes_its_bundle_out_of_the_bucket(self):
        self.m.ok("backup")
        self.m.ok("machine", "rm", "ci")
        self.m.ok("backup")
        self.assertFalse([k for k in self.bucket.objects if "/machines/" in k])
        self.assertNotEqual(self.sandbox("get", "app/API_KEY").returncode, 0)

    def test_pull_saves_the_bundle_for_use_without_a_network(self):
        self.m.ok("backup")
        out = self.tmp / "saved.age"
        r = self.sandbox("pull", "-o", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(out.read_bytes(), self.bucket.objects[f"envkeep/machines/{self.fid}.age"])

    def test_a_bundle_is_never_fetched_over_plain_http_from_elsewhere(self):
        env = {"PATH": os.environ["PATH"], "HOME": str(self.tmp / "nohome"),
               "XDG_CONFIG_HOME": str(self.tmp / "empty-config"),
               "ENVKEEP_BUNDLE": "http://bundles.example.com/",
               "ENVKEEP_MACHINE_KEY": self.key.read_text().strip()}
        r = subprocess.run([sys.executable, ENVKEEP, "list"], env=env, text=True,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("https", r.stderr)


class Doctor(Case):
    def setUp(self):
        super().setUp()
        self.m = self.machine().init()
        self.m.set("app/KEY", "value-123456")

    def report(self):
        r = self.m.run("doctor", "--json")
        return r.returncode, json.loads(r.stdout)

    def test_a_fresh_install_is_usable_and_says_what_is_missing(self):
        code, d = self.report()
        self.assertEqual((code, d["ok"], d["problems"]), (0, True, []))
        warnings = " | ".join(d["warnings"])
        self.assertIn("no passphrase", warnings)
        self.assertIn("no offsite backup", warnings)
        self.assertIn("no recovery sheet", warnings)
        self.assertIn("vault decrypts (1 secrets)", d["passed"])

    def test_a_key_file_other_users_can_read_is_reported(self):
        (self.m.cfg_dir / "identity.txt").chmod(0o644)
        _, d = self.report()
        self.assertTrue(any("identity.txt is mode 644" in w for w in d["warnings"]), d)

    def test_a_missing_vault_is_a_problem_not_a_warning(self):
        (self.m.vault / "vault.age").unlink()
        code, d = self.report()
        self.assertEqual(code, 1)
        self.assertTrue(any("no vault.age" in p for p in d["problems"]), d)

    def test_a_backup_older_than_the_vault_and_a_failed_backup_are_reported(self):
        mod = load_envkeep_module()
        bucket = FakeBucket(mod.sigv4)
        self.addCleanup(bucket.stop)
        self.m.env["ENVKEEP_BACKUP_SECRET"] = FakeBucket.SECRET
        self.m.ok("backup", "setup", "--endpoint", bucket.endpoint, "--bucket",
                  FakeBucket.BUCKET, "--key-id", FakeBucket.KEY_ID)
        self.m.ok("backup")
        self.m.ok("backup", "verify")
        _, d = self.report()
        self.assertTrue(any(p.startswith("backed up to") for p in d["passed"]), d)
        self.assertTrue(any("test-restored" in p for p in d["passed"]), d)
        # the vault changes two hours after the newest snapshot
        state = self.m.cfg_dir / ".backup-state"
        st = json.loads(state.read_text())
        from datetime import datetime, timedelta
        st["last"] = (datetime.now().astimezone() - timedelta(hours=2)).isoformat(timespec="seconds")
        state.write_text(json.dumps(st))
        self.m.set("app/KEY", "value-changed-9")
        _, d = self.report()
        self.assertTrue(any("older than the vault" in w for w in d["warnings"]), d)
        bucket.stop()
        self.assertNotEqual(self.m.run("backup").returncode, 0)
        code, d = self.report()
        self.assertEqual(code, 1)
        self.assertTrue(any("last backup failed" in p for p in d["problems"]), d)

if __name__ == "__main__":
    unittest.main()
