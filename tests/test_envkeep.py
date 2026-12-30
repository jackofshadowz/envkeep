"""End-to-end tests for envkeep. Stdlib only:  python3 -m unittest discover tests

Every test runs the real `envkeep` script as a subprocess against a throwaway
config directory, vault and Keychain namespace, so nothing here can read or
change a real vault.
"""
import base64
import hashlib
import hmac
import json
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
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
            GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
        )
        self.servers = []

    def run(self, *args, stdin=None):
        return subprocess.run(
            [sys.executable, ENVKEEP, *args], env=self.env, text=True,
            input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
            capture_output=True, timeout=120)

    def ok(self, *args, stdin=None) -> str:
        r = self.run(*args, stdin=stdin)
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


if __name__ == "__main__":
    unittest.main()
