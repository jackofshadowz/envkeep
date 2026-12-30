# --------------------------------------------------------------------------- #
# Offsite backup (Cloudflare R2, or any S3-compatible bucket)
# --------------------------------------------------------------------------- #
#
# What leaves this Mac is only what is already encrypted:
#
#   vault.age       age ciphertext, readable only with a recipient's key
#   recipients.txt  public keys
#   identity.enc    your key, and only in its passphrase-encrypted form — an
#                   unprotected identity.txt is never uploaded, by any flag
#
# Both encrypted files are checked for an age header before upload, so a file
# that is not what it claims to be stops the backup instead of leaving it.
# Each run writes a new timestamped snapshot; nothing is overwritten.
#
# Two ways to reach the bucket:
#   s3        signed requests with an R2 access key; its secret lives in the
#             Keychain, never in config.json
#   wrangler  Cloudflare's own CLI, using the login it already has — no key
#             for envkeep to hold at all

BACKUP_KC_SERVICE = KEYCHAIN_SERVICE + "-backup"
_AGE_HEADERS = (b"age-encryption.org/v1", b"-----BEGIN AGE ENCRYPTED FILE-----")


def sigv4(method: str, host: str, path: str, query: str, headers: dict,
          payload_hash: str, key_id: str, secret: str, region: str,
          amz_date: str, service: str = "s3") -> str:
    """The AWS Signature Version 4 `Authorization` header for one request.

    `headers` are the headers to sign, lower-case names; `path` and `query`
    are already URI-encoded. Kept free of I/O so it can be checked against
    AWS's published example.
    """
    def h(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    names = sorted(headers)
    signed = ";".join(names)
    canonical = "\n".join([
        method, path, query,
        "".join(f"{n}:{' '.join(str(headers[n]).split())}\n" for n in names),
        signed, payload_hash])
    day = amz_date[:8]
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    key = h(h(h(h(("AWS4" + secret).encode(), day), region), service), "aws4_request")
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return (f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, "
            f"SignedHeaders={signed}, Signature={sig}")


def _backup_ready(b: dict) -> bool:
    if b.get("transport") == "wrangler":
        return bool(b.get("bucket"))
    return bool(b.get("endpoint") and b.get("bucket") and b.get("key_id"))


def backup_settings(cfg: dict) -> dict:
    b = cfg.get("backup") or {}
    if not _backup_ready(b):
        raise ValueError("offsite backup is not set up — run `envkeep backup setup`")
    return b


def find_wrangler() -> dict:
    """How to run wrangler from anywhere, including the Mac app's bare PATH:
    the absolute command, plus the folder `node` lives in."""
    exe = shutil.which("wrangler")
    if exe:
        return {"cmd": [exe], "path": os.path.dirname(exe)}
    npx = shutil.which("npx")
    if npx:
        probe = subprocess.run([npx, "--no-install", "wrangler", "--version"],
                               capture_output=True, text=True, cwd=tempfile.gettempdir())
        if probe.returncode == 0:
            return {"cmd": [npx, "--no-install", "wrangler"], "path": os.path.dirname(npx)}
    raise ValueError("wrangler was not found. Install it with `npm install -g wrangler` "
                     "and sign in with `wrangler login`.")


def _wrangler(b: dict, *args: str) -> subprocess.CompletedProcess:
    w = b.get("wrangler") or {}
    env = dict(os.environ)
    env["PATH"] = (w.get("path", "") + os.pathsep + env.get("PATH", "")).strip(os.pathsep)
    try:
        return subprocess.run([*w.get("cmd", ["wrangler"]), *args], capture_output=True,
                              text=True, env=env, cwd=tempfile.gettempdir(), timeout=180)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ValueError(f"could not run wrangler: {e}")


def _wrangler_why(r: subprocess.CompletedProcess) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", (r.stderr or "") + (r.stdout or ""))
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    hit = [ln for ln in lines if "ERROR" in ln or "error" in ln.lower()]
    return (hit or lines or ["no output"])[0][:240]


def _put(b: dict, secret, key: str, data: bytes):
    if b.get("transport") != "wrangler":
        _s3(b, secret, "PUT", key, body=data)
        return
    fd, tmp = tempfile.mkstemp(prefix="envkeep-up-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        r = _wrangler(b, "r2", "object", "put", f"{b['bucket']}/{key}",
                      "--file", tmp, "--remote")
        if r.returncode != 0:
            raise ValueError(f"wrangler could not upload {key}: {_wrangler_why(r)}")
    finally:
        os.unlink(tmp)


def _get(b: dict, secret, key: str, missing_ok: bool = False):
    if b.get("transport") != "wrangler":
        return _s3(b, secret, "GET", key)
    d = tempfile.mkdtemp(prefix="envkeep-down-")
    try:
        out = os.path.join(d, "object")
        r = _wrangler(b, "r2", "object", "get", f"{b['bucket']}/{key}",
                      "--file", out, "--remote")
        if r.returncode != 0 or not os.path.exists(out):
            why = _wrangler_why(r)
            if missing_ok and re.search(r"not exist|not found|NoSuchKey|10007", why, re.I):
                return None
            raise ValueError(f"wrangler could not download {key}: {why}")
        with open(out, "rb") as fh:
            return fh.read()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _delete(b: dict, secret, key: str):
    if b.get("transport") == "wrangler":
        _wrangler(b, "r2", "object", "delete", f"{b['bucket']}/{key}", "--remote")
    else:
        _s3(b, secret, "DELETE", key)


def publish_bundles(cfg: dict, b: dict, secret) -> int:
    """Put each machine's bundle in the bucket, under a name only that machine
    can work out, so a sandbox can fetch it. Only bundles that changed are
    sent, and those of removed machines are taken away. A bundle is ciphertext
    for one machine's key; this never fails the backup it rides on."""
    folder = machines_dir(cfg)
    try:
        index = json.loads((folder / "index.json").read_text())
    except (OSError, ValueError):
        index = {}
    state, sent = read_state(BUNDLE_STATE), 0
    base = b.get("prefix", "") + "machines/"
    for name, fid in index.items():
        f = folder / f"{name}.age"
        if not f.is_file() or not re.fullmatch(r"[0-9a-f]{40}", str(fid)):
            continue
        data = f.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if state.get(fid, {}).get("sha256") == digest or not data.startswith(BUNDLE_HEAD):
            continue
        try:
            _put(b, secret, f"{base}{fid}.age", data)
        except ValueError:
            continue
        state[fid] = {"sha256": digest, "when": now_iso()}
        sent += 1
    for fid in [k for k in state if k not in index.values()]:
        try:
            _delete(b, secret, f"{base}{fid}.age")
            del state[fid]
        except ValueError:
            pass
    write_state(BUNDLE_STATE, state)
    return sent


def backup_secret(b: dict):
    if b.get("transport") == "wrangler":
        return None                           # wrangler holds its own login
    secret = os.environ.get("ENVKEEP_BACKUP_SECRET") or kc_get(b["key_id"], BACKUP_KC_SERVICE)
    if not secret:
        raise ValueError("the bucket's secret access key is not in the Keychain — "
                         "run `envkeep backup setup` again")
    return secret


def _s3(b: dict, secret: str, method: str, key: str = "", query: dict | None = None,
        body: bytes = b"") -> bytes:
    """One signed request to the bucket. Raises ValueError with the server's
    own explanation on failure."""
    import urllib.error
    import urllib.request
    from urllib.parse import quote, urlparse
    from datetime import timezone
    u = urlparse(b["endpoint"].rstrip("/"))
    if u.scheme != "https" and u.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("the backup endpoint must be https")
    path = u.path + "/" + quote(b["bucket"], safe="-_.~")
    if key:
        path += "/" + quote(key, safe="/-_.~")
    qs = "&".join(f"{quote(k, safe='-_.~')}={quote(str(v), safe='-_.~')}"
                  for k, v in sorted((query or {}).items()))
    amz = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    digest = hashlib.sha256(body).hexdigest()
    signed = {"host": u.netloc, "x-amz-content-sha256": digest, "x-amz-date": amz}
    req = urllib.request.Request(
        f"{u.scheme}://{u.netloc}{path}" + (f"?{qs}" if qs else ""),
        data=body if method == "PUT" else None, method=method)
    req.add_header("x-amz-content-sha256", digest)
    req.add_header("x-amz-date", amz)
    req.add_header("Authorization", sigv4(method, u.netloc, path, qs, signed, digest,
                                          b["key_id"], secret, b.get("region", "auto"), amz))
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")
        e.close()
        code = re.search(r"<Code>([^<]+)</Code>", detail)
        msg = re.search(r"<Message>([^<]+)</Message>", detail)
        why = " — ".join(x.group(1) for x in (code, msg) if x) or detail[:200].strip()
        hint = ""
        if e.code in (401, 403):
            hint = " Check the access key, its secret, and that the token may read and write this bucket."
        elif e.code == 404 and not key:
            hint = " Check the bucket name and the account ID."
        raise ValueError(f"the bucket refused the request ({e.code}{': ' + why if why else ''}).{hint}")
    except (urllib.error.URLError, OSError) as e:
        raise ValueError(f"could not reach the bucket: {getattr(e, 'reason', e)}")


def _require_age(path: Path, what: str) -> bytes:
    data = path.read_bytes()
    if not data.startswith(_AGE_HEADERS):
        raise ValueError(f"{what} ({path}) is not an age-encrypted file — refusing to upload it")
    return data


def backup_configure(cfg: dict, *, account: str = "", bucket: str, key_id: str,
                     secret: str | None, prefix: str = "envkeep/", endpoint: str = "",
                     with_key: bool = False, wrangler: bool = False):
    """Save the bucket settings and prove they work before trusting them."""
    if wrangler:
        if not bucket.strip():
            raise ValueError("a bucket name is required")
        prefix = prefix.strip().strip("/")
        b = {"transport": "wrangler", "bucket": bucket.strip(),
             "prefix": (prefix + "/") if prefix else "", "with_key": bool(with_key),
             "wrangler": find_wrangler()}
        old = cfg.get("backup") or {}
        if old.get("bucket") == b["bucket"]:
            for keep in ("last", "last_id"):
                if keep in old:
                    b[keep] = old[keep]
        # prove a write and a read both work before saving anything
        probe = b["prefix"] + ".envkeep-check"
        _put(b, None, probe, b"envkeep backup check\n")
        if _get(b, None, probe) != b"envkeep backup check\n":
            raise ValueError("the bucket did not return what was just written to it")
        _wrangler(b, "r2", "object", "delete", f"{b['bucket']}/{probe}", "--remote")
        cfg["backup"] = b
        save_config(cfg)
        return b
    endpoint = endpoint or (f"https://{account.strip()}.r2.cloudflarestorage.com" if account else "")
    if not endpoint or not bucket.strip() or not key_id.strip():
        raise ValueError("an account ID, a bucket name and an access key ID are all required")
    prefix = prefix.strip().strip("/")
    b = {"endpoint": endpoint.rstrip("/"), "bucket": bucket.strip(), "key_id": key_id.strip(),
         "prefix": (prefix + "/") if prefix else "", "with_key": bool(with_key)}
    old = cfg.get("backup") or {}
    for keep in ("last", "last_id"):
        if keep in old:
            b[keep] = old[keep]
    secret = secret or os.environ.get("ENVKEEP_BACKUP_SECRET") or \
        (kc_get(b["key_id"], BACKUP_KC_SERVICE) if old.get("key_id") == b["key_id"] else None)
    if not secret:
        raise ValueError("the secret access key is required")
    _s3(b, secret, "GET", query={"list-type": "2", "max-keys": "1", "prefix": b["prefix"]})
    if not os.environ.get("ENVKEEP_BACKUP_SECRET"):
        kc_set(b["key_id"], secret, BACKUP_KC_SERVICE)
        if kc_get(b["key_id"], BACKUP_KC_SERVICE) != secret:
            raise ValueError("could not store the secret access key in the Keychain")
    cfg["backup"] = b
    save_config(cfg)
    return b


def backup_run(cfg: dict, with_key: bool | None = None, source: str = "cli") -> dict:
    """Upload one snapshot. -> {id, files, key, note}"""
    from datetime import timezone
    b = backup_settings(cfg)
    secret = backup_secret(b)
    vf = vault_file(cfg)
    if not vf.exists():
        raise ValueError(f"there is no vault to back up at {vf}")
    files = {"vault.age": _require_age(vf, "the vault")}
    rf = recipients_file(cfg)
    if rf.exists():
        files["recipients.txt"] = rf.read_bytes()

    asked = with_key is True
    want_key = b.get("with_key", False) if with_key is None else with_key
    note = ""
    if want_key:
        problem = None
        if not key_protected(cfg) or not ENC_IDENTITY.exists():
            problem = ("your key has no passphrase, and an unprotected key is never "
                       "uploaded. Set one with `envkeep protect-key`")
        elif _is_legacy_enc(ENC_IDENTITY):
            problem = ("your key file still uses the old openssl format. Unlock once "
                       "(`envkeep unlock`) to upgrade it")
        if problem and asked:
            raise ValueError(problem + ", then back up again.")
        if problem:
            note = "The key was left out: " + problem + "."
        else:
            files["identity.enc"] = _require_age(ENC_IDENTITY, "the encrypted key")

    now = datetime.now(timezone.utc)
    snap = now.strftime("%Y%m%dT%H%M%SZ")
    manifest = {"envkeep": __version__, "created": now.isoformat(timespec="seconds"),
                "includes_key": "identity.enc" in files,
                "files": {n: {"bytes": len(d), "sha256": hashlib.sha256(d).hexdigest()}
                          for n, d in files.items()}}
    base = f"{b.get('prefix', '')}{snap}/"
    for name, data in files.items():
        _put(b, secret, base + name, data)
    # written last: a snapshot with a manifest is a snapshot that finished
    _put(b, secret, base + "manifest.json", json.dumps(manifest, indent=2).encode())
    if b.get("transport") == "wrangler":
        # wrangler cannot list a bucket, so the snapshots are indexed in it
        index = _backup_index(b)
        _put(b, None, b.get("prefix", "") + "index.json",
             json.dumps(sorted(set(index + [snap])), indent=2).encode())
    pruned = backup_prune(b, secret, snap)
    bundles = publish_bundles(cfg, b, secret)
    write_state(BACKUP_STATE, {"ok": True, "last": manifest["created"], "last_id": snap,
                               "key": manifest["includes_key"]})
    log_access(cfg, "backup", snap + (f" (removed {pruned} old)" if pruned else "")
               + (f" ({bundles} machine bundle(s) sent)" if bundles else ""), source)
    return {"id": snap, "files": sorted(files), "key": manifest["includes_key"], "note": note}


def _backup_index(b: dict) -> list:
    raw = _get(b, None, b.get("prefix", "") + "index.json", missing_ok=True)
    if raw is None:
        return []
    try:
        return [s for s in json.loads(raw) if isinstance(s, str)]
    except json.JSONDecodeError:
        raise ValueError("the snapshot index in the bucket is damaged")


SNAPSHOT_FILES = ("vault.age", "recipients.txt", "identity.enc", "manifest.json")


def backup_prune(b: dict, secret, newest: str) -> int:
    """Delete the oldest snapshots beyond `keep`. Best effort: a failure to
    tidy up never fails the backup that just succeeded."""
    keep = max(1, int(b.get("keep", 30)))
    try:
        snaps = sorted(set(_backup_snapshots(b, secret) + [newest]))
        gone = snaps[:-keep]
        for snap in gone:
            base = f"{b.get('prefix', '')}{snap}/"
            for name in SNAPSHOT_FILES:
                try:                      # a file that is not there is fine
                    _delete(b, secret, base + name)
                except ValueError:
                    pass
        if gone and b.get("transport") == "wrangler":
            _put(b, None, b.get("prefix", "") + "index.json",
                 json.dumps(snaps[-keep:], indent=2).encode())
        return len(gone)
    except ValueError:
        return 0


def backup_list(cfg: dict) -> list:
    """Snapshot ids in the bucket, oldest first."""
    b = backup_settings(cfg)
    return _backup_snapshots(b, backup_secret(b))


def _backup_snapshots(b: dict, secret) -> list:
    import xml.etree.ElementTree as ET
    if b.get("transport") == "wrangler":
        return sorted(_backup_index(b))
    prefix, out, token = b.get("prefix", ""), [], None
    while True:
        q = {"list-type": "2", "delimiter": "/", "prefix": prefix}
        if token:
            q["continuation-token"] = token
        root = ET.fromstring(_s3(b, secret, "GET", query=q))
        text = {}
        for el in root.iter():
            tag = el.tag.rsplit("}", 1)[-1]
            if tag == "Prefix" and el.text and el.text != prefix:
                out.append(el.text[len(prefix):].strip("/"))
            elif tag in ("IsTruncated", "NextContinuationToken"):
                text[tag] = el.text or ""
        if text.get("IsTruncated") != "true" or not text.get("NextContinuationToken"):
            break
        token = text["NextContinuationToken"]
    return sorted(set(out))


def backup_restore(cfg: dict, dest: Path, snapshot: str | None = None) -> dict:
    """Download a snapshot into an empty folder and verify every file. It never
    writes over the live vault — putting the files in place is a deliberate,
    separate step."""
    b = backup_settings(cfg)
    secret = backup_secret(b)
    if not snapshot:
        snaps = backup_list(cfg)
        if not snaps:
            raise ValueError("there are no snapshots in the bucket yet")
        snapshot = snaps[-1]
    if dest.exists() and any(dest.iterdir()):
        raise ValueError(f"{dest} is not empty — restore into a new folder")
    base = f"{b.get('prefix', '')}{snapshot}/"
    try:
        manifest = json.loads(_get(b, secret, base + "manifest.json"))
    except json.JSONDecodeError:
        raise ValueError(f"snapshot {snapshot} has a damaged manifest")
    dest.mkdir(parents=True, exist_ok=True)
    dest.chmod(0o700)
    for name, info_ in manifest.get("files", {}).items():
        if "/" in name or name.startswith("."):
            raise ValueError(f"snapshot {snapshot} lists an unexpected file name")
        data = _get(b, secret, base + name)
        if hashlib.sha256(data).hexdigest() != info_.get("sha256"):
            raise ValueError(f"{name} in snapshot {snapshot} does not match its checksum — "
                             f"nothing was kept from it")
        out = dest / name
        out.write_bytes(data)
        out.chmod(0o600)
    return {"id": snapshot, "files": sorted(manifest.get("files", {})),
            "key": bool(manifest.get("includes_key")), "created": manifest.get("created", "")}


VERIFY_EVERY_DAYS = 7


def backup_verify(cfg: dict, snapshot: str | None = None) -> dict:
    """Prove a snapshot can actually be restored: download it, check every
    checksum, and open the vault in it with the key on this Mac. The decrypted
    copy stays in memory and is thrown away."""
    need("age")
    tmp = Path(tempfile.mkdtemp(prefix="envkeep-verify-"))
    try:
        dest = tmp / "snapshot"
        r = backup_restore(cfg, dest, snapshot)
        out = subprocess.run(["age", "-d", "-i", str(active_identity(cfg)),
                              str(dest / "vault.age")], capture_output=True)
        if out.returncode != 0:
            raise ValueError(f"snapshot {r['id']} downloaded intact, but the key on this "
                             f"Mac does not open it ({out.stderr.decode().strip()})")
        try:
            count = len(json.loads(out.stdout.decode())["secrets"])
        except (ValueError, KeyError, TypeError):
            raise ValueError(f"snapshot {r['id']} decrypted, but it is not a vault")
        current = vault_file(cfg).exists() and \
            (dest / "vault.age").read_bytes() == vault_file(cfg).read_bytes()
        key_same = None
        if r["key"]:
            key_same = ENC_IDENTITY.exists() and \
                (dest / "identity.enc").read_bytes() == ENC_IDENTITY.read_bytes()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    st = read_state(BACKUP_STATE)
    st.update(verified=now_iso(), verified_id=r["id"])
    write_state(BACKUP_STATE, st)
    log_access(cfg, "backup-verify", r["id"])
    return {"id": r["id"], "secrets": count, "current": bool(current),
            "key": r["key"], "key_same": key_same}


def backup_status(cfg: dict) -> dict:
    b = cfg.get("backup") or {}
    st = read_state(BACKUP_STATE)
    return {"configured": _backup_ready(b), "transport": b.get("transport", "s3"),
            "endpoint": b.get("endpoint", ""), "bucket": b.get("bucket", ""),
            "key_id": b.get("key_id", ""), "prefix": b.get("prefix", ""),
            "with_key": bool(b.get("with_key")), "auto": bool(b.get("auto", True)),
            "keep": int(b.get("keep", 30)),
            "last": st.get("last") or b.get("last", ""),
            "last_id": st.get("last_id") or b.get("last_id", ""),
            "error": "" if st.get("ok", True) else st.get("error", ""),
            "error_at": "" if st.get("ok", True) else st.get("when", ""),
            "verified": st.get("verified", ""), "verified_id": st.get("verified_id", ""),
            "key_protected": key_protected(cfg)}


def backup_auto(cfg: dict):
    """The background run started after a change. Only one runs at a time; if
    the vault changed again while it was uploading, it goes round once more so
    the newest state is what ends up in the bucket."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    fh = open(BACKUP_LOCK, "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return                            # another run is on it
    try:
        for _ in range(3):
            before = vault_digest(cfg)
            try:
                backup_run(cfg, source="auto")
            except (ValueError, Die) as e:
                prev = read_state(BACKUP_STATE)
                write_state(BACKUP_STATE, {
                    "ok": False, "when": now_iso(), "last": prev.get("last", ""),
                    "last_id": prev.get("last_id", ""),
                    "error": str(getattr(e, "msg", e))[:400]})
                return
            if vault_digest(cfg) == before:
                break
        # every so often, prove the newest snapshot really restores
        try:
            last = datetime.fromisoformat(read_state(BACKUP_STATE).get("verified", ""))
            stale = (datetime.now().astimezone() - last).days >= VERIFY_EVERY_DAYS
        except ValueError:
            stale = True
        if stale:
            try:
                backup_verify(cfg)
            except Locked:
                pass
            except (ValueError, Die) as e:
                st = read_state(BACKUP_STATE)
                st.update(ok=False, when=now_iso(),
                          error="the backup check failed: " + str(getattr(e, "msg", e))[:300])
                write_state(BACKUP_STATE, st)
    finally:
        fh.close()


def _backup_cli(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except ValueError as e:
        die(str(e))


def cmd_backup(args):
    """Upload an encrypted snapshot of the vault to the configured bucket."""
    cfg = require_config()
    if args.auto:
        backup_auto(cfg)
        return
    with_key = True if args.with_key else (False if args.no_key else None)
    try:
        r = backup_run(cfg, with_key)
    except ValueError as e:
        prev = read_state(BACKUP_STATE)
        write_state(BACKUP_STATE, {"ok": False, "when": now_iso(), "error": str(e)[:400],
                                   "last": prev.get("last", ""),
                                   "last_id": prev.get("last_id", "")})
        die(str(e))
    print(f"✓ Backed up snapshot {r['id']}  ({', '.join(r['files'])})")
    if r["note"]:
        info("  " + r["note"])
    if not r["key"]:
        info("  The key is not in this snapshot. Without your key (or a teammate's), "
             "a restored vault cannot be opened — keep a copy of the key somewhere safe.")


def cmd_backup_verify(args):
    cfg = require_config()
    r = _backup_cli(backup_verify, cfg, args.snapshot)
    print(f"✓ Snapshot {r['id']} restores: every checksum matched and your key opens it "
          f"({r['secrets']} secrets).")
    print("  It is identical to the vault on this Mac." if r["current"] else
          "  The vault on this Mac has changed since it was taken.")
    if r["key"]:
        print("  The key in it is the same encrypted key file as on this Mac."
              if r["key_same"] else
              "  The key in it differs from the key file on this Mac (older passphrase or key).")
    else:
        info("  It holds no key. Restoring it somewhere else needs your key from another copy.")


def cmd_backup_config(args):
    """envkeep backup auto on|off · envkeep backup keep N"""
    cfg = require_config()
    b = _backup_cli(backup_settings, cfg)
    if args.backup_cmd == "auto":
        b["auto"] = args.value == "on"
        print(f"✓ Backing up after every change is {'on' if b['auto'] else 'off'}.")
    else:
        b["keep"] = max(1, args.count)
        print(f"✓ Keeping the newest {b['keep']} snapshots.")
    cfg["backup"] = b
    save_config(cfg)


def cmd_backup_setup(args):
    cfg = require_config()
    if args.wrangler:
        b = _backup_cli(backup_configure, cfg, bucket=args.bucket, key_id="", secret=None,
                        prefix=args.prefix, with_key=args.with_key, wrangler=True)
        print(f"✓ Backup is set up: bucket {b['bucket']}, through wrangler's own login.")
        print("  envkeep holds no Cloudflare key. Run `envkeep backup` to take the first snapshot.")
        return
    if not args.key_id:
        die("give --key-id (an R2 access key ID), or use --wrangler to go through "
            "wrangler's login instead.")
    piped = None
    if not sys.stdin.isatty():
        piped = sys.stdin.read()
    secret = None
    if piped or not os.environ.get("ENVKEEP_BACKUP_SECRET"):
        secret = read_secret_value(
            "backup setup", "the bucket's secret access key",
            "printf '%s' \"$R2_SECRET\" | envkeep backup setup --account … --bucket … --key-id …",
            None, piped)
    b = _backup_cli(backup_configure, cfg, account=args.account or "", bucket=args.bucket,
                    key_id=args.key_id, secret=secret, prefix=args.prefix,
                    endpoint=args.endpoint or "", with_key=args.with_key)
    print(f"✓ Backup is set up: bucket {b['bucket']} at {b['endpoint']}")
    print("  The secret access key is in your Keychain, not in config.json.")
    print("  Run `envkeep backup` to take the first snapshot.")


def cmd_backup_list(args):
    cfg = require_config()
    snaps = _backup_cli(backup_list, cfg)
    if not snaps:
        info("(no snapshots yet — run `envkeep backup`)")
    for s in snaps:
        print(s)


def cmd_backup_restore(args):
    cfg = require_config()
    dest = Path(args.to).expanduser()
    r = _backup_cli(backup_restore, cfg, dest, args.snapshot)
    print(f"✓ Restored snapshot {r['id']} into {dest}  ({', '.join(r['files'])})")
    print("  Every file matched its checksum. Nothing in your live vault was changed.")
    print(f"  To use it: copy vault.age and recipients.txt into {vault_dir(cfg)}")
    if r["key"]:
        print(f"  and identity.enc into {CONFIG_DIR}, then run `envkeep unlock`.")


def cmd_backup_status(args):
    cfg = require_config()
    s = backup_status(cfg)
    if not s["configured"]:
        print("Offsite backup is not set up. Run `envkeep backup setup --help`.")
        return
    print(f"bucket    {s['bucket']}")
    print(f"through   {'wrangler' if s['transport'] == 'wrangler' else s['endpoint']}")
    print(f"prefix    {s['prefix'] or '(none)'}")
    print(f"key       {'included, passphrase-encrypted' if s['with_key'] and s['key_protected'] else 'not included'}")
    print(f"auto      {'after every change' if s['auto'] else 'off — run `envkeep backup` yourself'}")
    print(f"keeps     the newest {s['keep']} snapshots")
    print(f"last      {s['last'] or 'never'}")
    print(f"checked   {s['verified'] or 'never — run `envkeep backup verify`'}")
    if s["error"]:
        print(f"problem   {s['error']}  ({s['error_at']})")


