# --------------------------------------------------------------------------- #
# The app's local server
# --------------------------------------------------------------------------- #

REENTER_HTML = """<!doctype html><meta charset="utf-8"><title>Envkeep</title>
<p style="font:14px -apple-system,system-ui,sans-serif;margin:48px">Open Envkeep from
the app, or use the link that <code>envkeep gui</code> printed. It carries the session token.</p>
<script nonce="__NONCE__">try{var t=sessionStorage.getItem('envkeep-token');
if(t&&!/[?&]token=/.test(location.search))location.replace('/?token='+encodeURIComponent(t)+location.hash);
}catch(e){}</script>"""

TOTP_KC_SERVICE = KEYCHAIN_SERVICE + "-totp"


def totp_secret(cfg: dict) -> str:
    """The 2FA secret. On a Mac it lives in the Keychain and config.json only
    records that 2FA is on, so a copy of the config file gives nothing away."""
    v = cfg.get("totp")
    if v is True:
        return kc_get("secret", TOTP_KC_SERVICE) or ""
    return v or ""


def totp_store(cfg: dict, secret: str):
    if HAVE_KEYCHAIN:
        kc_set("secret", secret, TOTP_KC_SERVICE)
        if kc_get("secret", TOTP_KC_SERVICE) == secret:
            cfg["totp"] = True
            return
    cfg["totp"] = secret


def cmd_gui(args):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlparse

    cfg = require_config()
    token = _stdlib_secrets.token_urlsafe(24)
    host, port = "127.0.0.1", args.port
    bound = {"port": port}          # --port 0 picks a real one; filled in below
    # session state for the 2FA unlock gate (per server process)
    state = {"totp_unlocked_until": 0.0, "pending_totp": None}

    def refresh_cfg():
        """Pick up settings changed by the CLI since this server started, so a
        later save from the app cannot write an older copy back over them."""
        try:
            disk = load_config()
        except (OSError, ValueError):
            return
        if disk:
            cfg.update(disk)
            for k in set(cfg) - set(disk):
                cfg.pop(k, None)
    if isinstance(cfg.get("totp"), str) and HAVE_KEYCHAIN:
        totp_store(cfg, cfg["totp"])      # move an older plain-text secret out
        save_config(cfg)

    def totp_locked() -> bool:
        return bool(cfg.get("totp")) and time.time() > state["totp_unlocked_until"]

    def authed(handler) -> bool:
        supplied = handler.headers.get("X-Auth") or ""
        if not supplied:
            q = parse_qs(urlparse(handler.path).query)
            supplied = (q.get("token") or [""])[0]
        return _stdlib_secrets.compare_digest(supplied, token)

    def host_ok(handler) -> bool:
        """Reject a Host we did not bind.

        The browser decides same-origin from the name in the URL, not the IP it
        resolved to. A site can point its own hostname at 127.0.0.1, so without
        this check its JavaScript could talk to this server as a same-origin
        peer and read the responses — the whole vault, from any page the user
        happens to have open. Only names we actually serve are accepted.
        """
        p = bound["port"]
        h = (handler.headers.get("Host") or "").strip()
        return h in {f"127.0.0.1:{p}", f"localhost:{p}", f"[::1]:{p}"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence
            pass

        def _send(self, code, body, ctype="application/json", csp=None):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if csp:
                self.send_header("Content-Security-Policy", csp)
            self.send_header("Content-Length", str(len(data)))
            # never let a secret-bearing response sit in a cache or be framed
            self.send_header("Cache-Control", "no-store, max-age=0")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if not host_ok(self):
                self._send(421, json.dumps({"error": "bad host"}))
                return
            path = self.path.split("?", 1)[0]
            # The page carries the token, so it is itself privileged: handing it
            # to any local process that asks would give away every secret.
            if path == "/":
                if not authed(self):
                    # No token: nothing privileged is sent. A tab that was let
                    # in earlier still holds the token in its session storage
                    # and uses it to come back (this is what Reload does).
                    nonce = _stdlib_secrets.token_urlsafe(16)
                    self._send(403, REENTER_HTML.replace("__NONCE__", nonce), "text/html",
                               csp=f"default-src 'none'; script-src 'nonce-{nonce}'; "
                                   "style-src 'unsafe-inline'; frame-ancestors 'none'")
                    return
                # Only this page's own script may run, and it may only talk to
                # this server: nothing injected into the page can execute or
                # send a value anywhere else.
                nonce = _stdlib_secrets.token_urlsafe(16)
                self._send(200, INDEX_HTML.replace("__TOKEN__", token)
                           .replace("__NONCE__", nonce), "text/html",
                           csp=("default-src 'none'; "
                                f"script-src 'nonce-{nonce}'; "
                                "style-src 'unsafe-inline'; connect-src 'self'; "
                                "img-src 'self' data:; base-uri 'none'; "
                                "form-action 'none'; frame-ancestors 'none'"))
                return
            if not authed(self):
                self._send(403, json.dumps({"error": "forbidden"}))
                return
            refresh_cfg()
            if path == "/api/status":
                self._send(200, json.dumps({
                    "version": __version__,
                    "key_protected": key_protected(cfg),
                    "key_locked": key_protected(cfg) and not (
                        session_valid() or try_auto_unlock(cfg)),
                    "totp": bool(cfg.get("totp"))}))
                return
            try:
                if path == "/api/list":
                    data = decrypt_vault(cfg)
                    self._send(200, json.dumps(
                        {"secrets": sorted(data["secrets"]),
                         "tags": {n: secret_tags(v) for n, v in data["secrets"].items()},
                         # field names and notes — never a value
                         "meta": {n: {"fields": sorted(secret_fields(v)),
                                      "notes": secret_notes(v),
                                      "value": bool(secret_value(v)),
                                      "history": len(secret_history(v)),
                                      "changed": secret_changed(v),
                                      "rotate_days": secret_rotate_days(v),
                                      "due": rotation_due(v)}
                                  for n, v in data["secrets"].items()},
                         # removed secrets that can still be restored (names only)
                         "trash": sorted(
                             ({"name": n, "deleted": i.get("deleted", "")}
                              for n, i in (data.get("trash") or {}).items()),
                             key=lambda x: x["deleted"], reverse=True),
                         "trash_days": TRASH_DAYS,
                         "sync": read_state(SYNC_STATE),
                         "backup": backup_status(cfg),
                         "machines": [{"name": n, "projects": m.get("projects", []),
                                       "added": m.get("added", "")}
                                      for n, m in sorted((data.get("machines") or {}).items())],
                         "git": is_git_repo(cfg),
                         "cache": cfg.get("cache", "none"),
                         "members": read_recipients(cfg),
                         "touchid": cfg.get("touchid", False),
                         "totp": bool(cfg.get("totp")),
                         "key_protected": key_protected(cfg),
                         "locked": totp_locked(),
                         "unlock_minutes": cfg.get("unlock_minutes", 15)}))
                    return
                if path == "/api/reveal":
                    if totp_locked():
                        self._send(401, json.dumps({"error": "locked", "totp": True}))
                        return
                    q = parse_qs(urlparse(self.path).query)
                    name = q.get("name", [""])[0]
                    data = decrypt_vault(cfg)
                    if name not in data["secrets"]:
                        self._send(404, json.dumps({"error": f'no secret named "{name}"'}))
                        return
                    entry = data["secrets"][name]
                    log_access(cfg, "reveal", name, "gui")
                    self._send(200, json.dumps(
                        {"name": name,
                         "value": secret_value(entry),
                         "shape": value_shape(secret_value(entry)),
                         "history": [{"value": h["value"], "until": h.get("until", ""),
                                      "shape": value_shape(h["value"])}
                                     for h in secret_history(entry)],
                         "notes": secret_notes(entry),
                         "fields": secret_fields(entry),
                         "tags": secret_tags(entry)}))
                    return
                if path == "/api/backup":
                    self._send(200, json.dumps(backup_status(cfg)))
                    return
                if path == "/api/log":
                    q = parse_qs(urlparse(self.path).query)
                    try:
                        tail = max(1, min(2000, int(q.get("tail", ["300"])[0])))
                    except ValueError:
                        tail = 300
                    self._send(200, json.dumps({"enabled": cfg.get("log", True),
                                                "entries": read_log(tail)}))
                    return
                if path == "/api/settings":
                    try:
                        pub = age_pubkey()
                    except Exception:
                        pub = ""
                    self._send(200, json.dumps({
                        "cache": cfg.get("cache", "none"),
                        "autolock": cfg.get("autolock", 15),
                        "log": cfg.get("log", True),
                        "touchid": cfg.get("touchid", False),
                        "totp_enabled": bool(cfg.get("totp")),
                        "unlock_minutes": cfg.get("unlock_minutes", 15),
                        "key_protected": key_protected(cfg),
                        "auto_unlock": auto_unlock_on(cfg),
                        "keychain": HAVE_KEYCHAIN,
                        "pubkey": pub,
                        "identity": str(IDENTITY_FILE),
                        "vault_dir": cfg.get("vault_dir", ""),
                        "access_log": str(ACCESS_LOG),
                        "version": __version__,
                        "members": read_members(cfg),
                    }))
                    return
                self._send(404, json.dumps({"error": "not found"}))
            except Locked:
                self._send(401, json.dumps({"error": "key_locked"}))
            except Die as e:
                self._send(400, json.dumps({"error": e.msg}))

        def do_POST(self):
            if not host_ok(self):
                self._send(421, json.dumps({"error": "bad host"}))
                return
            # every POST mutates something — serialise against the CLI
            try:
                with vault_lock(cfg):
                    self._post()
            except Busy as e:
                self._send(409, json.dumps({"error": str(e)}))

        def _post(self):
            refresh_cfg()
            if not authed(self):
                self._send(403, json.dumps({"error": "forbidden"}))
                return
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length) or "{}")
            path = self.path.split("?", 1)[0]
            try:
                if path == "/api/set":
                    name = (payload.get("name") or "").strip().strip("/")
                    value = payload.get("value")
                    if not name:
                        raise ValueError("a name is required")
                    git_sync_pull(cfg)
                    data = decrypt_vault(cfg)
                    existed = name in data["secrets"]
                    if not existed:
                        twin = match_name(data["secrets"], name)
                        if twin:
                            raise ValueError(f'"{twin}" already exists')
                    # no value sent = keep the stored one (editing tags, notes
                    # or fields shouldn't need the secret itself revealed)
                    if value is None and existed:
                        value = secret_value(data["secrets"][name])
                    value = value or ""
                    entry = set_primary_value(data["secrets"].get(name, ""), value)
                    # the GUI explicitly manages metadata; apply it when sent
                    notes, fields = payload.get("notes"), payload.get("fields")
                    tags = payload.get("tags")
                    if notes is not None or fields is not None or tags is not None:
                        entry = with_meta(entry, notes=notes, fields=fields, tags=tags)
                    if payload.get("rotate_days") is not None:
                        entry = with_rotation(entry, max(0, int(payload["rotate_days"])))
                    # a value is optional — a login is fields, a runbook is a
                    # note — but an entry has to hold something
                    if not (secret_value(entry) or secret_fields(entry)
                            or secret_notes(entry)):
                        raise ValueError("add a value, a field or a note")
                    data["secrets"][name] = entry
                    was_fresh = cache_fresh(cfg)
                    encrypt_vault(cfg, data)
                    if cache_enabled(cfg) and was_fresh:
                        kc_set(name, value)
                        cache_index_add(name)
                        cache_stamp_write(cfg)
                    git_commit_push(cfg, f"set {name} (gui)")
                    log_access(cfg, "update" if existed else "add", name, "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/backup/setup":
                    backup_configure(
                        cfg, account=payload.get("account") or "",
                        bucket=payload.get("bucket") or "",
                        key_id=payload.get("key_id") or "",
                        secret=payload.get("secret") or None,
                        with_key=bool(payload.get("with_key")))
                    self._send(200, json.dumps(backup_status(cfg)))
                    return
                if path == "/api/backup/verify":
                    r = backup_verify(cfg)
                    self._send(200, json.dumps({**r, **backup_status(cfg)}))
                    return
                if path == "/api/machine-remove":
                    git_sync_pull(cfg)
                    data = decrypt_vault(cfg)
                    name = payload.get("name") or ""
                    if name not in (data.get("machines") or {}):
                        raise ValueError(f"no machine named '{name}'")
                    data["machines"].pop(name)
                    if not data["machines"]:
                        data.pop("machines")
                    encrypt_vault(cfg, data)
                    git_commit_push(cfg, f"remove machine {name} (gui)")
                    log_access(cfg, "machine-remove", name, "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/backup/run":
                    r = backup_run(cfg, source="gui")
                    self._send(200, json.dumps({**r, **backup_status(cfg)}))
                    return
                if path == "/api/rename":
                    old = payload.get("from") or ""
                    git_sync_pull(cfg)
                    data = decrypt_vault(cfg)
                    if old not in data["secrets"]:
                        raise ValueError(f'no secret named "{old}"')
                    new = rename_secret(cfg, data, old, payload.get("to") or "", "gui")
                    self._send(200, json.dumps({"ok": True, "name": new}))
                    return
                if path == "/api/delete":
                    name = payload["name"]
                    git_sync_pull(cfg)
                    data = decrypt_vault(cfg)
                    if name not in data["secrets"]:
                        raise ValueError(f'no secret named "{name}"')
                    trash_put(data, name)             # restorable for TRASH_DAYS
                    was_fresh = cache_fresh(cfg)
                    encrypt_vault(cfg, data)
                    kc_delete(name)
                    cache_index_drop(name)
                    if cache_enabled(cfg) and was_fresh:
                        cache_stamp_write(cfg)
                    git_commit_push(cfg, f"delete {name} (gui)")
                    log_access(cfg, "remove", name, "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/undelete":
                    git_sync_pull(cfg)
                    data = decrypt_vault(cfg)
                    name = trash_restore(data, payload.get("name") or "")
                    encrypt_vault(cfg, data)
                    git_commit_push(cfg, f"restore {name} (gui)")
                    log_access(cfg, "restore", name, "gui")
                    self._send(200, json.dumps({"ok": True, "name": name}))
                    return
                if path == "/api/purge":
                    git_sync_pull(cfg)
                    data = decrypt_vault(cfg)
                    name = payload.get("name") or ""
                    if name not in (data.get("trash") or {}):
                        raise ValueError(f'"{name}" is not waiting to be restored')
                    data["trash"].pop(name)
                    trash_purge(data)
                    encrypt_vault(cfg, data)
                    git_commit_push(cfg, f"purge {name} (gui)")
                    log_access(cfg, "purge", name, "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/lock":
                    n = sum(1 for nm in cache_index_read() if kc_delete(nm))
                    try:
                        data = decrypt_vault(cfg)
                        n += sum(1 for nm in data["secrets"]
                                 if nm not in cache_index_read() and kc_delete(nm))
                    except Locked:
                        pass
                    cache_stamp_clear()
                    manual_lock(cfg)                     # re-lock; holds auto-unlock off
                    state["totp_unlocked_until"] = 0.0    # re-require a 2FA code
                    log_access(cfg, "lock", f"{n} cached", "gui")
                    self._send(200, json.dumps({
                        "ok": True, "count": n,
                        # whether anything now stands in front of a reveal
                        "gated": bool(key_protected(cfg) or cfg.get("totp")
                                      or cfg.get("touchid"))}))
                    return
                if path == "/api/config":
                    key, value = payload.get("key"), payload.get("value")
                    if key == "cache":
                        if value not in ("keychain", "none"):
                            raise ValueError("cache must be keychain or none")
                        cfg["cache"] = value
                        if value == "none":
                            data = decrypt_vault(cfg)
                            for nm in data["secrets"]:
                                kc_delete(nm)
                    elif key == "autolock":
                        cfg["autolock"] = max(0, int(value))
                    elif key == "log":
                        cfg["log"] = bool(value)
                    elif key == "touchid":
                        cfg["touchid"] = bool(value)
                    elif key == "unlock_minutes":
                        cfg["unlock_minutes"] = max(1, int(value))
                    else:
                        raise ValueError("unknown setting")
                    save_config(cfg)
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/totp/setup":
                    secret = totp_gen_secret()
                    state["pending_totp"] = secret
                    import getpass as _gp
                    self._send(200, json.dumps({
                        "secret": secret,
                        "uri": totp_uri(secret, _gp.getuser())}))
                    return
                if path == "/api/totp/enable":
                    pend = state.get("pending_totp")
                    if not pend:
                        raise ValueError("run setup first")
                    if not totp_verify(pend, payload.get("code")):
                        raise ValueError("incorrect code — try again")
                    totp_store(cfg, pend)
                    state["pending_totp"] = None
                    state["totp_unlocked_until"] = time.time() + cfg.get("unlock_minutes", 15) * 60
                    save_config(cfg)
                    log_access(cfg, "2fa-enable", "", "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/totp/disable":
                    if not cfg.get("totp"):
                        raise ValueError("2FA is not enabled")
                    if not totp_verify(totp_secret(cfg), payload.get("code")):
                        raise ValueError("incorrect code")
                    cfg.pop("totp", None)
                    kc_delete("secret", TOTP_KC_SERVICE)
                    save_config(cfg)
                    log_access(cfg, "2fa-disable", "", "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/totp/unlock":
                    if not cfg.get("totp"):
                        self._send(200, json.dumps({"ok": True}))
                        return
                    if not totp_verify(totp_secret(cfg), payload.get("code")):
                        raise ValueError("incorrect code")
                    mins = cfg.get("unlock_minutes", 15)
                    state["totp_unlocked_until"] = time.time() + mins * 60
                    log_access(cfg, "unlock", f"{mins}m", "gui")
                    self._send(200, json.dumps({"ok": True, "minutes": mins}))
                    return
                if path == "/api/add-member":
                    alias = (payload.get("alias") or "").strip()
                    pubkey = (payload.get("pubkey") or "").strip()
                    if not pubkey.startswith("age1"):
                        raise ValueError("not a valid age public key (age1…)")
                    if pubkey in read_recipients(cfg):
                        raise ValueError("already a member")
                    git_sync_pull(cfg)
                    with recipients_file(cfg).open("a") as f:
                        f.write(f"{alias or 'member'} = {pubkey}\n")
                    encrypt_vault(cfg, decrypt_vault(cfg))   # re-encrypt for new member
                    git_commit_push(cfg, f"add member {alias or pubkey[:12]} (gui)")
                    log_access(cfg, "add-member", alias or pubkey[:12], "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/remove-member":
                    who = (payload.get("who") or "").strip()
                    git_sync_pull(cfg)
                    data = decrypt_vault(cfg)
                    rf = recipients_file(cfg)
                    kept, removed = [], []
                    for line in (rf.read_text().splitlines() if rf.exists() else []):
                        s = line.strip()
                        if not s or s.startswith("#"):
                            kept.append(line); continue
                        alias = s.split("=")[0].strip() if "=" in s else ""
                        key = s.split("=")[-1].strip()
                        (removed if who in (alias, key) else kept).append(
                            key if who in (alias, key) else line)
                    if not removed:
                        raise ValueError("no such member")
                    if age_pubkey() in removed:
                        raise ValueError("can't remove your own key")
                    rf.write_text("\n".join(kept) + ("\n" if kept else ""))
                    encrypt_vault(cfg, data)
                    git_commit_push(cfg, f"remove member {who} (gui)")
                    log_access(cfg, "remove-member", who, "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/sync":
                    git_sync_pull(cfg)
                    data = decrypt_vault(cfg)
                    if cache_enabled(cfg):
                        for n, v in data["secrets"].items():
                            kc_set(n, secret_value(v))
                    self._send(200, json.dumps(
                        {"ok": True, "count": len(data["secrets"])}))
                    return
                if path == "/api/unlock-key":
                    if not key_protected(cfg):
                        self._send(200, json.dumps({"ok": True}))
                        return
                    if not start_session(cfg, payload.get("passphrase", "")):
                        raise ValueError("wrong passphrase")
                    MANUAL_LOCK.unlink(missing_ok=True)
                    log_access(cfg, "unlock", "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/auto-unlock":
                    set_auto_unlock(cfg, bool(payload.get("on")),
                                    payload.get("passphrase", ""))
                    log_access(cfg, "auto-unlock", "on" if payload.get("on") else "off", "gui")
                    self._send(200, json.dumps({"ok": True, "auto_unlock": auto_unlock_on(cfg)}))
                    return
                if path == "/api/backup/config":
                    b = dict(backup_settings(cfg))
                    if "auto" in payload:
                        b["auto"] = bool(payload["auto"])
                    if "keep" in payload:
                        b["keep"] = max(1, int(payload["keep"]))
                    cfg["backup"] = b
                    save_config(cfg)
                    self._send(200, json.dumps(backup_status(cfg)))
                    return
                if path == "/api/protect-key":
                    protect_key(cfg, payload.get("passphrase", ""))
                    log_access(cfg, "protect-key", "", "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                if path == "/api/unprotect-key":
                    unprotect_key(cfg, payload.get("passphrase", ""))
                    log_access(cfg, "unprotect-key", "", "gui")
                    self._send(200, json.dumps({"ok": True}))
                    return
                self._send(404, json.dumps({"error": "not found"}))
            except Locked:
                self._send(401, json.dumps({"error": "key_locked"}))
            except Die as e:        # a CLI-style fatal error: report it, don't hang up
                self._send(400, json.dumps({"error": e.msg}))
            except Exception as e:  # noqa: BLE001 — surface to GUI
                self._send(400, json.dumps({"error": str(e)}))

    server = ThreadingHTTPServer((host, port), Handler)
    actual_port = server.server_address[1]      # honors --port 0 (ephemeral)
    bound["port"] = actual_port                 # Host check must match what we bound
    url = f"http://{host}:{actual_port}/?token={token}"
    print(f"✓ Secrets GUI running at:\n  {url}\n(Press Ctrl-C to stop.)",
          flush=True)
    if not args.no_open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


