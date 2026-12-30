# --------------------------------------------------------------------------- #
# git helpers (best effort)
# --------------------------------------------------------------------------- #

def git(cfg: dict, *args: str, check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(vault_dir(cfg)), *args],
                          capture_output=True, text=True,
                          check=check)


def is_git_repo(cfg: dict) -> bool:
    return git(cfg, "rev-parse", "--is-inside-work-tree").returncode == 0


def git_upstream(cfg: dict) -> str | None:
    """The tracking branch, or None for a vault that is local-only."""
    r = git(cfg, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
    return r.stdout.strip() if r.returncode == 0 else None


def git_sync_pull(cfg: dict, require: bool = True):
    """Fast-forward the vault before writing to it.

    A failure here has to stop the write. Every mutation rewrites the whole
    file from what it just decrypted, so continuing on a stale copy silently
    reverts whatever the pull failed to fetch — a teammate's new secret simply
    disappears. `vault.age` is an opaque blob, so there is no untangling it
    from the merge afterwards either.
    """
    if not (cfg.get("auto_git") and is_git_repo(cfg)):
        return
    if git_upstream(cfg) is None:
        return                      # no remote to be out of date with
    r = git(cfg, "pull", "--ff-only")
    if r.returncode == 0:
        return
    detail = (r.stderr.strip() or r.stdout.strip()).splitlines()
    detail = detail[0] if detail else "unknown error"
    if not require:
        info(f"warning: git pull failed: {detail}")
        return
    die(f"could not fast-forward the vault: {detail}\n"
        f"  Nothing was written. Sort the vault repo out first "
        f"(cd {vault_dir(cfg)} && git status), then retry.\n"
        f"  vault.age is binary: if the history has diverged, keep one side "
        f"whole rather than merging.")


def git_commit_push(cfg: dict, message: str):
    """Commit and push the vault, then start a background offsite backup.

    This runs after every change to the vault, from the CLI and the app. A
    failure here never fails the write that already happened, so it is also
    recorded where the app can show it — a warning on stderr is invisible to
    someone clicking Save.
    """
    try:
        _git_commit_push(cfg, message)
    finally:
        start_auto_backup(cfg)


def _git_commit_push(cfg: dict, message: str):
    if not (cfg.get("auto_git") and is_git_repo(cfg)):
        return
    git(cfg, "add", "vault.age", "recipients.txt")
    git(cfg, "add", "-A", "machines")       # bundles, when there are any
    r = git(cfg, "commit", "-m", message)
    if r.returncode != 0 and "nothing to commit" not in (r.stdout + r.stderr):
        why = r.stderr.strip() or r.stdout.strip()
        info(f"warning: git commit failed: {why}")
        write_state(SYNC_STATE, {"ok": False, "when": now_iso(),
                                 "error": f"git commit failed: {why[:300]}"})
        return
    if git_upstream(cfg) is None:
        write_state(SYNC_STATE, {"ok": True, "when": now_iso(), "remote": False})
        return              # local-only vault history: committed, nothing to push
    push = git(cfg, "push")
    if push.returncode != 0:
        why = push.stderr.strip()
        info(f"warning: git push failed (changes committed locally): {why}")
        write_state(SYNC_STATE, {"ok": False, "when": now_iso(), "remote": True,
                                 "error": f"git push failed: {why[:300]}"})
        return
    write_state(SYNC_STATE, {"ok": True, "when": now_iso(), "remote": True})


def start_auto_backup(cfg: dict):
    """Kick off an offsite backup without making the caller wait for it."""
    b = cfg.get("backup") or {}
    if os.environ.get("ENVKEEP_NO_AUTO_BACKUP") or not b.get("auto", True):
        return
    if not _backup_ready(b):
        return
    try:
        subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "backup", "--auto"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        pass


