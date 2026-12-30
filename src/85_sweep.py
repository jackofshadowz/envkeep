# --------------------------------------------------------------------------- #
# Sweep: where have vault values ended up in plain text on this computer?
# --------------------------------------------------------------------------- #
#
# `envkeep scan` checks a repo. This looks at the places a value lands when an
# agent or a person handles it: agent transcripts, shell history, and .env
# files. Agents may read every secret, so the question worth asking is not
# "who read it" but "where is it now written down".

SWEEP_AGENTS = (("claude", ".claude"), ("codex", ".codex"), ("gemini", ".gemini"),
                ("cursor", ".cursor"), ("grok", ".grok"), ("antigravity", ".antigravity"),
                ("opencode", ".local/share/opencode"), ("aider", ".aider"),
                ("goose", ".local/share/goose"), ("amp", ".local/share/amp"))
SWEEP_HISTORY = (".zsh_history", ".bash_history", ".local/share/fish/fish_history",
                 ".python_history", ".node_repl_history", ".psql_history",
                 ".mysql_history", ".zsh_sessions")
SWEEP_SKIP_DIRS = SCAN_SKIP_DIRS | {"extensions", "Cache", "CachedData", "GPUCache",
                                    "Code Cache", "blob_storage", "bin", "lib"}
ENV_FILE = re.compile(r"^(\.env(\..+)?|.+\.env|\.envrc)$")
SWEEP_CHUNK = 8_000_000
ANCHOR = 6          # every needle is at least 8 bytes long


class ManyFinder:
    """Find any of several hundred byte strings in one pass over the data.

    Looking for each string in turn reads the data once per string, which is
    minutes for a few gigabytes of transcripts. Instead, each string is
    represented by a 6-byte piece of itself that starts with a byte which is
    rare in the data; one regular expression finds those pieces, and each hit
    is then compared with the whole string.
    """

    def __init__(self, needles: list, sample: bytes = b""):
        self.needles = needles
        self.longest = max((len(n) for n in needles), default=0)
        freq = [1] * 256
        for byte in sample[:4_000_000]:
            freq[byte] += 1
        self.anchors = {}
        left = list(range(len(needles)))
        while left:
            reach = {}
            for i in left:
                for byte in set(needles[i][:len(needles[i]) - ANCHOR + 1]):
                    reach[byte] = reach.get(byte, 0) + 1
            best = min(reach, key=lambda byte: freq[byte] / reach[byte])
            rest = []
            for i in left:
                at = needles[i][:len(needles[i]) - ANCHOR + 1].find(bytes([best]))
                if at < 0:
                    rest.append(i)
                else:
                    self.anchors.setdefault(needles[i][at:at + ANCHOR], []).append((i, at))
            left = rest
        self.regex = self._compile(list(self.anchors)) if self.anchors else None

    @staticmethod
    def _compile(words: list):
        trie = {}
        for w in words:
            node = trie
            for byte in w:
                node = node.setdefault(byte, {})

        def emit(node, depth):
            if depth == ANCHOR:
                return b""
            alts = [re.escape(bytes([byte])) + emit(sub, depth + 1)
                    for byte, sub in sorted(node.items())]
            return alts[0] if len(alts) == 1 else b"(?:" + b"|".join(alts) + b")"

        # a lookahead, so that pieces which overlap each other are all seen
        return re.compile(b"(?=(" + emit(trie, 0) + b"))", re.S)

    def search(self, blob: bytes, found: set):
        """Add to `found` the index of every needle present in `blob`."""
        if not self.regex:
            return
        for m in self.regex.finditer(blob):
            for i, at in self.anchors[m.group(1)]:
                if i not in found:
                    start = m.start() - at
                    if start >= 0 and blob.startswith(self.needles[i], start):
                        found.add(i)

    def search_file(self, path: Path, found: set) -> int:
        """Read a file of any size in pieces. -> bytes read"""
        total, tail = 0, b""
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(SWEEP_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                self.search(tail + chunk, found)
                tail = chunk[-(self.longest - 1):] if self.longest > 1 else b""
        return total


def sweep_needles(data: dict) -> list:
    """vault_strings, plus each value as it appears inside JSON (a transcript
    stores a quote as \" and a line break as \n)."""
    rows = vault_strings(data)
    seen = {needle for needle, _, _ in rows}
    for needle, name, kind in list(rows):
        escaped = json.dumps(needle.decode(), ensure_ascii=False)[1:-1].encode()
        if escaped not in seen and len(escaped) >= 8:
            seen.add(escaped)
            rows.append((escaped, name, kind))
    return rows


def _walk(root: Path, skip_dirs: set):
    if root.is_file():
        yield root
        return
    for folder, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for n in names:
            f = Path(folder) / n
            if f.is_file() and not f.is_symlink():
                yield f


def sweep_places(folders: list, agents: bool = True, home: Path | None = None):
    """Yield (place, path). place is an agent's name, "shell history" or
    ".env file"."""
    home = home or Path.home()
    if agents:
        for label, rel in SWEEP_AGENTS:
            if (home / rel).exists():
                for f in _walk(home / rel, SWEEP_SKIP_DIRS):
                    yield f"{label} transcripts and files", f
        for rel in SWEEP_HISTORY:
            if (home / rel).exists():
                for f in _walk(home / rel, set()):
                    yield "shell history", f
    for folder in folders:
        root = Path(folder).expanduser()
        if not root.exists():
            die(f"no such folder: {folder}")
        for f in _walk(root, SCAN_SKIP_DIRS):
            if ENV_FILE.match(f.name) or root.is_file():
                yield ".env file", f


def sweep(cfg: dict, folders: list, agents: bool = True, progress=None) -> dict:
    """-> {files, bytes, env_files, hits: {(name, kind): {place: [paths]}}}"""
    rows = sweep_needles(decrypt_vault(cfg))
    keep_out = [p.resolve() for p in (CONFIG_DIR, vault_dir(cfg))]
    finder, out = None, {"files": 0, "bytes": 0, "env_files": 0, "hits": {}}
    for place, path in sweep_places(folders, agents):
        try:
            real = path.resolve()
            if any(k == real or k in real.parents for k in keep_out):
                continue                      # envkeep's own files are ciphertext or names
            if finder is None:
                with open(path, "rb") as fh:
                    finder = ManyFinder([n for n, _, _ in rows], fh.read(4_000_000))
            found = set()
            out["bytes"] += finder.search_file(path, found)
        except OSError:
            continue
        out["files"] += 1
        out["env_files"] += place == ".env file"
        for i in found:
            _, name, kind = rows[i]
            out["hits"].setdefault((name, kind.replace("part of ", "")), {}) \
                .setdefault(place, []).append(str(path))
        if progress and out["files"] % 500 == 0:
            progress(out)
    return out


def _tilde(path: str) -> str:
    home = str(Path.home())
    return "~" + path[len(home):] if path.startswith(home + os.sep) else path


def cmd_sweep(args):
    """Look for vault values written down in plain text on this computer.

        envkeep sweep                 agent transcripts and shell history
        envkeep sweep ~/code          …and every .env file under ~/code

    Prints which secrets were found and where — never a value.
    """
    cfg = require_config()
    if cfg.get("bundle"):
        die("sweep runs on the machine that holds the vault.")
    show = sys.stderr.isatty() and not args.json
    started = time.time()

    def progress(out):
        if show:
            print(f"\r  {out['files']:,} files, {out['bytes'] / 1e9:.1f} GB…",
                  end="", file=sys.stderr, flush=True)

    r = sweep(cfg, args.folders, agents=not args.no_agents, progress=progress)
    if show:
        print("\r" + " " * 40 + "\r", end="", file=sys.stderr)
    current = {k: v for k, v in r["hits"].items() if k[1] != "an earlier value"}
    earlier = {k[0] for k in r["hits"] if k[1] == "an earlier value"}
    log_access(cfg, "sweep", f"{len({k[0] for k in current})} secret(s) found in "
                             f"{r['files']} file(s)")
    if args.json:
        print(json.dumps({
            "files": r["files"], "bytes": r["bytes"],
            "found": [{"name": name, "what": kind,
                       "places": {place: len(paths) for place, paths in places.items()},
                       "files": sorted({_tilde(p) for ps in places.values() for p in ps})}
                      for (name, kind), places in sorted(current.items())],
            "earlier_values_found": sorted(earlier)}, indent=2))
        sys.exit(1 if current else 0)

    print(f"Read {r['files']:,} files ({r['bytes'] / 1e9:.2f} GB) in "
          f"{time.time() - started:.0f}s: "
          + ", ".join(x for x in (
              "" if args.no_agents else "agent transcripts, shell history",
              f"{r['env_files']} .env file(s)" if args.folders else "") if x) + ".")
    if not args.folders:
        info("  No folder was given, so .env files were not looked for. "
             "`envkeep sweep ~/code` includes them.")
    if not current:
        print("✓ No current vault value is written down in any of them.")
    else:
        # the places a person would want to act on first come first
        def weight(item):
            places = item[1]
            return (".env file" not in places, "shell history" not in places, item[0][0])
        for (name, kind), places in sorted(current.items(), key=weight):
            where = ", ".join(f"{place} ({len(paths)})" if len(paths) > 1 else place
                              for place, paths in sorted(places.items()))
            print(f"{name}\t {kind}\t {where}")
            if args.files:
                for place, paths in sorted(places.items()):
                    for path in sorted(paths)[:args.files]:
                        print(f"    {_tilde(path)}")
                    if len(paths) > args.files:
                        print(f"    … and {len(paths) - args.files} more in {place}")
        names = {k[0] for k in current}
        hist = {k[0] for k, v in current.items() if "shell history" in v}
        envs = {k[0] for k, v in current.items() if ".env file" in v}
        print(f"\n✗ {len(names)} secret(s) are written down in plain text outside the vault.")
        if envs:
            print(f"  {len(envs)} in .env files: delete the files and use "
                  f"`envkeep run PROJECT -- COMMAND` instead.")
        if hist:
            print(f"  {len(hist)} in shell history: someone typed or pasted the value. "
                  f"Remove those lines.")
        agent = names - hist - envs
        if agent:
            print(f"  {len(agent)} only in agent transcripts: an agent printed the value "
                  f"(`envkeep get`). The transcript stays on this disk and was sent to "
                  f"that agent's provider. `envkeep run` and the MCP server avoid this.")
        print("  Rotate the ones that matter most first; `--files 3` shows where each one is.")
    if earlier:
        print(f"  ({len(earlier)} secret(s) also have an earlier, already replaced value "
              f"written down. Nothing to do if the old value was revoked.)")
    sys.exit(1 if current else 0)
