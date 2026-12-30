#!/usr/bin/env python3
"""Build the single-file `envkeep` script from its parts.

    python3 scripts/build.py          # rewrite ./envkeep
    python3 scripts/build.py --check  # exit 1 if ./envkeep is out of date (CI)

`envkeep` ships as one stdlib-only file (curl | sh, Homebrew, pipx all install
exactly that file). Nobody wants to review a 6,000-line file, so the sources
are:

    src/NN_*.py      the script, in sections, joined in name order
    gui/index.html   the app's page, embedded as a string between the
                     GUI-BEGIN / GUI-END markers

The parts are sections of one script, not importable modules: they share one
namespace, exactly as they do in the built file. Edit the parts, run this, and
commit both. Never edit ./envkeep by hand — the next build overwrites it.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BEGIN, END = "# >>> GUI-BEGIN\n", "# <<< GUI-END\n"


def render() -> str:
    parts = sorted((ROOT / "src").glob("[0-9][0-9]_*.py"))
    if not parts:
        sys.exit("build: no source parts in src/")
    script = "".join(p.read_text() for p in parts)
    html = (ROOT / "gui" / "index.html").read_text()
    if '"""' in html:
        sys.exit('build: gui/index.html contains """, which would end the '
                 "Python string it is embedded in")
    if "__TOKEN__" not in html:
        sys.exit("build: gui/index.html has no __TOKEN__ placeholder")
    if script.count(BEGIN) != 1 or script.count(END) != 1:
        sys.exit("build: the GUI-BEGIN / GUI-END markers must appear exactly once")
    a, b = script.index(BEGIN) + len(BEGIN), script.index(END)
    script = script[:a] + 'INDEX_HTML = r"""' + html + '"""\n' + script[b:]
    try:
        compile(script, "envkeep", "exec")
    except SyntaxError as e:
        sys.exit(f"build: the joined script does not compile: {e}")
    return script


def main():
    target = ROOT / "envkeep"
    new = render()
    current = target.read_text() if target.exists() else ""
    if "--check" in sys.argv:
        if new != current:
            sys.exit("build: envkeep is out of date — run `python3 scripts/build.py` "
                     "(edit src/ and gui/, never envkeep itself)")
        print("build: envkeep matches src/ and gui/index.html")
        return
    if new != current:
        target.write_text(new)
        target.chmod(0o755)
        print("build: wrote envkeep from src/ and gui/index.html")
    else:
        print("build: already up to date")


if __name__ == "__main__":
    main()
