#!/usr/bin/env python3
"""Embed gui/index.html into the single-file `envkeep` script.

    python3 scripts/build.py          # rewrite envkeep from gui/index.html
    python3 scripts/build.py --check  # exit 1 if envkeep is out of date (CI)

`envkeep` ships as one stdlib-only file (curl | sh, Homebrew, pipx all install
exactly that file), so the app's page lives inside it as a string. Authoring it
there is miserable, so the source of truth is gui/index.html and this script
copies it between the GUI-BEGIN / GUI-END markers.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BEGIN, END = "# >>> GUI-BEGIN\n", "# <<< GUI-END\n"


def render() -> str:
    script = (ROOT / "envkeep").read_text()
    html = (ROOT / "gui" / "index.html").read_text()
    if '"""' in html:
        sys.exit('build: gui/index.html contains """, which would end the '
                 "Python string it is embedded in")
    if "__TOKEN__" not in html:
        sys.exit("build: gui/index.html has no __TOKEN__ placeholder")
    a, b = script.index(BEGIN) + len(BEGIN), script.index(END)
    return script[:a] + 'INDEX_HTML = r"""' + html + '"""\n' + script[b:]


def main():
    target = ROOT / "envkeep"
    new = render()
    if "--check" in sys.argv:
        if new != target.read_text():
            sys.exit("build: envkeep is out of date — run `python3 scripts/build.py`")
        print("build: envkeep matches gui/index.html")
        return
    if new != target.read_text():
        target.write_text(new)
        print("build: embedded gui/index.html into envkeep")
    else:
        print("build: already up to date")


if __name__ == "__main__":
    main()
