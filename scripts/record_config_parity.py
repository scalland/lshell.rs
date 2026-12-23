#!/usr/bin/env python3
"""Record the parity corpus expected outputs from the ORIGINAL parser.

Card P2 (port track): replays corpus/config_parse/cases/*.conf through the
pinned upstream config reader — Python 3.12 `configparser.ConfigParser(
interpolation=None)`, exactly how lshell 0.11.1 loads lshell.conf
(checkconfig.py / policy.py) — and writes corpus/config_parse/expected/
<case>.out in a canonical rendering the Rust parity harness compares
against.

Run from the repo root:  python3 scripts/record_config_parity.py
Expected outputs in the corpus are ONLY produced by this script against the
original; the Rust harness never regenerates them.
"""
import configparser
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = os.path.join(ROOT, "corpus", "config_parse", "cases")
EXPECTED = os.path.join(ROOT, "corpus", "config_parse", "expected")


def esc(s: str) -> str:
    """Single-line escaping shared with the Rust harness renderer."""
    return (
        s.replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def render(parser) -> str:
    lines = ["OK"]
    for section in parser.sections():
        lines.append("S\t" + esc(section))
        for key, value in parser.items(section):
            lines.append("I\t" + esc(key) + "\t" + esc(value))
    for key, value in parser.defaults().items():
        lines.append("D\t" + esc(key) + "\t" + esc(value))
    return "\n".join(lines) + "\n"


def render_error(exc: Exception) -> str:
    kind = type(exc).__name__
    # Map to the Rust ParseErrorKind names.
    kind_map = {
        "MissingSectionHeaderError": "MissingSectionHeader",
        "DuplicateSectionError": "DuplicateSection",
        "DuplicateOptionError": "DuplicateOption",
        "ParsingError": "Parsing",
    }
    mapped = kind_map.get(kind)
    if mapped is None:
        raise SystemExit(f"unexpected upstream exception: {kind}: {exc}")
    return f"ERR\t{mapped}\nM\t{esc(str(exc))}\n"


def main() -> int:
    os.makedirs(EXPECTED, exist_ok=True)
    names = sorted(
        f for f in os.listdir(CASES) if f.endswith(".conf")
    )
    if not names:
        print("no corpus cases found", file=sys.stderr)
        return 1
    for fname in names:
        path = os.path.join(CASES, fname)
        with open(path, "r", encoding="utf-8", newline="") as f:
            content = f.read()
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(content, fname)
            out = render(parser)
        except configparser.Error as exc:
            out = render_error(exc)
        out_path = os.path.join(EXPECTED, fname[: -len(".conf")] + ".out")
        with open(out_path, "w", encoding="utf-8", newline="") as f:
            f.write(out)
        print(f"recorded {os.path.basename(out_path)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())