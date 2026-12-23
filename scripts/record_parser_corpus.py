#!/usr/bin/env python3
"""Record the 0.11.1 original parser's observable behavior for card P3.

Runs the pinned upstream LshellParser (lshell 0.11.1, tag 0.11.1, commit
eb1b136) over the parity corpus lines and writes one JSON object per line
to the corpus file. Per line the recorded observables are:

  * parses:  original parse() returned non-None (the port's Ok vs Err seam)
  * validate: original validate_command(parsed) when it parsed (None otherwise)
  * flat:    the flattened parse tokens as strings (shape reference only;
             the port's AST strips quotes per Python-shlex semantics, so
             token text is a reference, not the parity comparison key)

Usage:
    python3 scripts/record_parser_corpus.py <orig-lshell-dir> <out.jsonl>
"""
import json
import sys

sys.path.insert(0, sys.argv[1])

from lshell.parser import LshellParser  # noqa: E402

# Corpus lines: seeded from upstream test/test_parser_module_unit.py, the
# upstream parser's own __main__ examples, and representative shell lines
# for quoting / operators / redirects / substitutions / weird inputs.
CASES = [
    # --- seeded from upstream test_parser_module_unit.py ---
    'echo "hello world" && printf ok',
    "echo &&&& ls",
    # --- upstream parser __main__ examples ---
    'echo "hello world"',
    'grep "error" /var/log/syslog | sort -u > errors.txt',
    'find / -name "*.py" -print | xargs grep "def \\"test\\""',
    'echo "escaped \\"quote\\""',
    'tar -czf backup.tar.gz /home/user/data && mv backup.tar.gz /mnt/backup/ || echo "Backup failed"',
    'find / -name "*.py" -print | xargs grep "def " > functions.txt; echo "Search complete" &',
    'grep "error" /var/log/syslog | sort -u > errors.txt && echo "Errors found" || echo "No errors"',
    'echo "hello" &',
    "ls nRVmmn8RGypVneYIp8HxyVAvaEaD55; echo $?",
    # --- representative simple / operator lines ---
    "ls",
    "ls;",
    "ls &",
    "ls && ls",
    "ls; echo done",
    "ls || echo fail",
    "ls | sort -u",
    # --- quoting ---
    "grep 'a|b' file",
    'echo "a&&b||c" && echo done',
    'echo ">not a redirect"',
    "echo 'unterminated",
    'echo "unterminated',
    "echo a\\ b",
    # --- substitutions / expansions ---
    "echo $(printf '%s' 'a|b') | wc -c",
    "echo ${LSHELL_WORD} && echo done",
    "echo ${LSHELL_WORD:-a||b&&c} && echo done",
    "echo $HOME/x",
    "echo `date` && echo done",
    # --- redirects (upstream operator forms) ---
    "ls > out.txt",
    "ls >> out.txt",
    "ls < in.txt",
    "ls 2> err.txt",
    "ls 2>> err.txt",
    "echo hi >/tmp/out 2>&1",
    "cmd > a b",
    "echo >",
    "ls >",
    # --- env assignments ---
    "FOO=bar ls",
    "FOO=bar",
    # --- operator errors ---
    "",
    "   ",
    "&& ls",
    "echo;;ls",
    "echo ; ; ls",
    "echo & echo",
    "ls & echo",
    "ls &&",
    "ls ||",
    "ls |",
    # --- probe cases pinned against the original during the P3 rework ---
    # unterminated quotes/substitutions are plain words upstream: operators
    # inside them are NOT protected.
    'echo "a && b',
    "echo 'a | b",
    'echo `a ; b',
    'echo $(a; b)',
    # backslash is not an escape for the upstream grammar
    r"echo a\'b",
    r'echo "a\"b"',
    'echo \\; ls',
    'echo \\&\\& ls',
    # ${...} protection only for ${word} (alnum/underscore)
    'echo ${a b}',
    'echo ${}',
    'echo ${a}b',
    'echo $ {a}',
    'echo ${a}${b}',
    # terminated quotes protect their contents everywhere
    'echo "a|b" ; ls',
    'echo `a|b` ; ls',
    'echo $(a|b) ; ls',
    # redirect operator forms / strictness
    'a>b',
    'a>>b',
    'a2>b',
    'a>2 b',
    'ls >a>b',
    'ls > a>b',
    'ls > "a b"',
    'ls > a;b',
    'ls >&1',
    'ls > &1',
    'ls > & 1',
    'ls &> x',
    'ls & > x',
    'a &> b',
    'a > b > c',
    'a >> b >> c',
    'a>&b',
    'ls > `c`',
    'ls > $x',
    'ls 2>&1',
    'ls 2>&1 | wc',
    'echo a|b > c 2> d',
    # background & semantics
    'echo &; ls',
    'echo & | ls',
    'a &;',
    'a & ;',
    'echo & & ls',
    'a >b & c',
    'a&b',
    # operator-only lines
    '&',
    ';',
    '|',
    '&&',
    'echo ; echo ; ',
    'echo;echo',
    'echo; echo;',
    # charset: only ASCII printable (+ \t\n\r) survive the grammar
    'echo naïve',
    'echo\x7fdel',
    'echo\x0bvertical',
    # --- weird inputs: no-panic + grammar edge cases ---
    "\x00\x01\x1f",
    "\\",
    '"',
    "'",
    "`",
    "$(",
    "${",
    "$(())",
    "${}}",
    "&&&&",
    ";;;;",
    "&&|||;;",
    ">>><<<",
    "2>2>2>",
    "a" * 1000,
    "a " * 30 + "a",
    "\t\r\n",
    "é中😀 > 文件",
    "echo 'a' \"b\" `c` $(d) ${e}",
    "a&",
    "a &&& b",
    "a | | b",
    "echo\x00ok",
    "echo\ta\tb",
]


def main() -> int:
    orig_dir, out_path = sys.argv[1], sys.argv[2]
    parser = LshellParser()
    with open(out_path, "w", encoding="utf-8") as out:
        for line in CASES:
            try:
                parsed = parser.parse(line)
            except Exception as exc:  # original must not raise either
                parsed = None
                record = {
                    "line": line,
                    "parses": False,
                    "validate": None,
                    "flat": None,
                    "raised": f"{type(exc).__name__}: {exc}",
                }
                out.write(json.dumps(record) + "\n")
                continue
            record = {
                "line": line,
                "parses": parsed is not None,
                "validate": (parser.validate_command(parsed) if parsed else None),
                "flat": ([str(t) for t in parsed] if parsed else None),
            }
            out.write(json.dumps(record) + "\n")
    print(f"recorded {len(CASES)} cases -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())