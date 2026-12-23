//! T2 integration tests: command parser tokenization/quoting (goal G1).
//!
//! Encodes the T2 acceptance criteria for the P3 parser port:
//!
//! * Python-shlex quoting semantics for token text — quotes removed,
//!   backslash escapes resolved, embedded spaces kept inside one token
//!   (the `shlex` crate = Python-shlex semantics; upstream's raw `Word`
//!   tokens are the documented deviation, see src/parser.rs).
//! * Edge cases: single/double quotes, escapes, embedded spaces,
//!   unterminated quotes, control-character cleaning, empty/blank lines.
//! * Token streams match the recorded upstream parse results: the corpus
//!   (`corpus/parser_parity.jsonl`, recorded from pinned lshell 0.11.1
//!   eb1b136) is replayed and the port's flattened token stream (words,
//!   `&`, redirect op + target, operators, trailing `;`) is compared
//!   against the recorded flat token list with the agreed shlex
//!   normalization applied to each recorded raw word.
//!
//! Rows whose recording is lossy for text comparison are compared on
//! structure only (segment count + operator/trailing-`;` sequence):
//! * backslash rows — upstream keeps the raw backslash, the port joins
//!   the word per shlex (documented deviation);
//! * pyparsing flattening artifacts — recorded tokens like `${ a }`,
//!   `$( a|b )` or `` ` c ` `` carry inserted spaces from pyparsing's
//!   `str()` of nested groups, so the raw word text is not recoverable;
//! * env assignments — recorded as split `FOO`/`=`/`bar` groups, the
//!   port keeps `FOO=bar` as one shlex word.
//!
//! Parse acceptance parity (`parses` vs `Ok`/`Err`) is asserted for
//! every row as well.

use lshell_rs::parser::{parse, CommandAst, Operator, ParseError};

// ---------- quoting semantics (direct, deterministic) ----------

/// Parse a single-segment line and return its argument tokens.
fn args_of(line: &str) -> Vec<String> {
    let ast = parse(line).unwrap_or_else(|e| panic!("{line:?} must parse: {e}"));
    assert_eq!(ast.segments.len(), 1, "{line:?} must be one segment");
    ast.segments[0].command.args().to_vec()
}

#[test]
fn embedded_spaces_stay_one_token() {
    // Double and single quotes keep embedded spaces inside one word.
    assert_eq!(args_of("echo \"hello world\""), ["hello world"]);
    assert_eq!(args_of("grep 'a b c' file"), ["a b c", "file"]);

    // A quoted redirect target keeps its spaces too.
    let ast = parse("ls > \"a b\"").expect("parses");
    assert_eq!(
        ast.segments[0].command.redirect,
        Some(lshell_rs::parser::Redirect {
            op: ">",
            target: "a b".to_string(),
        })
    );
}

#[test]
fn backslash_escapes_resolve_shlex_style() {
    // Backslash escape joins the word (Python-shlex), the deviation the
    // corpus replay documents against upstream's raw Word tokens.
    assert_eq!(args_of(r"echo a\ b"), ["a b"]);
    assert_eq!(args_of(r#"echo "a\"b""#), [r#"a"b"#]);
    assert_eq!(args_of(r"echo a\'b"), ["a'b"]);
}

#[test]
fn single_quotes_are_literal() {
    // Inside single quotes everything is literal, backslashes included.
    assert_eq!(args_of("echo '$HOME (x)\\y'"), ["$HOME (x)\\y"]);
}

#[test]
fn unterminated_quotes_are_plain_words() {
    // Upstream grammar: an unterminated quote protects nothing, so
    // operators inside it still split; the lenient fallback keeps the
    // raw text (quote included) as a plain word.
    let ast = parse("echo \"a && b").expect("unterminated dq splits");
    assert_eq!(ast.segments.len(), 2);
    assert_eq!(
        ast.segments[0].command.tokens,
        vec!["echo".to_string(), "\"a".to_string()]
    );
    assert_eq!(ast.segments[0].operator, Some(Operator::AndAnd));
    assert_eq!(ast.segments[1].command.tokens, vec!["b".to_string()]);
}

#[test]
fn empty_and_blank_lines_rejected() {
    for line in ["", "   ", "\t\n", "\u{0}\u{1}\u{1f}"] {
        assert_eq!(
            parse(line),
            Err(ParseError::Empty),
            "{line:?} must be Empty"
        );
    }
}

#[test]
fn control_chars_are_stripped_non_ascii_rejected() {
    // Control characters are cleaned away before parsing (upstream
    // _clean_input), non-ASCII content fails the line.
    let ast = parse("echo\u{0}ok").expect("control char stripped");
    assert_eq!(ast.segments[0].command.tokens, vec!["echook".to_string()]);
    assert_eq!(parse("echo naïve"), Err(ParseError::UnknownSyntax));
}

// ---------- token streams vs recorded upstream parse results ----------

/// A parsed value of the recorded flat token repr: a list or a string.
enum Repr {
    List(Vec<Repr>),
    Str(String),
}

/// Minimal recursive-descent parser for the recorded Python list reprs
/// (only nested lists of strings, single/double quotes, backslash
/// escapes — exactly what `scripts/record_parser_corpus.py` emits).
struct ReprParser {
    chars: Vec<char>,
    i: usize,
}

impl ReprParser {
    fn new(text: &str) -> Self {
        Self {
            chars: text.chars().collect(),
            i: 0,
        }
    }

    fn value(&mut self) -> Repr {
        match self.chars.get(self.i) {
            Some('[') => self.list(),
            Some('\'') | Some('"') => self.string(),
            other => panic!("unexpected repr char {other:?} at {}", self.i),
        }
    }

    fn list(&mut self) -> Repr {
        debug_assert_eq!(self.chars.get(self.i), Some(&'['));
        self.i += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.chars.get(self.i) == Some(&']') {
            self.i += 1;
            return Repr::List(items);
        }
        loop {
            items.push(self.value());
            self.skip_ws();
            match self.chars.get(self.i) {
                Some(',') => {
                    self.i += 1;
                    self.skip_ws();
                }
                Some(']') => {
                    self.i += 1;
                    break;
                }
                other => panic!("unexpected repr char {other:?} at {}", self.i),
            }
        }
        Repr::List(items)
    }

    fn string(&mut self) -> Repr {
        let quote = self
            .chars
            .get(self.i)
            .copied()
            .expect("string starts with a quote");
        self.i += 1;
        let mut out = String::new();
        loop {
            match self.chars.get(self.i).copied() {
                None => panic!("unterminated string in recorded repr"),
                Some('\\') => {
                    self.i += 1;
                    let c = self
                        .chars
                        .get(self.i)
                        .copied()
                        .expect("escape must have a following char");
                    out.push(c);
                    self.i += 1;
                }
                Some(c) if c == quote => {
                    self.i += 1;
                    break;
                }
                Some(c) => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
        Repr::Str(out)
    }

    fn skip_ws(&mut self) {
        while matches!(self.chars.get(self.i), Some(' ') | Some('\t')) {
            self.i += 1;
        }
    }
}

/// Flatten a recorded group repr into its raw word-token strings.
fn flat_words(value: &Repr, out: &mut Vec<String>) {
    match value {
        Repr::Str(s) => out.push(s.clone()),
        Repr::List(items) => {
            for item in items {
                flat_words(item, out);
            }
        }
    }
}

/// Python-shlex normalization of one recorded raw word: the port
/// tokenizes with `shlex`, so the recorded raw token (quotes and all)
/// must resolve the same way. Lenient whitespace fallback mirrors the
/// port for inputs `shlex` rejects (unterminated quote, lone
/// backslash).
fn shlex_words(token: &str) -> Vec<String> {
    match shlex::split(token) {
        Some(words) => words,
        None => token.split_whitespace().map(str::to_string).collect(),
    }
}

/// The port's flattened token stream: per segment the words, then the
/// background `&`, then the redirect op + target, then the operator;
/// a trailing `;` closes the line.
fn port_stream(ast: &CommandAst) -> Vec<String> {
    let mut out = Vec::new();
    for segment in &ast.segments {
        out.extend(segment.command.tokens.iter().cloned());
        if segment.command.background {
            out.push("&".to_string());
        }
        if let Some(redir) = &segment.command.redirect {
            out.push(redir.op.to_string());
            out.push(redir.target.clone());
        }
        if let Some(op) = segment.operator {
            out.push(op.as_str().to_string());
        }
    }
    if ast.trailing_semicolon {
        out.push(";".to_string());
    }
    out
}

/// True when a recorded raw word cannot be text-compared: pyparsing's
/// `str()` inserted spaces into nested groups (`${ a }`, `$( a|b )`,
/// `` ` c ` ``), so the raw word text is unrecoverable.
fn is_flattening_artifact(token: &str) -> bool {
    (token.starts_with("$(") || token.starts_with("${") || token.starts_with('`'))
        && token.contains(' ')
}

#[test]
fn token_streams_match_recorded_upstream_corpus() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/parser_parity.jsonl");
    let contents = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("cannot read corpus {path}: {e}"));

    let mut total = 0usize;
    let mut text_checked = 0usize;
    let mut structure_checked = 0usize;
    let mut mismatches: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();

    for (lineno, line) in contents.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("corpus line {} is not JSON: {e}", lineno + 1));
        let input = row
            .get("line")
            .and_then(serde_json::Value::as_str)
            .expect("corpus row without 'line'")
            .to_string();
        let recorded_parses = row
            .get("parses")
            .and_then(serde_json::Value::as_bool)
            .expect("corpus row without boolean 'parses'");
        total += 1;

        // Parse acceptance parity for every recorded row.
        let port = parse(&input);
        if port.is_ok() != recorded_parses {
            mismatches.push(format!(
                "{input:?}: recorded parses={recorded_parses}, port {:?}",
                port.as_ref().err().map(|e| e.to_string())
            ));
            continue;
        }
        if !recorded_parses {
            continue;
        }

        // Rebuild the recorded token stream from the flat reprs.
        let flat = row
            .get("flat")
            .and_then(serde_json::Value::as_array)
            .expect("parses=true row without 'flat'");
        assert_eq!(flat.len(), 1, "flat must be one recorded repr string");
        let top = flat[0]
            .as_str()
            .expect("flat element must be a string")
            .to_string();

        // The recorded repr is the whole top-level list: alternating
        // command groups and operator/separator strings.
        let mut parser = ReprParser::new(&top);
        let top_value = parser.value();
        let Repr::List(elements) = top_value else {
            panic!("recorded flat for {input:?} is not a top-level list");
        };

        let mut raw_words: Vec<String> = Vec::new();
        let mut recorded_stream: Vec<String> = Vec::new();
        let mut recorded_ops: Vec<String> = Vec::new();
        let mut recorded_groups = 0usize;
        for element in elements {
            match element {
                Repr::List(group) => {
                    recorded_groups += 1;
                    let mut words = Vec::new();
                    for item in group {
                        flat_words(&item, &mut words);
                    }
                    for word in &words {
                        raw_words.push(word.clone());
                        recorded_stream.extend(shlex_words(word));
                    }
                }
                Repr::Str(text) => {
                    // Operator, separator or trailing ';'.
                    recorded_ops.push(text.clone());
                    recorded_stream.push(text);
                }
            }
        }

        let ast = port.expect("acceptance parity already asserted");
        let port_ops: Vec<String> = {
            let mut ops: Vec<String> = Vec::new();
            for segment in &ast.segments {
                if let Some(op) = segment.operator {
                    ops.push(op.as_str().to_string());
                }
            }
            if ast.trailing_semicolon {
                ops.push(";".to_string());
            }
            ops
        };

        // Rows with lossy recordings are structure-only compared.
        let lossy = raw_words.iter().any(|word| {
            word.contains('\\')
                || word == "="
                || is_flattening_artifact(word)
        });

        if lossy {
            structure_checked += 1;
            skipped.push(input.clone());
            if ast.segments.len() != recorded_groups {
                mismatches.push(format!(
                    "{input:?}: recorded {recorded_groups} group(s), port {} segment(s)",
                    ast.segments.len()
                ));
            } else if port_ops != recorded_ops {
                mismatches.push(format!(
                    "{input:?}: recorded ops {recorded_ops:?}, port ops {port_ops:?}"
                ));
            }
        } else {
            text_checked += 1;
            let stream = port_stream(&ast);
            if stream != recorded_stream {
                mismatches.push(format!(
                    "{input:?}: recorded stream {recorded_stream:?}, port stream {stream:?}"
                ));
            }
        }
    }

    assert!(total > 0, "corpus recorded no cases");
    assert!(
        mismatches.is_empty(),
        "{} token-stream mismatch(es) vs recorded upstream:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
    println!(
        "T2 corpus replay: {total} cases, {text_checked} token-stream compared, \
{structure_checked} structure-only (lossy recording), 0 mismatches"
    );
    if !skipped.is_empty() {
        println!("structure-only rows: {}", skipped.join(" | "));
    }
}
