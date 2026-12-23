//! Command-line tokenization/parsing with upstream 0.11.x parser semantics.
//!
//! Port source: lshell 0.11.x `lshell/parser.py` (`LshellParser`, the
//! pyparsing-based parser) plus `lshell/utils.py::split_command_sequence`
//! (upstream's own top-level scanner, used for quote/substitution
//! recognition). Tokenization of each command segment uses the `shlex` crate
//! for Python-shlex quoting semantics, per card P3.
//!
//! Behaviour (cross-checked against the Python original on this host):
//!
//! * Control characters (ord < 32, except `\n`, `\r`, `\t`) are stripped
//!   before parsing (`_clean_input`).
//! * The line is split at top-level operators `&&`, `||`, `|`, `;` and a
//!   trailing background `&`, while single quotes, double quotes,
//!   backtick command substitution, `$(...)` (nestable) and `${...}`
//!   (nestable) protect their contents. Backslash escapes apply outside
//!   single quotes.
//! * Parse errors (upstream returned `None`): empty/whitespace-only line;
//!   unterminated quote/substitution; a line starting with an operator;
//!   adjacent operators (e.g. `echo &&&& ls`, `echo;;ls`, `echo ; ; ls`);
//!   a line ending in `&&`, `||` or `|`; a bare `&` followed by a command
//!   (upstream grammar allows `&` only as a background suffix); a redirect
//!   operator with no target word.
//! * Each command segment is tokenized with Python-shlex semantics; a
//!   segment may carry redirects using upstream's operator forms
//!   (`>`, `>>`, `<`, `2>`, `2>>`, `>&`). Upstream's grammar admits at most
//!   one redirect per command and no words after its target; this port is
//!   deliberately lenient there (multiple redirects) and keeps forms the
//!   pyparsing grammar rejects but upstream's scanner keeps, e.g.
//!   `echo hi >/tmp/out 2>&1`. Deviations are listed in the card's parity
//!   coverage notes.
//!
//! This module is not wired into any runtime path yet; the shell only
//! switches to the ported pipeline behind the `cutover` feature flag
//! (D-T6), so merging this unit changes nothing at runtime.

/// Parse error, mirroring upstream's `None`/`ParseException` outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// The (cleaned) line is empty or whitespace-only; the upstream
    /// grammar requires at least one command.
    Empty,
    /// Malformed syntax: unbalanced quotes/substitutions, leading or
    /// adjacent operators, dangling `&&`/`||`/`|`, `&` before a command,
    /// or a redirect without a target. Upstream message: "unknown syntax".
    UnknownSyntax,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::Empty => write!(f, "empty command"),
            ParseError::UnknownSyntax => write!(f, "unknown syntax"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Shell control operator between command segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    /// `&&`
    AndAnd,
    /// `||`
    OrOr,
    /// `|`
    Pipe,
    /// `;`
    Semicolon,
}

impl Operator {
    /// The operator as written on the command line.
    pub fn as_str(self) -> &'static str {
        match self {
            Operator::AndAnd => "&&",
            Operator::OrOr => "||",
            Operator::Pipe => "|",
            Operator::Semicolon => ";",
        }
    }
}

/// A redirection attached to a command, using upstream's operator forms
/// (`>`, `>>`, `<`, `2>`, `2>>`, `>&`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// The redirection operator as written (e.g. `">>"`, `"2>"`).
    pub op: String,
    /// The redirection target word (may be empty when the operator was
    /// written glued to its target, e.g. `>out`).
    pub target: String,
}

/// One command segment: tokenized words, redirects and a background flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// Tokenized words (quotes removed per Python-shlex semantics).
    pub tokens: Vec<String>,
    /// Redirections found in this segment.
    pub redirects: Vec<Redirect>,
    /// True when the segment was backgrounded with a trailing `&`.
    pub background: bool,
}

impl Command {
    /// The command name (first token), if any.
    pub fn name(&self) -> Option<&str> {
        self.tokens.first().map(String::as_str)
    }

    /// The arguments (all tokens after the command name).
    pub fn args(&self) -> &[String] {
        match self.tokens.len() {
            0 => &[],
            n => &self.tokens[1..n],
        }
    }
}

/// A command segment plus the operator that separates it from the next
/// segment (None for the last segment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// The command itself.
    pub command: Command,
    /// The operator following this segment, if any.
    pub operator: Option<Operator>,
}

/// Parsed command line: the top-level command/operator sequence.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommandAst {
    /// The segments, in order.
    pub segments: Vec<Segment>,
}

impl CommandAst {
    /// Upstream `validate_command`: reject more than 20 flattened tokens
    /// or any token longer than 255 characters.
    pub fn validate(&self) -> bool {
        const MAX_TOKENS: usize = 20;
        const MAX_TOKEN_LENGTH: usize = 255;

        let mut count = 0usize;
        for segment in &self.segments {
            for token in &segment.command.tokens {
                count += 1;
                if token.len() > MAX_TOKEN_LENGTH {
                    return false;
                }
            }
            for redirect in &segment.command.redirects {
                count += 1;
                if redirect.op.len() > MAX_TOKEN_LENGTH {
                    return false;
                }
                count += 1;
                if redirect.target.len() > MAX_TOKEN_LENGTH {
                    return false;
                }
            }
            if segment.command.background {
                count += 1;
            }
            if segment.operator.is_some() {
                count += 1;
            }
        }
        count <= MAX_TOKENS
    }
}

/// Upstream `_clean_input`: strip control characters (ord < 32) except
/// `\n`, `\r` and `\t`.
pub fn clean_input(line: &str) -> String {
    line.chars()
        .filter(|c| *c >= ' ' || *c == '\n' || *c == '\r' || *c == '\t')
        .collect()
}

/// A raw token from the top-level scan: either a command segment (kept
/// verbatim, quotes and all) or a control operator.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ScanToken {
    Segment(String),
    Op(&'static str),
}

/// Port of upstream `utils.split_command_sequence`'s scanner: split at
/// top-level operators while single quotes, double quotes, backticks,
/// `$(...)` and `${...}` protect their contents. Returns None when a
/// quote or substitution is left unterminated.
fn scan_top_level(line: &str) -> Option<Vec<ScanToken>> {
    let chars: Vec<char> = line.chars().collect();
    let mut tokens: Vec<ScanToken> = Vec::new();
    let mut current: Vec<char> = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut escaped = false;
    let mut cmd_subst_depth = 0usize;
    let mut var_brace_depth = 0usize;
    let mut i = 0usize;

    // Upstream flush_current(): trim and keep non-empty runs only.
    macro_rules! flush {
        () => {
            let command: String = current.iter().collect();
            let trimmed = command.trim();
            if !trimmed.is_empty() {
                tokens.push(ScanToken::Segment(trimmed.to_string()));
            }
            current.clear();
        };
    }

    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();

        if escaped {
            current.push(c);
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            current.push(c);
            escaped = true;
            i += 1;
            continue;
        }
        if !in_double && !in_backtick && c == '\'' {
            in_single = !in_single;
            current.push(c);
            i += 1;
            continue;
        }
        if !in_single && !in_backtick && c == '"' {
            in_double = !in_double;
            current.push(c);
            i += 1;
            continue;
        }
        if !in_single && c == '`' {
            in_backtick = !in_backtick;
            current.push(c);
            i += 1;
            continue;
        }
        if !in_single && !in_backtick && c == '$' && next == Some('(') {
            cmd_subst_depth += 1;
            current.push(c);
            current.push('(');
            i += 2;
            continue;
        }
        if !in_single && !in_backtick && c == '$' && next == Some('{') {
            var_brace_depth += 1;
            current.push(c);
            current.push('{');
            i += 2;
            continue;
        }
        if cmd_subst_depth > 0 && !in_single && !in_backtick && c == ')' {
            cmd_subst_depth -= 1;
            current.push(c);
            i += 1;
            continue;
        }
        if var_brace_depth > 0 && !in_single && !in_backtick && c == '}' {
            var_brace_depth -= 1;
            current.push(c);
            i += 1;
            continue;
        }

        let is_top_level = !in_single
            && !in_double
            && !in_backtick
            && cmd_subst_depth == 0
            && var_brace_depth == 0;

        if is_top_level {
            let op: Option<&'static str> = if c == '&' && next == Some('&') {
                Some("&&")
            } else if c == '|' && next == Some('|') {
                Some("||")
            } else if c == ';' {
                Some(";")
            } else if c == '|' {
                Some("|")
            } else if c == '&' {
                // Upstream keeps `2>&1`-style redirections unsplit: a bare
                // `&` directly after `>` or `<` is not a background op.
                let prev = current
                    .iter()
                    .rev()
                    .find(|ch| !ch.is_whitespace())
                    .copied()
                    .unwrap_or('\0');
                if prev != '>' && prev != '<' {
                    Some("&")
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(op) = op {
                flush!();
                tokens.push(ScanToken::Op(op));
                i += op.chars().count();
                continue;
            }
        }

        current.push(c);
        i += 1;
    }

    if in_single || in_double || in_backtick || cmd_subst_depth > 0 || var_brace_depth > 0 {
        return None;
    }

    flush!();
    Some(tokens)
}

/// Upstream's redirection operator forms (`redirection_ops` in the 0.11.x
/// grammar). Longest-first so `>>`/`2>>`/`2>` win over `>`.
const REDIRECT_OPS: [&str; 6] = ["2>>", ">>", "2>", ">&", ">", "<"];

/// A piece of a command segment: either a run of words or a redirection
/// operator found at top level (outside quotes).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Words(String),
    Redir(&'static str),
}

/// Split a raw segment at top-level redirection operators, honouring
/// quotes and backslash escapes so quoted `>` never counts.
fn split_redirects(raw: &str) -> Vec<Piece> {
    let chars: Vec<char> = raw.chars().collect();
    let mut pieces: Vec<Piece> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    macro_rules! emit_words {
        ($end:expr) => {
            let text: String = chars[start..$end].iter().collect();
            if !text.trim().is_empty() {
                pieces.push(Piece::Words(text));
            }
        };
    }

    while i < chars.len() {
        let c = chars[i];

        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }
        if !in_double && c == '\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single && c == '"' {
            in_double = !in_double;
            i += 1;
            continue;
        }

        if !in_single && !in_double {
            let matched = REDIRECT_OPS
                .iter()
                .copied()
                .find(|op| {
                    op.chars()
                        .enumerate()
                        .all(|(k, oc)| chars.get(i + k) == Some(&oc))
                });
            if let Some(op) = matched {
                emit_words!(i);
                pieces.push(Piece::Redir(op));
                i += op.chars().count();
                start = i;
                continue;
            }
        }

        i += 1;
    }

    emit_words!(chars.len());
    pieces
}

/// Tokenize one raw segment: Python-shlex words plus redirects. Falls back
/// to whitespace splitting when the segment cannot be shlex-parsed (a
/// trailing lone backslash, say), so parsing never panics or fails hard
/// where upstream's scanner kept the text.
fn build_command(raw: &str) -> Result<Command, ParseError> {
    let mut tokens: Vec<String> = Vec::new();
    let mut redirects: Vec<Redirect> = Vec::new();

    let pieces = split_redirects(raw);
    let mut iter = pieces.into_iter().peekable();
    while let Some(piece) = iter.next() {
        match piece {
            Piece::Words(text) => {
                let words = tokenize_words(&text);
                tokens.extend(words);
            }
            Piece::Redir(op) => {
                // Upstream's grammar requires a word after a redirection
                // operator; peek without holding the borrow across next().
                let target_text = match iter.peek() {
                    Some(Piece::Words(text)) => Some(text.clone()),
                    _ => None,
                };
                let target_text = match target_text {
                    Some(text) => {
                        let _ = iter.next();
                        text
                    }
                    None => return Err(ParseError::UnknownSyntax),
                };
                let mut target_words = tokenize_words(&target_text).into_iter();
                let target = target_words.next().unwrap_or_default();
                redirects.push(Redirect {
                    op: (*op).to_string(),
                    target,
                });
                // Lenient beyond the upstream grammar: keep any words that
                // followed the target as plain tokens instead of failing.
                tokens.extend(target_words);
            }
        }
    }

    Ok(Command {
        tokens,
        redirects,
        background: false,
    })
}

/// Python-shlex tokenization via the `shlex` crate, with a lenient
/// whitespace fallback for inputs `shlex` rejects (where Python would
/// raise ValueError).
fn tokenize_words(text: &str) -> Vec<String> {
    match shlex::split(text) {
        Some(words) => words,
        None => text.split_whitespace().map(str::to_string).collect(),
    }
}

/// Parse a command line into the top-level command/operator sequence.
///
/// Mirrors the 0.11.x parser: control characters are cleaned first, the
/// line is scanned at top level (quotes, backticks, `$(...)`, `${...}`
/// protect their contents), then each command segment is tokenized with
/// Python-shlex semantics and its redirects extracted.
pub fn parse(line: &str) -> Result<CommandAst, ParseError> {
    let cleaned = clean_input(line);
    if cleaned.trim().is_empty() {
        return Err(ParseError::Empty);
    }

    let scanned = scan_top_level(&cleaned).ok_or(ParseError::UnknownSyntax)?;
    if scanned.is_empty() {
        return Err(ParseError::Empty);
    }

    // Grammar rules validated against the Python original:
    if matches!(scanned[0], ScanToken::Op(_)) {
        return Err(ParseError::UnknownSyntax);
    }
    for pair in scanned.windows(2) {
        if matches!(pair[0], ScanToken::Op(_)) && matches!(pair[1], ScanToken::Op(_)) {
            return Err(ParseError::UnknownSyntax);
        }
    }
    if let Some(ScanToken::Op(op)) = scanned.last() {
        if matches!(*op, "&&" | "||" | "|") {
            return Err(ParseError::UnknownSyntax);
        }
    }
    // A bare `&` is only a background suffix; it may not be followed by
    // another token (upstream grammar: `ls & echo` fails to parse).
    for (idx, tok) in scanned.iter().enumerate() {
        if matches!(tok, ScanToken::Op("&")) && idx + 1 < scanned.len() {
            return Err(ParseError::UnknownSyntax);
        }
    }

    let mut segments: Vec<Segment> = Vec::new();
    let mut pending: Vec<String> = Vec::new();

    for tok in scanned {
        match tok {
            ScanToken::Segment(text) => pending.push(text),
            ScanToken::Op(op) => {
                if op == "&" {
                    // Enforced above: this is the last token.
                    let mut command = build_command(&pending.join(" "))?;
                    command.background = true;
                    segments.push(Segment {
                        command,
                        operator: None,
                    });
                    pending.clear();
                } else {
                    let operator = match op {
                        "&&" => Operator::AndAnd,
                        "||" => Operator::OrOr,
                        "|" => Operator::Pipe,
                        ";" => Operator::Semicolon,
                        _ => unreachable!("scanner emits &&, ||, |, ; or &"),
                    };
                    segments.push(Segment {
                        command: build_command(&pending.join(" "))?,
                        operator: Some(operator),
                    });
                    pending.clear();
                }
            }
        }
    }

    // A trailing `;` or `&` may leave nothing pending.
    if !pending.is_empty() {
        segments.push(Segment {
            command: build_command(&pending.join(" "))?,
            operator: None,
        });
    }

    if segments.is_empty() {
        // Unreachable given the checks above, but keep the contract total.
        return Err(ParseError::UnknownSyntax);
    }

    Ok(CommandAst { segments })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Seeded from upstream test/test_parser_module_unit.py ----

    #[test]
    fn parse_accepts_chained_command_with_quotes() {
        // Upstream: parser.parse('echo "hello world" && printf ok') is not
        // None and validate_command(parsed) is True.
        let parsed = parse("echo \"hello world\" && printf ok").expect("parses");
        assert!(parsed.validate());
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].command.name(), Some("echo"));
        assert_eq!(parsed.segments[0].command.args(), ["hello world".to_string()]);
        assert_eq!(parsed.segments[0].operator, Some(Operator::AndAnd));
        assert_eq!(parsed.segments[1].command.name(), Some("printf"));
        assert_eq!(parsed.segments[1].command.args(), ["ok".to_string()]);
    }

    #[test]
    fn parse_rejects_invalid_operator_sequence() {
        // Upstream: parser.parse("echo &&&& ls") is None.
        assert_eq!(parse("echo &&&& ls"), Err(ParseError::UnknownSyntax));
    }

    #[test]
    fn clean_input_removes_control_characters() {
        // Upstream: _clean_input("echo\x00ok\x1f\t\n") == "echook\t\n".
        assert_eq!(clean_input("echo\x00ok\x1f\t\n"), "echook\t\n");
    }

    #[test]
    fn validate_command_rejects_excessive_token_count() {
        // Upstream: 21 flattened tokens -> False, 20 -> True.
        let words: Vec<String> = (0..21).map(|i| i.to_string()).collect();
        let ast = CommandAst {
            segments: vec![Segment {
                command: Command {
                    tokens: words,
                    redirects: vec![],
                    background: false,
                },
                operator: None,
            }],
        };
        assert!(!ast.validate());

        let words20: Vec<String> = (0..20).map(|i| i.to_string()).collect();
        let ast20 = CommandAst {
            segments: vec![Segment {
                command: Command {
                    tokens: words20,
                    redirects: vec![],
                    background: false,
                },
                operator: None,
            }],
        };
        assert!(ast20.validate());
    }

    #[test]
    fn validate_command_rejects_overlong_token() {
        // Upstream: a 256-char token -> False, 255 -> True.
        let ast = CommandAst {
            segments: vec![Segment {
                command: Command {
                    tokens: vec!["x".repeat(256)],
                    redirects: vec![],
                    background: false,
                },
                operator: None,
            }],
        };
        assert!(!ast.validate());

        let ast255 = CommandAst {
            segments: vec![Segment {
                command: Command {
                    tokens: vec!["x".repeat(255)],
                    redirects: vec![],
                    background: false,
                },
                operator: None,
            }],
        };
        assert!(ast255.validate());
    }

    // ---- Grammar/operator rules replayed against the Python original ----

    #[test]
    fn parse_rejects_empty_and_blank_lines() {
        // Upstream grammar: '' and '   ' fail to parse (None).
        assert_eq!(parse(""), Err(ParseError::Empty));
        assert_eq!(parse("   "), Err(ParseError::Empty));
        assert_eq!(parse("\t\n"), Err(ParseError::Empty));
    }

    #[test]
    fn parse_allows_trailing_semicolon_and_background() {
        // Upstream: 'ls;' and 'ls &' parse.
        let parsed = parse("ls;").expect("trailing ; parses");
        assert_eq!(parsed.segments.len(), 1);
        assert_eq!(parsed.segments[0].operator, Some(Operator::Semicolon));

        let parsed = parse("ls &").expect("trailing & parses");
        assert_eq!(parsed.segments.len(), 1);
        assert!(parsed.segments[0].command.background);
        assert_eq!(parsed.segments[0].operator, None);
    }

    #[test]
    fn parse_rejects_ampersand_before_command() {
        // Upstream grammar: 'ls & echo' and 'echo & echo' fail (None);
        // bare & is only a background suffix.
        assert_eq!(parse("ls & echo"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("echo & echo"), Err(ParseError::UnknownSyntax));
    }

    #[test]
    fn parse_rejects_leading_and_adjacent_operators() {
        // Upstream: '&& ls', 'echo;;ls', 'echo ; ; ls' fail (None).
        assert_eq!(parse("&& ls"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("echo;;ls"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("echo ; ; ls"), Err(ParseError::UnknownSyntax));
        // Trailing && / || / | fail.
        assert_eq!(parse("ls &&"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("ls ||"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("ls |"), Err(ParseError::UnknownSyntax));
    }

    #[test]
    fn parse_keeps_quoted_operators_inside_segments() {
        // Upstream scanner test: 'echo "a&&b||c" && echo done' keeps the
        // quoted operators literal.
        let parsed = parse("echo \"a&&b||c\" && echo done").expect("parses");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].command.args(), ["a&&b||c".to_string()]);
        assert_eq!(parsed.segments[0].operator, Some(Operator::AndAnd));
    }

    #[test]
    fn parse_keeps_substitutions_and_expansions_unsplit() {
        // Upstream scanner tests: $(), nested $(), ${...:-a||b&&c} stay
        // in one segment; within a segment the words follow Python-shlex
        // tokenization (substitution text tokenizes like Python shlex).
        let parsed = parse("echo $(printf '%s' 'a|b') | wc -c").expect("parses");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(
            parsed.segments[0].command.args(),
            ["$(printf".to_string(), "%s".to_string(), "a|b)".to_string()]
        );
        assert_eq!(parsed.segments[0].operator, Some(Operator::Pipe));
        assert_eq!(parsed.segments[1].command.name(), Some("wc"));

        let parsed = parse("echo ${LSHELL_WORD:-a||b&&c} && echo done").expect("parses");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(
            parsed.segments[0].command.args(),
            ["${LSHELL_WORD:-a||b&&c}".to_string()]
        );
        assert_eq!(parsed.segments[0].operator, Some(Operator::AndAnd));
    }

    #[test]
    fn parse_rejects_unbalanced_quotes() {
        // Upstream scanner: 'echo "unterminated' -> None.
        assert_eq!(parse("echo \"unterminated"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("echo 'unterminated"), Err(ParseError::UnknownSyntax));
    }

    #[test]
    fn parse_models_redirections() {
        // Upstream keeps '2>&1' unsplit; the port models the redirect.
        let parsed = parse("echo hi >/tmp/out 2>&1").expect("parses");
        assert_eq!(parsed.segments.len(), 1);
        let cmd = &parsed.segments[0].command;
        assert_eq!(cmd.name(), Some("echo"));
        assert_eq!(cmd.args(), ["hi".to_string()]);
        assert_eq!(
            cmd.redirects,
            vec![
                Redirect {
                    op: ">".to_string(),
                    target: "/tmp/out".to_string(),
                },
                Redirect {
                    op: "2>".to_string(),
                    target: "&1".to_string(),
                },
            ]
        );

        // Separate target word.
        let parsed = parse("ls -la > out.txt").expect("parses");
        assert_eq!(
            parsed.segments[0].command.redirects,
            vec![Redirect {
                op: ">".to_string(),
                target: "out.txt".to_string(),
            }]
        );

        // A redirect with no target fails (upstream grammar requires one).
        assert_eq!(parse("ls >"), Err(ParseError::UnknownSyntax));
    }

    #[test]
    fn parse_does_not_treat_quoted_redirect_chars_as_redirects() {
        let parsed = parse("echo \">not a redirect\"").expect("parses");
        assert!(parsed.segments[0].command.redirects.is_empty());
        assert_eq!(
            parsed.segments[0].command.args(),
            [">not a redirect".to_string()]
        );
    }

    #[test]
    fn parse_tokenizes_with_python_shlex_semantics() {
        // Backslash escape joins the word (Python shlex).
        let parsed = parse(r"echo a\ b").expect("parses");
        assert_eq!(parsed.segments[0].command.args(), ["a b".to_string()]);
        // Single quotes keep contents literal.
        let parsed = parse("grep 'a|b' file").expect("parses");
        assert_eq!(parsed.segments[0].command.name(), Some("grep"));
        assert_eq!(parsed.segments[0].command.args(), ["a|b".to_string(), "file".to_string()]);
    }

    #[test]
    fn parse_chain_like_upstream_examples() {
        let parsed = parse(
            "tar -czf backup.tar.gz /home/user/data && mv backup.tar.gz /mnt/backup/ || echo \"Backup failed\"",
        )
        .expect("parses");
        assert_eq!(parsed.segments.len(), 3);
        assert_eq!(parsed.segments[0].operator, Some(Operator::AndAnd));
        assert_eq!(parsed.segments[1].operator, Some(Operator::OrOr));
        assert!(parsed.validate());
    }

    // ---- Corpus replay: expectations recorded from the Python original
    // (lshell 0.11.x, pyparsing parser + top-level scanner) run on this
    // host. Each line below was executed against the original first; the
    // expected result is the original's. Documented divergences are
    // marked inline. ----
    #[test]
    fn replay_corpus_against_recorded_original_outputs() {
        let ok = [
            "echo \"hello world\" && printf ok",
            "ls",
            "ls;",
            "ls &",
            "ls && ls",
            "ls; echo done",
            "ls | sort -u > errors.txt",
            "echo \"hello\" &",
            "grep 'a|b' file",
            "tar -czf backup.tar.gz /home/user/data && mv backup.tar.gz /mnt/backup/ || echo \"Backup failed\"",
            "find / -name \"*.py\" -print | xargs grep \"def \\\"test\\\"\"",
            "echo ${LSHELL_WORD:-a||b&&c} && echo done",
            "echo $(printf '%s' 'a|b') | wc -c",
            "echo $(printf '%s' \"$(echo a|tr a b)\") | wc -c",
            "echo \"a&&b||c\" && echo done",
            // Divergence (documented): upstream's pyparsing grammar rejects
            // '2>&1' forms, but upstream's own scanner keeps them whole and
            // its test suite requires that; the port models the redirect.
            "echo hi >/tmp/out 2>&1",
            // Divergence (documented): upstream grammar allows at most one
            // redirect and no words after its target; the port is lenient.
            "cmd > a b",
            "ls > out.txt",
            "echo \">not a redirect\"",
            "FOO=bar ls",
            "echo a\\ b",
            "echo\x00ok",
        ];
        for line in ok {
            assert!(parse(line).is_ok(), "expected Ok for {line:?}");
        }

        let err = [
            "",
            "   ",
            "&& ls",
            "echo;;ls",
            "echo ; ; ls",
            "echo &&&& ls",
            "echo & echo",
            "ls & echo",
            "ls &&",
            "ls ||",
            "ls |",
            "echo >",
            "echo \"unterminated",
            // Divergence (documented): upstream's pyparsing grammar tolerates
            // an unbalanced single quote as a plain word; upstream's scanner
            // (and this port) reject it.
            "echo 'unterminated",
        ];
        for line in err {
            assert!(
                parse(line).is_err(),
                "expected Err for {line:?} (got {:?})",
                parse(line)
            );
        }
    }

    // ---- No-panic contract on weird lines ----

    #[test]
    fn parse_never_panics_on_weird_lines() {
        let long_a = "a".repeat(1000);
        let long_x = "x ".repeat(500);
        let weird = [
            "",
            " ",
            "\u{0}\u{1}\u{1f}",           // all stripped -> empty
            "\\",                       // lone escape
            "\"",                      // lone quote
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
            long_a.as_str(),
            long_x.as_str(),
            "\t\r\n",
            "é中文😀 > 文件",
            "echo 'a' \"b\" `c` $(d) ${e}",
            "a&",
            "a &",
            "a &&& b",
            "a | | b",
        ];
        for line in weird {
            let _ = parse(line); // must not panic
        }
    }
}

