//! Command-line tokenization/parsing with upstream 0.11.x parser semantics.
//!
//! Port source: lshell 0.11.1 `lshell/parser.py` (`LshellParser`, the
//! pyparsing-based grammar at tag 0.11.1, commit eb1b136). Parity is
//! proven by replaying `corpus/parser_parity.jsonl` — recorded from the
//! pinned Python original on this host — through `tests/parser_parity.rs`.
//!
//! Observable parity key: **parse acceptance** (`Ok` vs `Err`, mirroring
//! upstream's `ParseResults` vs `None`). Token *text* is deliberately not
//! the parity key: per card P3 the port tokenizes words with the `shlex`
//! crate (Python-shlex quoting semantics), which strips quotes and
//! resolves backslash escapes, while the upstream grammar's `Word`
//! tokens keep the raw characters. `validate_command` is likewise kept
//! with the upstream *unit test* semantics (flat token count, 255-char
//! cap) and is not compared across representations. Both deviations are
//! noted in the card's parity coverage record.
//!
//! Grammar semantics pinned by the recorded corpus:
//!
//! * Control characters (ord < 32, except `\n`, `\r`, `\t`) are stripped
//!   before parsing (`_clean_input`).
//! * After cleaning, any character outside ASCII printable (0x20..=0x7e)
//!   plus `\t\n\r` fails the whole line (the grammar's `printables` is
//!   ASCII-only): `echo naïve` and `echo \x7f` are errors upstream.
//! * Top-level splitting happens at `&&`, `||`, `|` and `;`. A region is
//!   protected from splitting only when *terminated*: `'...'`, `"..."`
//!   (backslash escapes the next character inside both), `` `...` ``,
//!   `$(...)` (up to the first `)`), and `${word}` where `word` is
//!   `[A-Za-z0-9_]+`. Unterminated constructs are plain words, so
//!   operators inside them DO split (`echo "a && b` is two segments).
//! * Backslash is NOT an escape for the grammar: `echo \; ls` splits at
//!   `;` and `echo \&\& ls` fails.
//! * `&` is a background suffix inside a segment, never a separator:
//!   it may follow at least one word, occur at most once, and may be
//!   followed only by a single `redirect + target` (or nothing).
//!   `ls & echo`, `echo & & ls`, `a & b` fail; `echo &; ls`, `a &;`,
//!   `ls &> x` parse.
//! * Redirect operators inside a segment: `>`, `>>`, `<`, `>&` (a `>`
//!   glued to `&`). At most one redirect per segment, exactly one target
//!   word, and nothing after the target: `cmd > a b`, `a > b > c`,
//!   `ls >`, `echo hi >/tmp/out 2>&1` fail. Digits are word characters,
//!   so `ls 2> f` is word `2` + redirect `>` (upstream's flat form).
//! * Sequence rules: a line may not start with an operator, may not have
//!   adjacent operators, and may not end in `&&`, `||` or `|`. A single
//!   trailing `;` is a trailing semicolon (`ls;`, `echo; echo;`), not an
//!   operator without a command.
//!
//! This module is not wired into any runtime path yet; the shell only
//! switches to the ported pipeline behind the `cutover` feature flag
//! (D-T6), so merging this unit changes nothing at runtime.

/// Parse error, mirroring upstream's `None` outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// The (cleaned) line is empty or whitespace-only; the upstream
    /// grammar requires at least one command.
    Empty,
    /// Malformed syntax: non-ASCII content, leading or adjacent
    /// operators, dangling `&&`/`||`/`|`, bad background placement, or
    /// malformed redirects. Upstream message: "unknown syntax".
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

/// A redirection attached to a command. Upstream's `redirection_ops`
/// list also spells `2>`/`2>>`, but digits are word characters in the
/// grammar, so those always lex as word + `>`/`>>` (e.g. `ls 2> f` is
/// word `2`, redirect `>`, word `f`); only these forms occur here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// The redirection operator as written (`">"`, `">>"`, `"<"`, `">&"`).
    pub op: &'static str,
    /// The redirection target word (quotes resolved per shlex).
    pub target: String,
}

/// One command segment: tokenized words, an optional redirect and a
/// background flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// Tokenized words (quotes removed per Python-shlex semantics).
    pub tokens: Vec<String>,
    /// The single redirection found in this segment, if any.
    pub redirect: Option<Redirect>,
    /// True when the segment was backgrounded with `&`.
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
/// segment (`None` for the last segment).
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
    /// True when the line ended with a single trailing `;` (upstream's
    /// `trailing_semicolon`), which is not a command separator.
    pub trailing_semicolon: bool,
}

impl CommandAst {
    /// Upstream `validate_command`: reject more than 20 flattened tokens
    /// or any token longer than 255 characters (upstream unit-test
    /// semantics: flat token list, not nested groups).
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
            if let Some(redir) = &segment.command.redirect {
                count += 1;
                if redir.target.len() > MAX_TOKEN_LENGTH {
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
        if self.trailing_semicolon {
            count += 1;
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

/// Upstream grammar accepts only `printables` (ASCII) plus the
/// whitespace `_clean_input` keeps. Anything else (non-ASCII, DEL)
/// fails the parse.
fn is_grammar_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (' '..='\u{7e}').contains(&c)
}

/// A raw token from the top-level scan: a command segment (a raw char
/// range of `cleaned`, quotes and all) or a control operator.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ScanToken {
    Segment(usize, usize),
    Op(&'static str),
}

/// Push `chars[start..end]` as a segment token, trimmed of surrounding
/// whitespace (only the run between operators matters).
fn push_trimmed_segment(chars: &[char], start: usize, end: usize, tokens: &mut Vec<ScanToken>) {
    let mut s = start;
    let mut e = end;
    while s < e && chars[s].is_whitespace() {
        s += 1;
    }
    while e > s && chars[e - 1].is_whitespace() {
        e -= 1;
    }
    if s < e {
        tokens.push(ScanToken::Segment(s, e));
    }
}

/// Mark every character index inside a *terminated* protected region:
/// `'...'`, `"..."` (backslash escapes inside), `` `...` ``, `$(...)`
/// (up to the first `)`), `${word}` (`word` = `[A-Za-z0-9_]+`).
/// Unterminated openers protect nothing: the grammar's `Word` tokens
/// then swallow the characters literally.
fn protected_mask(chars: &[char]) -> Vec<bool> {
    let mut mask = vec![false; chars.len()];
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let mut end: Option<usize> = None;
        match c {
            '\'' | '"' => {
                // Backslash escapes the next character inside both quote
                // kinds (pyparsing quoted_string escChar); the escape and
                // the escaped char stay inside the region.
                let mut j = i + 1;
                while j < chars.len() {
                    if chars[j] == '\\' {
                        j += 2;
                        continue;
                    }
                    if chars[j] == c {
                        end = Some(j + 1);
                        break;
                    }
                    j += 1;
                }
            }
            '`' => {
                // SkipTo("`"): plain next backtick, no escapes.
                if let Some(j) = (i + 1..chars.len()).find(|&j| chars[j] == '`') {
                    end = Some(j + 1);
                }
            }
            '$' if chars.get(i + 1) == Some(&'(') => {
                // SkipTo(")"): up to the first ')', no nesting.
                if let Some(j) = (i + 2..chars.len()).find(|&j| chars[j] == ')') {
                    end = Some(j + 1);
                }
            }
            '$' if chars.get(i + 1) == Some(&'{') => {
                // var_expansion: ${ alnum/underscore word }
                let mut j = i + 2;
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                if j > i + 2 && chars.get(j) == Some(&'}') {
                    end = Some(j + 1);
                }
            }
            _ => {}
        }
        if let Some(end) = end {
            for slot in mask.iter_mut().take(end).skip(i) {
                *slot = true;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    mask
}

/// Port of the upstream grammar's top-level split: `&&`, `||`, `|`, `;`
/// outside protected regions. Backslash is not an escape; `&` is not a
/// separator (it is a background suffix handled inside a segment).
fn scan_top_level(chars: &[char], mask: &[bool]) -> Vec<ScanToken> {
    let mut tokens: Vec<ScanToken> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < chars.len() {
        if !mask[i] {
            let op: Option<&'static str> = if chars[i] == '&' && chars.get(i + 1) == Some(&'&') {
                Some("&&")
            } else if chars[i] == '|' && chars.get(i + 1) == Some(&'|') {
                Some("||")
            } else if chars[i] == '|' {
                Some("|")
            } else if chars[i] == ';' {
                Some(";")
            } else {
                None
            };
            if let Some(op) = op {
                push_trimmed_segment(chars, start, i, &mut tokens);
                tokens.push(ScanToken::Op(op));
                i += if matches!(op, "&&" | "||") { 2 } else { 1 };
                start = i;
                continue;
            }
        }
        i += 1;
    }
    push_trimmed_segment(chars, start, chars.len(), &mut tokens);
    tokens
}

/// A piece of a command segment: a run of words, a redirection operator
/// or a background `&`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Words(String),
    Redir(&'static str),
    Amp,
}

/// Split one raw segment into word runs, redirection operators and `&`
/// markers, honouring protected regions. Digits are word characters, so
/// `2>` lexes as word `2` + `>` (upstream's flat token form).
fn split_segment(chars: &[char], mask: &[bool]) -> Vec<Piece> {
    let mut pieces: Vec<Piece> = Vec::new();
    let mut current: Vec<char> = Vec::new();
    let mut i = 0usize;

    macro_rules! flush {
        () => {
            if !current.is_empty() {
                let text: String = current.drain(..).collect();
                if !text.trim().is_empty() {
                    pieces.push(Piece::Words(text));
                }
            }
        };
    }

    while i < chars.len() {
        if !mask[i] {
            let c = chars[i];
            let (piece, width) = if c == '&' {
                flush!();
                (Some(Piece::Amp), 1)
            } else if c == '>' {
                flush!();
                if chars.get(i + 1) == Some(&'>') {
                    (Some(Piece::Redir(">>")), 2)
                } else if chars.get(i + 1) == Some(&'&') {
                    (Some(Piece::Redir(">&")), 2)
                } else {
                    (Some(Piece::Redir(">")), 1)
                }
            } else if c == '<' {
                flush!();
                (Some(Piece::Redir("<")), 1)
            } else {
                (None, 1)
            };
            if let Some(piece) = piece {
                pieces.push(piece);
                i += width;
                continue;
            }
        }
        current.push(chars[i]);
        i += 1;
    }
    flush!();
    pieces
}

/// Python-shlex tokenization via the `shlex` crate, with a lenient
/// whitespace fallback for inputs `shlex` rejects (a trailing lone
/// backslash, an unterminated quote), so parsing never fails hard where
/// the upstream grammar kept the text as a plain word.
fn tokenize_words(text: &str) -> Vec<String> {
    match shlex::split(text) {
        Some(words) => words,
        None => text.split_whitespace().map(str::to_string).collect(),
    }
}

/// Build one command segment. Upstream grammar per segment:
/// `words* ('&')? (redirect word)?` — at most one background marker
/// (after at least one word), at most one redirect, exactly one target
/// word, and nothing after the target.
fn build_command(chars: &[char], mask: &[bool]) -> Result<Command, ParseError> {
    let mut tokens: Vec<String> = Vec::new();
    let mut background = false;
    let mut redirect: Option<Redirect> = None;

    /// What may legally follow the pieces seen so far.
    #[derive(PartialEq)]
    enum State {
        Start,      // words may follow
        AfterAmp,   // only a redirect may follow
        AfterRedir, // only the target word may follow
        AfterWord,  // nothing may follow
    }
    let mut state = State::Start;
    let mut pending_op: Option<&'static str> = None;

    for piece in split_segment(chars, mask) {
        match piece {
            Piece::Words(text) => {
                let words = tokenize_words(&text);
                match state {
                    State::Start => tokens.extend(words),
                    State::AfterRedir => {
                        if words.len() != 1 {
                            return Err(ParseError::UnknownSyntax);
                        }
                        let op = pending_op.expect("redirect op set with AfterRedir");
                        let target = words.into_iter().next().unwrap_or_default();
                        redirect = Some(Redirect { op, target });
                        state = State::AfterWord;
                    }
                    // Words after a background marker or after the target
                    // are not part of the upstream grammar.
                    State::AfterAmp | State::AfterWord => return Err(ParseError::UnknownSyntax),
                }
            }
            Piece::Amp => {
                // Background only directly after words; at most once.
                if background || state != State::Start || tokens.is_empty() {
                    return Err(ParseError::UnknownSyntax);
                }
                background = true;
                state = State::AfterAmp;
            }
            Piece::Redir(op) => {
                // One redirect, and only once a command word exists.
                if redirect.is_some() || tokens.is_empty() {
                    return Err(ParseError::UnknownSyntax);
                }
                pending_op = Some(op);
                state = State::AfterRedir;
            }
        }
    }

    if state == State::AfterRedir {
        // Redirect operator with no target word.
        return Err(ParseError::UnknownSyntax);
    }

    Ok(Command {
        tokens,
        redirect,
        background,
    })
}

/// Parse a command line into the top-level command/operator sequence.
///
/// Mirrors the 0.11.x grammar: control characters are cleaned first,
/// non-ASCII content is rejected, the line is split at top-level `&&`,
/// `||`, `|`, `;` (terminated quotes/substitutions protect their
/// contents), then each segment is checked against the command grammar
/// and tokenized with Python-shlex semantics.
pub fn parse(line: &str) -> Result<CommandAst, ParseError> {
    let cleaned = clean_input(line);
    if cleaned.trim().is_empty() {
        return Err(ParseError::Empty);
    }
    if !cleaned.chars().all(is_grammar_char) {
        return Err(ParseError::UnknownSyntax);
    }

    let chars: Vec<char> = cleaned.chars().collect();
    let mask = protected_mask(&chars);
    let scanned = scan_top_level(&chars, &mask);
    if scanned.is_empty() {
        return Err(ParseError::Empty);
    }

    // Sequence rules validated against the Python original:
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

    let n = scanned.len();
    let mut segments: Vec<Segment> = Vec::new();
    let mut current: Option<Command> = None;
    let mut trailing_semicolon = false;

    for (idx, tok) in scanned.iter().enumerate() {
        match tok {
            ScanToken::Segment(s, e) => {
                // Scanner output alternates segment/op, so `current` is
                // always None here; keep the contract total anyway.
                if current.is_some() {
                    return Err(ParseError::UnknownSyntax);
                }
                current = Some(build_command(&chars[*s..*e], &mask[*s..*e])?);
            }
            ScanToken::Op(op) => {
                if *op == ";" && idx + 1 == n {
                    // Single trailing ';': upstream trailing_semicolon.
                    trailing_semicolon = true;
                } else {
                    let operator = match *op {
                        "&&" => Operator::AndAnd,
                        "||" => Operator::OrOr,
                        "|" => Operator::Pipe,
                        ";" => Operator::Semicolon,
                        _ => unreachable!("scanner emits &&, ||, | or ;"),
                    };
                    let command = current.take().ok_or(ParseError::UnknownSyntax)?;
                    segments.push(Segment {
                        command,
                        operator: Some(operator),
                    });
                }
            }
        }
    }

    if let Some(command) = current {
        segments.push(Segment {
            command,
            operator: None,
        });
    }

    if segments.is_empty() {
        // Unreachable given the checks above, but keep the contract total.
        return Err(ParseError::UnknownSyntax);
    }

    Ok(CommandAst {
        segments,
        trailing_semicolon,
    })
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
        // Upstream unit test: 21 flat tokens -> False, 20 -> True.
        let words: Vec<String> = (0..21).map(|i| i.to_string()).collect();
        let ast = CommandAst {
            segments: vec![Segment {
                command: Command {
                    tokens: words,
                    redirect: None,
                    background: false,
                },
                operator: None,
            }],
            trailing_semicolon: false,
        };
        assert!(!ast.validate());

        let words20: Vec<String> = (0..20).map(|i| i.to_string()).collect();
        let ast20 = CommandAst {
            segments: vec![Segment {
                command: Command {
                    tokens: words20,
                    redirect: None,
                    background: false,
                },
                operator: None,
            }],
            trailing_semicolon: false,
        };
        assert!(ast20.validate());
    }

    #[test]
    fn validate_command_rejects_overlong_token() {
        // Upstream unit test: a 256-char token -> False, 255 -> True.
        let ast = CommandAst {
            segments: vec![Segment {
                command: Command {
                    tokens: vec!["x".repeat(256)],
                    redirect: None,
                    background: false,
                },
                operator: None,
            }],
            trailing_semicolon: false,
        };
        assert!(!ast.validate());

        let ast255 = CommandAst {
            segments: vec![Segment {
                command: Command {
                    tokens: vec!["x".repeat(255)],
                    redirect: None,
                    background: false,
                },
                operator: None,
            }],
            trailing_semicolon: false,
        };
        assert!(ast255.validate());
    }

    // ---- Grammar rules pinned by the recorded corpus ----

    #[test]
    fn parse_rejects_empty_and_blank_lines() {
        assert_eq!(parse(""), Err(ParseError::Empty));
        assert_eq!(parse("   "), Err(ParseError::Empty));
        assert_eq!(parse("\t\n"), Err(ParseError::Empty));
    }

    #[test]
    fn parse_rejects_non_ascii_content() {
        // Upstream grammar is ASCII-printables-only.
        assert_eq!(parse("echo naïve"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("echo \x7fdel"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("é中😀 > 文件"), Err(ParseError::UnknownSyntax));
    }

    #[test]
    fn parse_allows_trailing_semicolon_and_background() {
        // Upstream: 'ls;' and 'ls &' parse; the trailing ';' is a
        // trailing semicolon, not a separator.
        let parsed = parse("ls;").expect("trailing ; parses");
        assert_eq!(parsed.segments.len(), 1);
        assert_eq!(parsed.segments[0].operator, None);
        assert!(parsed.trailing_semicolon);

        let parsed = parse("ls &").expect("trailing & parses");
        assert_eq!(parsed.segments.len(), 1);
        assert!(parsed.segments[0].command.background);
        assert_eq!(parsed.segments[0].operator, None);

        let parsed = parse("echo; echo;").expect("two commands, trailing ;");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].operator, Some(Operator::Semicolon));
        assert!(parsed.trailing_semicolon);
    }

    #[test]
    fn parse_background_amp_is_a_suffix_not_a_separator() {
        // Upstream: bare & is a background suffix; only operators (or
        // nothing) may follow it.
        assert_eq!(parse("ls & echo"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("echo & echo"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("echo & & ls"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("a&b"), Err(ParseError::UnknownSyntax));

        let parsed = parse("echo &; ls").expect("background then ; parses");
        assert_eq!(parsed.segments.len(), 2);
        assert!(parsed.segments[0].command.background);
        assert_eq!(parsed.segments[0].operator, Some(Operator::Semicolon));

        let parsed = parse("ls &> x").expect("background + redirect parses");
        assert!(parsed.segments[0].command.background);
        assert_eq!(
            parsed.segments[0].command.redirect,
            Some(Redirect {
                op: ">",
                target: "x".to_string()
            })
        );
    }

    #[test]
    fn parse_rejects_leading_and_adjacent_operators() {
        // Upstream: '&& ls', 'echo;;ls', 'echo ; ; ls', '&', ';', '|'
        // and '&&' alone all fail.
        assert_eq!(parse("&& ls"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("echo;;ls"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("echo ; ; ls"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("ls &&"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("ls ||"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("ls |"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("&"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse(";"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("|"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("&&"), Err(ParseError::UnknownSyntax));
    }

    #[test]
    fn parse_protects_only_terminated_regions() {
        // Terminated regions protect their contents ...
        let parsed = parse("echo \"a&&b||c\" && echo done").expect("parses");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].command.args(), ["a&&b||c".to_string()]);
        assert_eq!(parsed.segments[0].operator, Some(Operator::AndAnd));

        // ... unterminated constructs are plain words, so operators
        // inside them DO split (upstream grammar semantics).
        let parsed = parse("echo \"a && b").expect("unterminated dq splits");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].command.args(), ["\"a".to_string()]);
        assert_eq!(parsed.segments[0].operator, Some(Operator::AndAnd));

        let parsed = parse("echo 'a | b").expect("unterminated sq splits");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].operator, Some(Operator::Pipe));

        let parsed = parse("echo `a ; b").expect("unterminated backtick splits");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].operator, Some(Operator::Semicolon));

        // $() and ${word} protect when terminated; ${} with anything
        // else does not (upstream var_expansion is ${alnum/underscore}).
        let parsed = parse("echo $(a|b) ; ls").expect("closed $() protects");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].operator, Some(Operator::Semicolon));

        let parsed = parse("echo ${a}b && ls").expect("${word} protects");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].operator, Some(Operator::AndAnd));

        let parsed = parse("echo ${a b} && ls").expect("${a b} does not protect");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].operator, Some(Operator::AndAnd));
    }

    #[test]
    fn parse_backslash_is_not_an_escape() {
        // Upstream grammar: backslash is an ordinary word character.
        let parsed = parse("echo \\; ls").expect("splits at ; despite backslash");
        assert_eq!(parsed.segments.len(), 2);
        assert_eq!(parsed.segments[0].operator, Some(Operator::Semicolon));
        assert_eq!(parse("echo \\&\\& ls"), Err(ParseError::UnknownSyntax));
    }

    #[test]
    fn parse_models_redirects_strictly() {
        // One redirect, one target word, nothing after the target.
        let parsed = parse("ls > out.txt").expect("parses");
        assert_eq!(
            parsed.segments[0].command.redirect,
            Some(Redirect {
                op: ">",
                target: "out.txt".to_string()
            })
        );

        let parsed = parse("a>b").expect("glued target parses");
        assert_eq!(
            parsed.segments[0].command.redirect,
            Some(Redirect {
                op: ">",
                target: "b".to_string()
            })
        );

        let parsed = parse("ls >&1").expect(">& form parses");
        assert_eq!(
            parsed.segments[0].command.redirect,
            Some(Redirect {
                op: ">&",
                target: "1".to_string()
            })
        );

        let parsed = parse("ls >> out.txt").expect(">> parses");
        assert_eq!(parsed.segments[0].command.redirect.as_ref().unwrap().op, ">>");

        let parsed = parse("ls < in.txt").expect("< parses");
        assert_eq!(parsed.segments[0].command.redirect.as_ref().unwrap().op, "<");

        // Digits are word characters: 'ls 2> f' is word 2 + redirect >.
        let parsed = parse("ls 2> err.txt").expect("parses");
        assert_eq!(parsed.segments[0].command.args(), ["2".to_string()]);
        assert_eq!(
            parsed.segments[0].command.redirect,
            Some(Redirect {
                op: ">",
                target: "err.txt".to_string()
            })
        );

        // Failures pinned by the corpus.
        assert_eq!(parse("ls >"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("echo >"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("cmd > a b"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("a > b > c"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("a>2 b"), Err(ParseError::UnknownSyntax));
        assert_eq!(parse("ls >a>b"), Err(ParseError::UnknownSyntax));
        assert_eq!(
            parse("echo hi >/tmp/out 2>&1"),
            Err(ParseError::UnknownSyntax)
        );
        assert_eq!(parse("ls > &1"), Err(ParseError::UnknownSyntax));
    }

    #[test]
    fn parse_quoted_redirect_chars_stay_words() {
        let parsed = parse("echo \">not a redirect\"").expect("parses");
        assert!(parsed.segments[0].command.redirect.is_none());
        assert_eq!(
            parsed.segments[0].command.args(),
            [">not a redirect".to_string()]
        );

        let parsed = parse("ls > \"a b\"").expect("quoted target parses");
        assert_eq!(
            parsed.segments[0].command.redirect,
            Some(Redirect {
                op: ">",
                target: "a b".to_string()
            })
        );
    }

    #[test]
    fn parse_tokenizes_with_python_shlex_semantics() {
        // Backslash escape joins the word (Python shlex), unlike the
        // upstream grammar's raw Word tokens (documented deviation).
        let parsed = parse(r"echo a\ b").expect("parses");
        assert_eq!(parsed.segments[0].command.args(), ["a b".to_string()]);
        // Single quotes keep contents literal.
        let parsed = parse("grep 'a|b' file").expect("parses");
        assert_eq!(parsed.segments[0].command.name(), Some("grep"));
        assert_eq!(
            parsed.segments[0].command.args(),
            ["a|b".to_string(), "file".to_string()]
        );
    }

    #[test]
    fn parse_env_assignments_are_words() {
        let parsed = parse("FOO=bar ls").expect("parses");
        assert_eq!(parsed.segments[0].command.name(), Some("FOO=bar"));
        let parsed = parse("FOO=bar").expect("assignment-only parses");
        assert_eq!(parsed.segments[0].command.name(), Some("FOO=bar"));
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

    // ---- No-panic contract on weird lines ----

    #[test]
    fn parse_never_panics_on_weird_lines() {
        let long_a = "a".repeat(1000);
        let long_x = "x ".repeat(500);
        let weird = [
            "",
            " ",
            "\u{0}\u{1}\u{1f}",
            "\\",
            "\"",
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
            "a&b",
            "ls >&1",
            "ls > &1",
            "ls 2>&1",
            "echo \\; ls",
        ];
        for line in weird {
            let _ = parse(line); // must not panic
        }
    }
}

