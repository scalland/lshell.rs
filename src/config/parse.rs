//! `lshell.conf` syntax parsing: section headers and `key : value` lines.
//!
//! Port of the upstream 0.11.1 config reader. Upstream loads `lshell.conf`
//! with `configparser.ConfigParser(interpolation=None)` (the stdlib parser;
//! see `checkconfig.py::get_global` / `get_config` and `policy.py`) and then
//! works off `parser.sections()` / `parser.items(section)`. This module
//! ports exactly that reading step into [`RawConfig`]: an ordered map of
//! section name -> `Vec<(key, value)>` covering the `[global]`, `[default]`,
//! `[grp:<name>]` and `[username]` header forms plus the `key : value` (and
//! `key = value`) line syntax.
//!
//! Scope (round-2 review split): RawConfig parsing ONLY. Value-schema
//! validation (`configschema.parse_config_value`) and precedence resolution
//! live in later cards (`resolve.rs`); the `Policy` struct is not defined
//! here.
//!
//! Fidelity notes (Python 3.12 `configparser`, the recorded original):
//! * sections keep insertion (file) order and their case; keys keep file
//!   order but are lowercased (stdlib default `optionxform = str.lower`);
//! * `[DEFAULT]` is special: it fills the defaults bucket, is not listed by
//!   `sections()`, and may repeat without error;
//! * delimiters are `:` or `=`; full-line comments start with `#` or `;`
//!   (inline comments are OFF); lines indented deeper than the current
//!   option continue its value (joined with '\n', rstripped);
//! * a strict parser rejects duplicate sections/options within one source;
//!   re-encountering a section/option from another source (include_dir)
//!   merges / overwrites instead;
//! * every malformed input yields a clean [`ParseError`] whose message
//!   matches the original exception's text exactly — never a panic.

use std::collections::HashSet;
use std::fmt;

/// Which upstream exception a [`ParseError`] corresponds to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// `configparser.MissingSectionHeaderError`
    MissingSectionHeader,
    /// `configparser.DuplicateSectionError`
    DuplicateSection,
    /// `configparser.DuplicateOptionError`
    DuplicateOption,
    /// `configparser.ParsingError` (one or more bogus lines)
    Parsing,
}

/// A clean parse failure carrying the upstream-matching message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    kind: ParseErrorKind,
    message: String,
}

impl ParseError {
    pub fn kind(&self) -> ParseErrorKind {
        self.kind
    }

    /// The message, byte-identical to `str(exception)` of the original.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ParseError {}

/// One parsed option: key and value parts (multi-line values are joined
/// with '\n' and rstripped at read time, like upstream
/// `_join_multiline_values`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    key: String,
    parts: Vec<String>,
}

impl Item {
    pub fn key(&self) -> &str {
        &self.key
    }
    pub fn value(&self) -> String {
        self.parts
            .join("\n")
            .trim_end_matches(is_py_space)
            .to_string()
    }
}

/// One parsed section, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    name: String,
    items: Vec<Item>,
}

impl Section {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn items(&self) -> &[Item] {
        &self.items
    }
    pub fn get(&self, key: &str) -> Option<String> {
        self.items
            .iter()
            .find(|it| it.key == key)
            .map(|it| it.value())
    }
}

/// Ordered map of section name -> items, plus the `[DEFAULT]` bucket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawConfig {
    sections: Vec<Section>,
    defaults: Vec<Item>,
}

impl RawConfig {
    /// Sections in file order (excludes `[DEFAULT]`, like `parser.sections()`).
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    pub fn get_section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    fn section_mut(&mut self, name: &str) -> Option<&mut Section> {
        self.sections.iter_mut().find(|s| s.name == name)
    }

    /// Contents of `[DEFAULT]`, in file order.
    pub fn defaults(&self) -> &[Item] {
        &self.defaults
    }

    pub fn is_empty(&self) -> bool {
        self.sections.is_empty() && self.defaults.is_empty()
    }
}

/// `True` for every character Python's `str.isspace()` / regex `\s` accept:
/// Unicode whitespace plus the C0 separators U+001C..U+001F.
fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `str.strip()` (both ends).
fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}

/// Python `str.rstrip()`.
fn py_rstrip(s: &str) -> &str {
    s.trim_end_matches(is_py_space)
}

/// `repr()` of a Python `str`, as embedded in the upstream error messages.
///
/// Python picks `'` unless the string contains `'` and no `"`; escapes
/// `\\`, `\n`, `\r`, `\t` and every C0 control / DEL as `\xNN` (lowercase
/// hex); all other characters (including non-ASCII printable ones) pass
/// through verbatim.
fn py_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// `'{0:2d}'` — right-aligned, width 2 (Python int format).
fn fmt_line_no(n: usize) -> String {
    format!("{:2}", n)
}

/// SECTCRE match: `\[(?P<header>.+)\]` anchored at the start, no end anchor;
/// `.` excludes '\n'; the header is greedy (so "[a] b]" has header "a] b").
fn match_section_header(value: &str) -> Option<&str> {
    let rest = value.strip_prefix('[')?;
    // Greedy `.+` then `\]`: the LAST ']' wins; `.+` needs one char, so a
    // bare "[]" cannot match.
    let close = rest.rfind(']')?;
    if close == 0 {
        return None;
    }
    Some(&rest[..close])
}

/// OPTCRE emulation: `(?P<option>.*?)\s*[:=]\s*(?P<value>.*)$` on a
/// stripped line. The lazy option group stops at the FIRST delimiter with
/// trailing whitespace absorbed by `\s*`, and the value is everything after
/// it (leading whitespace absorbed). Equivalent to splitting at the first
/// `:`/`=` and trimming: rstrip the key, strip the value.
fn split_option(value: &str) -> Option<(&str, &str)> {
    let i = value.find([':', '='])?;
    Some((&value[..i], &value[i + 1..]))
}

/// Mutable parsing state for one source (upstream `_read` locals).
struct SourceParser<'a> {
    config: &'a mut RawConfig,
    source: &'a str,
    /// Sections seen in THIS source (upstream `elements_added`; strict
    /// duplicate detection is per source, so include_dir merges are OK).
    seen_sections: HashSet<String>,
    /// `(section, key)` pairs seen in THIS source.
    seen_options: HashSet<(String, String)>,
    /// Current section name (upstream `sectname`).
    sectname: Option<String>,
    /// Current option (upstream `optname`); `None` after a section header
    /// or on a valueless key (Python falsy check).
    optname: Option<String>,
    /// Upstream `indent_level`: continuation lines must indent deeper.
    indent_level: usize,
    /// Non-fatal bogus lines, raised together at the end of the source.
    errors: Vec<(usize, String)>,
}

impl<'a> SourceParser<'a> {
    fn new(config: &'a mut RawConfig, source: &'a str) -> Self {
        Self {
            config,
            source,
            seen_sections: HashSet::new(),
            seen_options: HashSet::new(),
            sectname: None,
            optname: None,
            indent_level: 0,
            errors: Vec::new(),
        }
    }

    /// Append a raw part to the current option's value (upstream
    /// `cursect[optname].append(...)` for continuation / blank lines).
    fn append_part(&mut self, part: &str) {
        let (sec, key) = match (self.sectname.as_deref(), self.optname.as_deref()) {
            (Some(s), Some(k)) => (s, k),
            _ => return,
        };
        if sec == "DEFAULT" {
            if let Some(item) = self.config.defaults.iter_mut().find(|it| it.key == key) {
                item.parts.push(part.to_string());
            }
            return;
        }
        if let Some(section) = self.config.section_mut(sec) {
            if let Some(item) = section.items.iter_mut().find(|it| it.key == key) {
                item.parts.push(part.to_string());
            }
        }
    }

    /// Whether the current option exists and can take an empty-line part
    /// (upstream `cursect[optname] is not None`).
    fn current_option_exists(&self) -> bool {
        match (self.sectname.as_deref(), self.optname.as_deref()) {
            (Some(s), Some(k)) => match self.config.get_section(s) {
                Some(section) => section.items.iter().any(|it| it.key == k),
                None => self
                    .config
                    .defaults
                    .iter()
                    .any(|it| it.key == k),
            },
            _ => false,
        }
    }

    /// Store (or overwrite in place) `key = value` in the current section.
    fn set_option(&mut self, key: &str, value: String) {
        match self.sectname.as_deref() {
            Some("DEFAULT") => match self.config.defaults.iter_mut().find(|it| it.key == key) {
                Some(item) => item.parts = vec![value],
                None => self.config.defaults.push(Item { key: key.to_string(), parts: vec![value] }),
            },
            Some(sec) => {
                if let Some(section) = self.config.section_mut(sec) {
                    match section.items.iter_mut().find(|it| it.key == key) {
                        Some(item) => item.parts = vec![value],
                        None => section.items.push(Item { key: key.to_string(), parts: vec![value] }),
                    }
                }
            }
            None => {}
        }
    }

    /// Upstream section-header branch.
    fn handle_section(&mut self, header: &str, lineno: usize) -> Result<(), ParseError> {
        let sectname = header.to_string();
        if sectname == "DEFAULT" {
            // Upstream: `elif sectname == self.default_section` — the
            // defaults bucket; never tracked in elements_added, so repeated
            // [DEFAULT] headers merge silently.
        } else if self.config.get_section(&sectname).is_some() {
            // Reopening a section created in an earlier source: fine; in
            // THIS source the strict parser rejects it.
            if self.seen_sections.contains(&sectname) {
                return Err(ParseError {
                    kind: ParseErrorKind::DuplicateSection,
                    message: format!(
                        "While reading from {} [line {}]: section {} already exists",
                        py_repr(self.source),
                        fmt_line_no(lineno),
                        py_repr(&sectname)
                    ),
                });
            }
            self.seen_sections.insert(sectname.clone());
        } else {
            self.config.sections.push(Section {
                name: sectname.clone(),
                items: Vec::new(),
            });
            self.seen_sections.insert(sectname.clone());
        }
        // "So sections can't start with a continuation line"
        self.optname = None;
        self.sectname = Some(sectname);
        Ok(())
    }

    /// Upstream option-line branch. Returns `Err` only for the fatal,
    /// immediate strict duplicate-option error.
    fn handle_option(&mut self, value: &str, lineno: usize, raw_line: &str) -> Result<(), ParseError> {
        let (raw_key, raw_val) = match split_option(value) {
            Some(pair) => pair,
            None => {
                // No delimiter: non-fatal bogus line; upstream keeps the
                // previous option current, so we simply record and return.
                self.errors.push((lineno, py_repr(raw_line)));
                return Ok(());
            }
        };
        // Upstream: optname = optionxform(optname.rstrip()) — optionxform is
        // `str.lower` (Python 3.12 configparser default; sections are NOT
        // case-folded) — and optval = optval.strip().
        let key = py_rstrip(raw_key).to_lowercase();
        let optval = py_strip(raw_val);

        if key.is_empty() {
            // Upstream accumulates the error here but still stores the
            // option under the empty key and sets optname to "" (falsy),
            // which ends continuation/blank-line appending.
            self.errors.push((lineno, py_repr(raw_line)));
            self.set_option("", optval.to_string());
            self.optname = None;
            return Ok(());
        }

        let pair = (
            self.sectname.clone().unwrap_or_default(),
            key.to_string(),
        );
        if self.seen_options.contains(&pair) {
            return Err(ParseError {
                kind: ParseErrorKind::DuplicateOption,
                message: format!(
                    "While reading from {} [line {}]: option {} in section {} already exists",
                    py_repr(self.source),
                    fmt_line_no(lineno),
                    py_repr(&key),
                    py_repr(self.sectname.as_deref().unwrap_or(""))
                ),
            });
        }
        self.seen_options.insert(pair);
        self.set_option(&key, optval.to_string());
        self.optname = Some(key.to_string());
        Ok(())
    }
}

/// Parse one config source (one `lshell.conf` file's text) into `config`,
/// applying upstream merge semantics for sections already present.
fn parse_source(
    config: &mut RawConfig,
    source: &str,
    content: &str,
) -> Result<(), ParseError> {
    let mut st = SourceParser::new(config, source);
    // Upstream iterates `fp` (readlines semantics): lines keep their
    // trailing newline; a final line without one is still a line.
    for (idx, raw_line) in content.split_inclusive('\n').enumerate() {
        let lineno = idx + 1;

        // Full-line comments (# or ; after strip); inline comments are off.
        let line_stripped = py_strip(raw_line);
        if line_stripped.starts_with('#') || line_stripped.starts_with(';') {
            // value = "" with comment_start set: no empty-line append and
            // the continuation state is untouched.
            continue;
        }

        let value = py_strip(raw_line);
        if value.is_empty() {
            // Blank line: appended to the current value only when a live
            // option exists (upstream empty_lines_in_values, default on).
            if st.current_option_exists() {
                st.append_part("");
            }
            continue;
        }

        // Continuation line? (upstream NONSPACECRE on the RAW line)
        let cur_indent = match raw_line.char_indices().find(|(_, c)| !is_py_space(*c)) {
            Some((i, _)) => i,
            None => 0,
        };
        if st.sectname.is_some() && st.optname.is_some() && cur_indent > st.indent_level {
            st.append_part(value);
            continue;
        }

        st.indent_level = cur_indent;
        if let Some(header) = match_section_header(value) {
            st.handle_section(header, lineno)?;
            continue;
        }
        if st.sectname.is_none() {
            return Err(ParseError {
                kind: ParseErrorKind::MissingSectionHeader,
                message: format!(
                    "File contains no section headers.\nfile: {}, line: {}\n{}",
                    py_repr(source),
                    lineno,
                    py_repr(raw_line)
                ),
            });
        }
        st.handle_option(value, lineno, raw_line)?;
    }

    if !st.errors.is_empty() {
        let mut message =
            format!("Source contains parsing errors: {}", py_repr(source));
        for (lineno, line_repr) in &st.errors {
            message.push_str(&format!(
                "\n\t[line {}]: {}",
                fmt_line_no(*lineno),
                line_repr
            ));
        }
        return Err(ParseError {
            kind: ParseErrorKind::Parsing,
            message,
        });
    }
    Ok(())
}

/// Parse a single config source (one `lshell.conf` file's text).
///
/// `source` is the name recorded in error messages (upstream `fpname`,
/// e.g. the config file path).
pub fn parse_config(source: &str, content: &str) -> Result<RawConfig, ParseError> {
    let mut config = RawConfig::default();
    parse_source(&mut config, source, content)?;
    Ok(config)
}

/// Parse several sources in order into one `RawConfig`, like
/// `parser.read([configfile, *include_files])`: later sources merge into
/// earlier ones; strict duplicate checks are per source.
pub fn parse_sources(sources: &[(&str, &str)]) -> Result<RawConfig, ParseError> {
    let mut config = RawConfig::default();
    for (name, content) in sources {
        parse_source(&mut config, name, content)?;
    }
    Ok(config)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn items(config: &RawConfig, section: &str) -> Vec<(String, String)> {
        config
            .get_section(section)
            .map(|s| {
                s.items()
                    .iter()
                    .map(|it| (it.key().to_string(), it.value()))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn section_names(config: &RawConfig) -> Vec<String> {
        config
            .sections()
            .iter()
            .map(|s| s.name().to_string())
            .collect()
    }

    fn parse(text: &str) -> Result<RawConfig, ParseError> {
        parse_config("<conf>", text)
    }

    // -- section header forms -------------------------------------------

    #[test]
    fn all_section_header_forms() {
        let config = parse(
            "[global]\na : 1\n[default]\nb : 2\n[grp:wheel]\nc : 3\n[amy]\nd : 4\n",
        )
        .unwrap();
        assert_eq!(
            section_names(&config),
            vec!["global", "default", "grp:wheel", "amy"]
        );
        assert_eq!(items(&config, "grp:wheel"), vec![("c".into(), "3".into())]);
        assert_eq!(items(&config, "amy"), vec![("d".into(), "4".into())]);
    }

    #[test]
    fn section_header_edge_forms() {
        // Trailing junk after the header is ignored (no end anchor).
        let config = parse("[global] junk\na : 1\n").unwrap();
        assert_eq!(section_names(&config), vec!["global"]);
        // Greedy header: the LAST ']' closes it.
        let config = parse("[a] b]\nx : 1\n").unwrap();
        assert_eq!(section_names(&config), vec!["a] b"]);
        // Whitespace inside the header is kept verbatim.
        let config = parse("[ global ]\nx : 1\n").unwrap();
        assert_eq!(section_names(&config), vec![" global "]);
        // Section case is preserved; a bare "[]" is not a header.
        let config = parse("[GLOBAL]\nX : 1\n").unwrap();
        assert_eq!(section_names(&config), vec!["GLOBAL"]);
        assert_eq!(
            items(&config, "GLOBAL"),
            vec![("x".into(), "1".into())] // keys ARE lowercased
        );
        assert!(parse("[]\n").is_err());
    }

    // -- key : value lines ------------------------------------------------

    #[test]
    fn key_value_delimiters_and_whitespace() {
        let config = parse("[global]\nallowed : ls\nscp:0\ntimer = 5\nkey \t: v\n")
            .unwrap();
        assert_eq!(
            items(&config, "global"),
            vec![
                ("allowed".into(), "ls".into()),
                ("scp".into(), "0".into()),
                ("timer".into(), "5".into()),
                ("key".into(), "v".into()),
            ]
        );
    }

    #[test]
    fn value_stripping_and_colon_in_value() {
        let config = parse("[global]\nscp :\nmessages : {'ok': 'yes'}\nprompt : a = b\n")
            .unwrap();
        assert_eq!(
            items(&config, "global"),
            vec![
                ("scp".into(), "".into()),
                ("messages".into(), "{'ok': 'yes'}".into()),
                ("prompt".into(), "a = b".into()),
            ]
        );
    }

    #[test]
    fn backslash_is_not_an_escape() {
        // Upstream does no escape processing: the first ':' splits.
        let config = parse("[global]\na\\:b : c\n").unwrap();
        assert_eq!(
            items(&config, "global"),
            vec![("a\\".into(), "b : c".into())]
        );
    }

    #[test]
    fn comments_and_continuations() {
        let config =
            parse("# lead\n; also\n[global]\nv : a\n# mid\n  b\n\n  c\nw : 2\n")
                .unwrap();
        // Comment lines neither append nor break the continuation; a blank
        // line appends an empty part; join + rstrip per upstream.
        assert_eq!(items(&config, "global")[0].1, "a\nb\n\nc");
        assert_eq!(items(&config, "global")[1], ("w".into(), "2".into()));
    }

    #[test]
    fn continuation_indent_rules() {
        // Deeper than the option's own indent continues; equal or shallower
        // starts a new line (and errors if not an option).
        let config = parse("[global]\n  a : 1\n    b\n").unwrap();
        assert_eq!(items(&config, "global")[0].1, "1\nb");
        // A non-indented bogus line does not reset the current option.
        let err = parse("[global]\nv : a\nbad\n  b\n").unwrap_err();
        assert_eq!(err.kind(), ParseErrorKind::Parsing);
        assert!(err.message().contains("[line  3]"));
    }

    // -- malformed input: clean Err, upstream-matching messages -----------

    #[test]
    fn missing_section_header_error() {
        let err = parse("allowed : ls\n").unwrap_err();
        assert_eq!(err.kind(), ParseErrorKind::MissingSectionHeader);
        assert_eq!(
            err.message(),
            "File contains no section headers.\nfile: '<conf>', line: 1\n'allowed : ls\\n'"
        );
        // No trailing newline on the last line: repr has no \\n.
        let err = parse("oops").unwrap_err();
        assert_eq!(
            err.message(),
            "File contains no section headers.\nfile: '<conf>', line: 1\n'oops'"
        );
    }

    #[test]
    fn duplicate_section_error() {
        let err = parse("[global]\n[global]\n").unwrap_err();
        assert_eq!(err.kind(), ParseErrorKind::DuplicateSection);
        assert_eq!(
            err.message(),
            "While reading from '<conf>' [line  2]: section 'global' already exists"
        );
    }

    #[test]
    fn duplicate_option_error_is_case_insensitive_on_keys() {
        let err = parse("[global]\na : 1\nA : 2\n").unwrap_err();
        assert_eq!(err.kind(), ParseErrorKind::DuplicateOption);
        assert_eq!(
            err.message(),
            "While reading from '<conf>' [line  3]: option 'a' in section 'global' already exists"
        );
    }

    #[test]
    fn parsing_errors_accumulate() {
        let err = parse("[global]\nbad one\nbad two\nallowed : ls\n").unwrap_err();
        assert_eq!(err.kind(), ParseErrorKind::Parsing);
        assert_eq!(
            err.message(),
            "Source contains parsing errors: '<conf>'\n\t[line  2]: 'bad one\\n'\n\t[line  3]: 'bad two\\n'"
        );
        // Valueless delimiter lines are bogus too.
        let err = parse("[global]\n:\n").unwrap_err();
        assert_eq!(err.kind(), ParseErrorKind::Parsing);
        assert_eq!(
            err.message(),
            "Source contains parsing errors: '<conf>'\n\t[line  2]: ':\\n'"
        );
    }

    #[test]
    fn empty_and_blank_inputs() {
        assert!(parse("").unwrap().is_empty());
        assert!(parse("\n\n \n\t\n").unwrap().is_empty());
        assert!(parse("[global]\n").unwrap().sections().len() == 1);
    }

    // -- [DEFAULT] semantics ---------------------------------------------

    #[test]
    fn default_section_bucket() {
        let config =
            parse("[DEFAULT]\nprompt : $ \n[global]\nscp : 1\nprompt : /x\n")
                .unwrap();
        // DEFAULT is not listed as a section.
        assert_eq!(section_names(&config), vec!["global"]);
        // Section value wins over the default for the same key.
        assert_eq!(
            config.defaults(),
            &[Item {
                key: "prompt".into(),
                parts: vec!["$".into()]
            }]
        );
        assert_eq!(config.get_section("global").unwrap().get("prompt").unwrap(), "/x");
        // Repeated [DEFAULT] headers merge silently (strict parser excepted).
        let config = parse("[DEFAULT]\na : 1\n[DEFAULT]\nb : 2\n").unwrap();
        assert_eq!(config.defaults().len(), 2);
        assert!(config.sections().is_empty());
    }

    // -- multi-source merge (include_dir) semantics -----------------------

    #[test]
    fn sources_merge_and_overwrite_in_place() {
        let config = parse_sources(&[
            ("main", "[global]\na : 1\nb : 2\n"),
            ("include", "[global]\nb : nine\nc : 3\n[default]\nd : 4\n"),
        ])
        .unwrap();
        assert_eq!(section_names(&config), vec!["global", "default"]);
        // Overwritten in place: position of b preserved, c appended.
        assert_eq!(
            items(&config, "global"),
            vec![
                ("a".into(), "1".into()),
                ("b".into(), "nine".into()),
                ("c".into(), "3".into()),
            ]
        );
    }

    #[test]
    fn duplicate_checks_are_per_source() {
        // Same option in two sources: overwrite, no error.
        assert!(parse_sources(&[("a", "[global]\nx : 1\n"), ("b", "[global]\nx : 2\n")])
            .is_ok());
        // Same section in one source: error, with that source's name.
        let err = parse_sources(&[("a", "[global]\n"), ("b", "[global]\n[global]\n")])
            .unwrap_err();
        assert_eq!(err.kind(), ParseErrorKind::DuplicateSection);
        assert!(err.message().starts_with("While reading from 'b'"));
    }

    // -- hostile / fuzzed-style inputs: clean Err, never panic ------------

    #[test]
    fn hostile_inputs_never_panic() {
        let hostiles: Vec<String> = vec![
            "[".into(),
            "]".into(),
            "[[]]".into(),
            "[:".into(),
            "[=".into(),
            "\\".into(),
            ":\n".into(),
            "=\n".into(),
            ":::".into(),
            "===::=::".into(),
            "\u{7f}\n".into(),
            "\u{1c}\n".into(),
            "[global]\n\u{0}\n".into(),
            "[global]\n\x00 : \x00\n".into(),
            "[a\nb]\nx : 1\n".into(),
            format!("[global]\n{}\n", "a".repeat(10_000)),
            format!("[global]\n{} : 1\n", " ".repeat(10_000)),
            format!("{}x : 1\n", "  ".repeat(1_000)),
            format!("[global]\nx : {}\n  {}", "v".repeat(10_000), "w".repeat(10_000)),
            "[\u{1F600}]\nk\u{e9} : \u{1F600}\n".into(),
            "\u{e9}\u{301} : \n".into(),
            "[global]\n\u{0} : 1\n\u{0} : 2\n".into(),
            "\t[global]\n\t\tx : 1\n\t\t  y\n".into(),
            "[global]\r\nx : 1\r\n".into(),
            "\u{2028}\u{2029}\n[global]\nx : 1\n".into(),
            "#\n;\n[[[global]]]\nx : 1\n".into(),
            "[global]\n] : [\n".into(),
            "['a']\n\"k\" : 'v'\n".into(),
        ];
        for input in &hostiles {
            // Must either parse or return a clean Err -- never panic.
            let _ = parse(input);
        }
    }

    #[test]
    fn repr_matches_python_for_nasty_strings() {
        assert_eq!(py_repr("a'b\"c"), "'a\\'b\"c'");
        assert_eq!(py_repr("a\"b'c"), "'a\"b\\'c'");
        assert_eq!(py_repr("a\nb\tc\\d"), "'a\\nb\\tc\\\\d'");
        assert_eq!(py_repr("\u{0}\u{1f}\u{7f}"), "'\\x00\\x1f\\x7f'");
        assert_eq!(py_repr(""), "''");
        assert_eq!(py_repr("héllo"), "'héllo'");
        assert_eq!(fmt_line_no(1), " 1");
        assert_eq!(fmt_line_no(42), "42");
        assert_eq!(fmt_line_no(123), "123");
    }

    #[test]
    fn py_space_matches_python_isspace() {
        for c in [' ', '\t', '\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}', '\u{85}', '\u{a0}', '\u{2028}', '\u{2029}', '\u{1680}'] {
            assert!(is_py_space(c), "{c:?} should be Python whitespace");
        }
        for c in ['a', '0', '_', '\u{200b}'] {
            // NOTE: U+200B (zero-width space) is NOT whitespace for Python.
            assert!(!is_py_space(c), "{c:?} should not be");
        }
    }
}
