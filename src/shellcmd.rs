//! Interactive restricted-shell loop (P10): the ported `cmdloop`.
//!
//! Port source: lshell 0.11.1 `lshell/shellcmd.py` (the `ShellCmd` class:
//! cmdloop, prompt, exit/EOF/quit handling), `lshell/cli.py` (the outer
//! loop: Ctrl-C survival, timeout exit), `lshell/sec.py` (`warn_count`
//! counter semantics, `check_path` + the `_path_tokens_from_line` /
//! `_is_path_allowed` / `_format_path_for_message` subset), and
//! `lshell/utils.py` (`updateprompt` / `getpromptbase`).
//!
//! Observable interface (the recorded journey corpus, `corpus/cases/
//! journeys/`): an interactive PTY session driven by (argv + stdin) ->
//! (stdout/stderr transcript + exit code).
//!
//! # Wiring
//!
//! Cut-over (CEO decision 2026-12-24, D-T6): [`run_main`] — the interactive
//! session below — is the default build (`cutover` is a default cargo
//! feature). `--no-default-features` builds keep the phase-1 stub: version
//! banner, exit 0. The former `LSHELL_CUTOVER` env requirement was dropped
//! at cut-over.
//!
//! # Loop shape (upstream `cmdloop` / `onecmd` / `__getattr__`)
//!
//! 1. intro banner (unless empty), then per line:
//!    prompt -> read (rustyline on a TTY; plain stdin otherwise);
//! 2. native `do_*` commands: `exit`/`quit`/`EOF` (Ctrl-D) -> `do_exit`
//!    (`disable_exit` honoured; `EOF` writes the leading newline), `help`
//!    -> the sorted allowed list, columnized;
//! 3. everything else -> configured-alias expansion (`utils.get_aliases`
//!    subset, before authorization — upstream expands `g_line` before
//!    `cmd_parse_execute`) -> parse (`parser`) -> verdict (`authorizer`,
//!    strict-aware) -> path check (the `check_path` subset below) ->
//!    builtin dispatch (`builtins::dispatch`) or process execution
//!    (`executor::exec_cmd`);
//! 4. denials emit the exact upstream messages and decrement the session
//!    `warning_counter` via [`authorizer::apply_warning`]; below zero the
//!    session terminates with exit 1;
//! 5. Ctrl-C (SIGINT) at the prompt: the handler latches the interrupt,
//!    the pending read surfaces it, and the loop writes `\n` and re-prompts
//!    — upstream `cmdloop`'s `except KeyboardInterrupt` branch (journey-06
//!    exercises this byte-for-byte).
//!
//! # Recorded scope gaps (parity coverage notes)
//!
//! * `check_forbidden_chars` raw-line scan, `$(...)`/backquote recursion
//!   and `run_overssh` (SSH_CLIENT remote execution) are not ported here
//!   (the parser/authorizer cards record the same gaps);
//! * Ctrl-C while an external command is running is not replayed here:
//!   the port's handler is process-wide (the exec'd child resets it to
//!   default, so the child dies on SIGINT as upstream's does), but the
//!   Python side's KeyboardInterrupt-during-subprocess behaviour has no
//!   recorded case;
//! * multi-segment lines are authorized as a whole and executed as one
//!   `bash -c` line — no per-segment `&&`/`||` short-circuit or pipeline
//!   authorization (upstream engine `execute`); `&` background runs in the
//!   foreground (the executor card records the job-table gap);
//! * audit/JSON logging and `lshow` policy output are not ported
//!   (`lshow` prints nothing, retcode 0);
//! * the `timer` limit is enforced by a wall-clock thread (upstream
//!   SIGALRM raises in the main thread): same bytes on expiry, different
//!   interruption mechanics;
//! * `[grp:*]` sections are not consulted (the nix `user` feature is off;
//!   group resolution is a recorded gap) — `resolve()` runs with an empty
//!   group list.
#![cfg(feature = "cutover")]

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use std::process;

use crate::audit::{self, LogLevel, SessionConf};
use crate::authorizer::{self, Warning};
use crate::builtins::{self, BUILTINS_LIST, Conf, Context, Delegate, Outputs};
use crate::config::parse::{self, RawConfig};
use crate::config::resolve::{Policy, ResolveContext};
use crate::executor;
use crate::parser::{self, ParseError};

/// Upstream `variables.INTRO` (byte-identical).
pub const INTRO: &str =
    "You are in a limited shell.\nType '?' or 'help' to get the list of allowed commands";

/// Upstream `variables.HISTORY_FILE`.
const HISTORY_FILE: &str = ".lhistory";

/// Upstream default config path (`variables.configfile`, Linux system-wide).
/// Default-config search chain (CEO request, 2026-12-24): the port looks
/// for `/etc/lshell/lshell.conf` first, then `/etc/lshell.rs/lshell.conf`.
/// Upstream's single `/etc/lshell.conf` is deliberately not consulted —
/// this is a port-side default, not a parity item. When neither exists the
/// primary path is reported in the missing-config error.
const DEFAULT_CONFIG: &str = "/etc/lshell/lshell.conf";
const DEFAULT_CONFIG_FALLBACK: &str = "/etc/lshell.rs/lshell.conf";

/// The first existing candidate of the default-config search chain;
/// `None` when none exists (the caller then reports the primary).
fn first_existing(candidates: &[&'static str]) -> Option<&'static str> {
    candidates
        .iter()
        .copied()
        .find(|p| std::path::Path::new(p).exists())
}

/// Upstream `_SHELL_BUILTINS` membership (resolve.rs mirrors the list):
/// `_command_exists` accepts these without a PATH scan.
const SHELL_BUILTINS: [&str; 22] = [
    "bg", "break", "case", "cd", "continue", "eval", "exec", "exit", "fg", "if", "jobs", "kill",
    "login", "logout", "set", "shift", "stop", "suspend", "umask", "unset", "wait", "while",
];

// ---------------------------------------------------------------------------
// CLI and config scalar lookups (shellcmd scope: --config + --<param> overrides)
// ---------------------------------------------------------------------------

/// CLI options the loop needs: the config file and the `--<param> <value>`
/// overrides (upstream `CheckConfig(args)` applies them over the file),
/// plus the help/version flags upstream's getopt handles before the
/// config is read (`-h`/`--help` -> usage, exit 0; `--version`).
#[derive(Debug, Default, PartialEq, Eq)]
struct Cli {
    configfile: Option<String>,
    overrides: Vec<(String, String)>,
    help: bool,
    version: bool,
    /// An option upstream's getopt would reject (`GetoptError` ->
    /// "lshell: missing or unknown argument(s)" + usage, exit 1):
    /// unknown long/short options, or a `value`-taking option given
    /// without one.
    unknown: bool,
}

/// Upstream `variables.configparams` long-option names (pinned 0.11.1,
/// 47 entries). getopt validates every `--<name>` against this list;
/// anything else is an error. `config`/`help`/`version`/`log` are listed
/// for fidelity even though parse_cli special-cases their forms.
const CLI_PARAMS: [&str; 47] = [
    "config",
    "help",
    "version",
    "quiet",
    "log",
    "logpath",
    "loglevel",
    "logfilename",
    "syslogname",
    "allowed",
    "allowed_file_extensions",
    "forbidden",
    "sudo_commands",
    "warning_counter",
    "aliases",
    "messages",
    "intro",
    "prompt",
    "prompt_short",
    "timer",
    "path",
    "home_path",
    "env_path",
    "allowed_cmd_path",
    "env_vars",
    "env_vars_files",
    "scp",
    "scp_upload",
    "scp_download",
    "sftp",
    "overssh",
    "strict",
    "scpforce",
    "history_size",
    "history_file",
    "path_noexec",
    "umask",
    "allowed_shell_escape",
    "winscp",
    "disable_exit",
    "policy_commands",
    "include_dir",
    "security_audit_json",
    "max_sessions_per_user",
    "max_background_jobs",
    "command_timeout",
    "max_processes",
];

/// Upstream `variables.USAGE`, main block only: the `policy-show`,
/// `setup-system` and `harden-init` subcommand blocks are excluded scope
/// (root-only host-setup modules and the policy mode are not ported).
/// `utils.usage` writes it to stderr; the port keeps the stream and the
/// exit codes (`-h`/`--help` -> 0, missing config -> 1).
const USAGE: &str = concat!(
    "Usage: lshell.rs [OPTIONS]\n",
    "  --config <file>   : Config file location (default /etc/lshell/lshell.conf,\n",
    "                      then /etc/lshell.rs/lshell.conf)\n",
    "  --<param> <value> : where <param> is *any* config file parameter\n",
    "  --security_audit_json=<0|1> : Emit structured JSON/ECS security audit events\n",
    "  -h, --help        : Show this help message\n",
    "  --version         : Show version\n",
);

/// Parse the CLI surface upstream's `getopt.getopt(arguments, "hc:",
/// variables.configparams)` accepts (checkconfig.py `getoptions`), before
/// the config file is touched:
///
/// * `--config <file>` / `--config=<file>` (value realpath'd by the
///   caller, upstream `os.path.realpath`);
/// * `--log <path>` / `--log=<path>` — upstream maps this to **logpath**
///   (`conf["logpath"] = os.path.realpath(value)`), not to a `log` key;
/// * `--<param> <value>` and `--<param>=<value>` for any name in
///   `CLI_PARAMS` (upstream getopt's `configparams` long options);
/// * `-h`/`--help`, `--version`;
/// * `-c <value>` — the ssh command mode: excluded scope (not ported),
///   the flag and its value are skipped so nothing downstream misreads
///   them;
/// * everything else sets `unknown` (upstream `GetoptError` -> "lshell:
///   missing or unknown argument(s)" + usage, exit 1), including
///   value-taking options given without a value and unknown short
///   options. `--` ends option parsing (getopt semantics; the positional
///   `.lsh` script-mode arg is a recorded gap and stays ignored).
///
/// The subcommand forms (`policy-show` etc.) are excluded scope; they
/// arrive as positionals and are ignored here, as upstream's getopt
/// leaves them in `args` for the excluded modes to consume.
fn parse_cli(args: &[String]) -> Cli {
    let mut cli = Cli::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if let Some(rest) = arg.strip_prefix("--config=") {
            cli.configfile = Some(rest.to_string());
        } else if arg == "--config" {
            match args.get(i + 1) {
                Some(next) => {
                    cli.configfile = Some(next.clone());
                    i += 1;
                }
                // getopt "config=" requires a value.
                None => cli.unknown = true,
            }
        } else if arg == "-h" || arg == "--help" {
            cli.help = true;
        } else if arg == "--version" {
            cli.version = true;
        } else if let Some(rest) = arg.strip_prefix("--log=") {
            // upstream: conf["logpath"] = os.path.realpath(value)
            cli.overrides.push((
                "logpath".to_string(),
                builtins::py_realpath(Path::new(rest))
                    .to_string_lossy()
                    .into_owned(),
            ));
        } else if arg == "--log" {
            match args.get(i + 1) {
                Some(next) if !next.starts_with('-') => {
                    cli.overrides.push((
                        "logpath".to_string(),
                        builtins::py_realpath(Path::new(next))
                            .to_string_lossy()
                            .into_owned(),
                    ));
                    i += 1;
                }
                _ => cli.unknown = true,
            }
        } else if let Some(rest) = arg.strip_prefix("--") {
            // `--<key>[=<value>]` or `--<key> <value>`: validated against
            // the upstream configparams list; unknown names are errors.
            let (key, inline) = match rest.split_once('=') {
                Some((k, v)) => (k.to_lowercase(), Some(v.to_string())),
                None => (rest.to_lowercase(), None),
            };
            if !CLI_PARAMS.contains(&key.as_str()) {
                cli.unknown = true;
            } else if let Some(v) = inline {
                cli.overrides.push((key, v));
            } else if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') {
                    cli.overrides.push((key, next.clone()));
                    i += 1;
                    continue;
                }
                // getopt "param=" requires a value.
                cli.unknown = true;
            } else {
                cli.unknown = true;
            }
        } else if arg == "-c" {
            // ssh command mode: excluded scope (not ported). Skip the
            // flag and its value; upstream would set conf["ssh"].
            i += 2;
            continue;
        } else if arg.starts_with('-') {
            // unknown short option (upstream getopt shortopts are "hc:")
            cli.unknown = true;
        }
        i += 1;
    }
    cli
}

/// Effective scalar value of `key` across the section chain
/// (`[default]` then `[<username>]`; `[grp:*]` is a recorded gap), with
/// CLI overrides last (upstream `CheckConfig` precedence).
fn effective_scalar(raw: &RawConfig, username: &str, cli: &Cli, key: &str) -> Option<String> {
    let mut value = None;
    for section in ["default", username] {
        if let Some(section) = raw.get_section(section) {
            if let Some(item) = section.get(key) {
                value = Some(item.to_string());
            }
        }
    }
    for (k, v) in &cli.overrides {
        if k == key {
            value = Some(v.clone());
        }
    }
    value
}

/// Look up a scalar with `[global]` as the base section — upstream
/// `get_global` seeds the session conf from `[global]` — then `[default]`,
/// `[<username>]`, and CLI overrides (highest precedence). The audit keys
/// (`security_audit_json`, `logpath`, `logfilename`, `loglevel`,
/// `session_id`) are `[global]` keys upstream.
fn global_scalar(raw: &RawConfig, username: &str, cli: &Cli, key: &str) -> Option<String> {
    let mut value = None;
    for section in ["global", "default", username] {
        if let Some(section) = raw.get_section(section) {
            if let Some(item) = section.get(key) {
                value = Some(item.to_string());
            }
        }
    }
    for (k, v) in &cli.overrides {
        if k == key {
            value = Some(v.clone());
        }
    }
    value
}

/// Build the audit [`SessionConf`] from the resolved config (Q27): the
/// structured-logging switch, log directory/filename/level, and session
/// identity — all `[global]`-seeded scalars (see [`global_scalar`]).
/// `security_audit_json` is the upstream `int(...) == 1` check; `logpath`
/// is the log DIRECTORY; `logfilename` defaults to the username at emission
/// time; `loglevel` gates file emission; `session_id` defaults to "".
fn audit_conf(raw: &RawConfig, user: &str, cli: &Cli) -> SessionConf {
    let lookup = |key: &str| global_scalar(raw, user, cli, key);
    let mut audit = SessionConf::default();
    audit.security_audit_json = scalar_i32(lookup("security_audit_json").as_deref()) == 1;
    audit.logpath = lookup("logpath").map(PathBuf::from);
    audit.logfilename = lookup("logfilename").as_deref().map(|v| scalar_str(Some(v), ""));
    audit.loglevel = scalar_i32(lookup("loglevel").as_deref());
    audit.session_id = scalar_str(lookup("session_id").as_deref(), "");
    audit.username = user.to_string();
    audit
}

/// Python-`int`-ish parse for config scalars (bare or quoted).
fn scalar_i32(value: Option<&str>) -> i32 {
    match value {
        None => 0,
        Some(v) => {
            let t = v.trim();
            let t = t.trim_matches(|c| c == '\'' || c == '"');
            t.parse().unwrap_or(0)
        }
    }
}

/// Python-`str`-ish unquote for config scalars.
fn scalar_str(value: Option<&str>, default: &str) -> String {
    match value {
        None => default.to_string(),
        Some(v) => {
            let t = v.trim();
            let mut chars = t.chars();
            if let (Some(first), Some(last)) = (chars.next(), chars.next_back()) {
                if t.len() >= 2 && first == last && (first == '\'' || first == '"') {
                    return t[1..t.len() - 1].to_string();
                }
            }
            t.to_string()
        }
    }
}

// ---------------------------------------------------------------------------
// Aliases (upstream `utils.get_aliases` + the `aliases` dict-literal value)
// ---------------------------------------------------------------------------

/// Unescape a Python string-literal body the same way `config::resolve`
/// unescapes list elements (`\\`, `\'`, `\"`, `\n`, `\r`, `\t`; anything
/// else keeps the character without the backslash — the same noted
/// approximation). A local copy: resolve's helpers are private and this
/// card is confined to `src/shellcmd.rs`.
fn alias_unescape(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// A Python string literal (`'...'` or `"..."`), or `None` when the text
/// is not such a literal (an unescaped same quote inside would make
/// `ast.literal_eval` fail — reject it).
fn alias_string_literal(text: &str) -> Option<String> {
    let t = text.trim();
    if t.len() < 2 {
        return None;
    }
    let quote = t.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    if !t.ends_with(quote) {
        return None;
    }
    let body = &t[1..t.len() - quote.len_utf8()];
    if body.contains(quote) {
        return None;
    }
    Some(alias_unescape(body))
}

/// Parse the `aliases` config value — a Python dict *literal*
/// (`{'ll': 'ls -l'}`) — through the minimal string-key -> string-value
/// literal subset the loop needs (the value comes from
/// [`effective_scalar`], so user > group > default precedence and the CLI
/// overrides already apply). `None`/empty means no aliases (upstream
/// default `{}`); a malformed value fails closed to no aliases — the
/// same clean, panic-free behavior the other config scalars in this file
/// take (`scalar_i32` -> 0, `scalar_str` -> passthrough).
fn parse_alias_dict(value: Option<&str>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(raw) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return out;
    };
    let Some(inner) = raw.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return out;
    };
    // Split on top-level commas only (quoted literals may contain commas).
    let mut entries: Vec<&str> = Vec::new();
    let mut start = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quote.is_some() => escaped = true,
            q @ ('\'' | '"') if quote.is_none() => quote = Some(q),
            q @ ('\'' | '"') if quote == Some(q) => quote = None,
            ',' if quote.is_none() => {
                entries.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() {
        return out; // unterminated quote: malformed
    }
    if !inner.trim().is_empty() {
        entries.push(&inner[start..]);
    }
    for entry in &entries {
        // `key : value` — split at the first ':' outside the quotes.
        let mut split: Option<usize> = None;
        let mut quote: Option<u8> = None;
        let mut escaped = false;
        for (i, b) in entry.bytes().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' if quote.is_some() => escaped = true,
                b'\'' | b'"' if quote.is_none() => quote = Some(b),
                b'\'' | b'"' if quote == Some(b) => quote = None,
                b':' if quote.is_none() => {
                    split = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let Some(i) = split else {
            return out; // malformed entry: fail closed, no aliases
        };
        let Some(key) = alias_string_literal(&entry[..i]) else {
            return out;
        };
        let Some(value) = alias_string_literal(&entry[i + 1..]) else {
            return out;
        };
        out.push((key, value));
    }
    out
}

/// Upstream `utils.random_string(10)`: the 10-character placeholder from
/// `string.ascii_letters + string.digits` that `get_aliases` substitutes
/// for each alias key before the alias value goes in. A local xorshift64*
/// PRNG (seeded from the clock) keeps the crate dependency-free (D-T3
/// pins no rand crate); the placeholder is fully replaced before the
/// line leaves [`get_aliases`], so its exact value is unobservable —
/// only its unlikeliness of colliding with user input matters (the same
/// guarantee upstream's `random.choice` gives).
fn random_placeholder() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    static STATE: AtomicU64 = AtomicU64::new(0x243F_6A88_85A3_08D3);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let mut state = STATE.load(Ordering::Relaxed) ^ nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    if state == 0 {
        state = 0x9E37_79B9_7F4A_7C15;
    }
    let mut out = String::with_capacity(10);
    for _ in 0..10 {
        // xorshift64* step.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push(ALPHABET[(state % 62) as usize] as char);
    }
    STATE.store(state, Ordering::Relaxed);
    out
}

/// Upstream `utils.get_aliases` (pinned 0.11.1, `lshell/utils.py`
/// L48-76): replace every configured alias in `line`, in config order.
/// Each key matches as a whole token after the line start or a
/// `;`/`&&`/`||`/`|` separator (upstream regexes
/// `(^|;|&&|\|\||\|)\s*<re.escape(key)>([ ;&|]+|$)`); each match is
/// replaced by a unique random placeholder *before* the alias value is
/// substituted, so an expansion containing an alias name never
/// re-expands (upstream's recursion protection), and the scan loop
/// breaks when a substitution leaves the line unchanged (loop
/// protection). Finally the remaining `;;` collapse to `;`.
fn get_aliases(line: &str, aliases: &[(String, String)]) -> String {
    let mut line = line.to_string();
    for (key, value) in aliases {
        let escaped = regex::escape(key);
        let pattern = format!(r"(^|;|&&|\|\||\|)\s*{escaped}([ ;&\|]+|$)");
        let reg = match regex::Regex::new(&pattern) {
            Ok(reg) => reg,
            // `regex::escape` output is always a valid pattern;
            // unreachable, but fail closed rather than panic.
            Err(_) => continue,
        };
        let aliaskey = random_placeholder();
        while let Some(caps) = reg.captures(&line) {
            let Some(full) = caps.get(0) else {
                break;
            };
            let before = caps.get(1).map_or("", |m| m.as_str());
            let after = caps.get(2).map_or("", |m| m.as_str());
            let replacement = format!("{before} {aliaskey}{after}");
            let mut next = String::with_capacity(line.len() + replacement.len());
            next.push_str(&line[..full.start()]);
            next.push_str(&replacement);
            next.push_str(&line[full.end()..]);
            // Upstream: `if linesave == line: break` (loop protection).
            if next == line {
                break;
            }
            line = next;
        }
        line = line.replace(&aliaskey, value);
    }
    // Upstream: `for char in [";"]: line.replace(";;", ";")` — one
    // non-overlapping pass, exactly Rust's `str::replace`.
    line.replace(";;", ";")
}

// ---------------------------------------------------------------------------
// Session identity helpers (getpass.getuser / os.uname / euid)
// ---------------------------------------------------------------------------

/// `getpass.getuser()`: `LOGNAME`, `USER`, `LNAME`, `USERNAME`, then the
/// password database for the real uid.
fn username() -> String {
    for var in ["LOGNAME", "USER", "LNAME", "USERNAME"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    // SAFETY: getpwuid reads the password database; copy the name out.
    let pw = unsafe { nix::libc::getpwuid(nix::libc::getuid()) };
    if pw.is_null() {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) }
        .to_string_lossy()
        .into_owned()
}

/// `os.geteuid() == 0` (the prompt symbol `# ` vs `$ `).
fn is_root() -> bool {
    // SAFETY: geteuid is a bare syscall wrapper.
    let euid = unsafe { nix::libc::geteuid() };
    euid == 0
}

/// `os.uname()[1].split(".")[0]` — the hostname for the `%h` prompt slot.
fn hostname() -> String {
    if let Ok(v) = std::env::var("HOSTNAME") {
        if !v.is_empty() {
            return v.split('.').next().unwrap_or("").to_string();
        }
    }
    match std::fs::read_to_string("/proc/sys/kernel/hostname") {
        Ok(v) => v.trim().split('.').next().unwrap_or("").to_string(),
        Err(_) => "localhost".to_string(),
    }
}

/// `cmd.Cmd.columnize` (width 80), ported verbatim — `do_help` output.
fn columnize(list: &[String], out: &mut dyn Write) {
    if list.is_empty() {
        let _ = writeln!(out, "<empty>");
        return;
    }
    let size = list.len();
    if size == 1 {
        let _ = writeln!(out, "{}", list[0]);
        return;
    }
    let mut nrows = size;
    let mut ncols = 1;
    let mut colwidths = vec![0usize];
    'outer: for r in 1..size {
        let cols = size.div_ceil(r);
        let mut widths: Vec<usize> = Vec::new();
        let mut totwidth = -2i64;
        for col in 0..cols {
            let mut colwidth = 0;
            for row in 0..r {
                let i = row + r * col;
                if i >= size {
                    break;
                }
                colwidth = colwidth.max(list[i].chars().count());
            }
            totwidth += colwidth as i64 + 2;
            if totwidth > 80 {
                continue 'outer;
            }
            widths.push(colwidth);
        }
        nrows = r;
        ncols = cols;
        colwidths = widths;
        break;
    }
    for row in 0..nrows {
        let mut texts: Vec<String> = Vec::new();
        for col in 0..ncols {
            let i = row + nrows * col;
            texts.push(if i >= size { String::new() } else { list[i].clone() });
        }
        while texts.last().map(|t| t.is_empty()) == Some(true) {
            texts.pop();
        }
        let mut joined = String::new();
        for (col, text) in texts.iter().enumerate() {
            if col > 0 {
                joined.push_str("  ");
            }
            let width = colwidths.get(col).copied().unwrap_or(0);
            joined.push_str(&format!("{text:<width$}"));
        }
        let _ = writeln!(out, "{joined}");
    }
}

// ---------------------------------------------------------------------------
// The session: conf snapshot + loop state
// ---------------------------------------------------------------------------

/// What one loop iteration decided.
enum Action {
    /// Keep looping (re-print the prompt).
    Continue,
    /// `sys.exit(code)` — upstream `do_exit` / warning-limit termination.
    Exit(i32),
}

/// The runtime session: resolved policy plus the loop's mutable state
/// (upstream `ShellCmd.__init__` conf + `warning_counter`).
struct Session {
    policy: Policy,
    /// `conf["warning_counter"]` — decremented per counted violation.
    warning_counter: i32,
    /// `conf["strict"]` — allow-list-miss counting mode.
    strict: bool,
    /// `conf["aliases"]` — the ordered alias table (config order),
    /// expanded on each line before parsing (upstream `utils.get_aliases`
    /// in `ShellCmd.__getattr__`); empty = upstream's default `{}`.
    aliases: Vec<(String, String)>,
    /// `conf["intro"]`.
    intro: String,
    /// `conf["prompt"]` template (default `%u`).
    prompt_template: String,
    /// `conf.get("prompt_short")`.
    prompt_short: Option<i32>,
    /// `conf["disable_exit"]`.
    disable_exit: i32,
    /// `conf["timer"]` (seconds; 0 = off).
    timer: u32,
    /// Session identity for the prompt.
    user: String,
    host: String,
    /// Builtins' view of the runtime conf + job table + log sink.
    ctx: Context,
    /// Audit session config (the `conf` slice `audit::log_*` reads): the
    /// structured-logging switch, log directory/filename/level, and session
    /// identity, resolved from the config at session start (Q27).
    audit: SessionConf,
    /// `self.retcode` — last command's exit status (`$?` surface).
    retcode: i32,
    /// True when the session turned the tty's ECHO off and echoes input
    /// bytes itself (readline parity; see `disable_tty_echo`/`read_line`).
    tty_echo: bool,
}

impl Session {
    fn new(policy: Policy, raw: &RawConfig, cli: &Cli, user: String) -> Session {
        let lookup = |key: &str| effective_scalar(raw, &user, cli, key);
        let home_path = policy.path.home_path.clone();
        let allow = policy
            .path
            .allowed
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("|");
        let deny = policy
            .path
            .denied
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("|");
        let ctx = Context {
            conf: Conf {
                oldpwd: home_path.clone(),
                home_path: home_path.clone(),
                promptprint: String::new(),
                prompt: scalar_str(lookup("prompt").as_deref(), "%u").to_string(),
                prompt_short: lookup("prompt_short").as_deref().map(|v| scalar_i32(Some(v))),
                history_file: PathBuf::from(scalar_str(lookup("history_file").as_deref(), HISTORY_FILE)),
                path_allow: allow,
                path_deny: deny,
                sudo_commands: policy.sudo_commands.clone(),
                disable_exit: scalar_i32(lookup("disable_exit").as_deref()),
                limits: policy.limits,
            },
            history: Vec::new(),
            jobs: Vec::new(),
            logs: Vec::new(),
        };
        // Audit session config (Q27), resolved from the config at start.
        let audit = audit_conf(raw, &user, cli);
        Session {
            policy,
            warning_counter: scalar_i32(lookup("warning_counter").as_deref()),
            strict: scalar_i32(lookup("strict").as_deref()) != 0,
            aliases: parse_alias_dict(lookup("aliases").as_deref()),
            intro: scalar_str(lookup("intro").as_deref(), INTRO),
            prompt_template: scalar_str(lookup("prompt").as_deref(), "%u"),
            prompt_short: lookup("prompt_short").as_deref().map(|v| scalar_i32(Some(v))),
            disable_exit: scalar_i32(lookup("disable_exit").as_deref()),
            timer: scalar_i32(lookup("timer").as_deref()).max(0) as u32,
            user,
            host: hostname(),
            ctx,
            audit,
            retcode: 0,
            tty_echo: false,
        }
    }

    /// `utils.updateprompt(os.getcwd(), conf)`: `<base>:<path><symbol> `.
    fn update_prompt(&self) -> String {
        let promptbase = self
            .prompt_template
            .replace("%u", &self.user)
            .replace("%h", &self.host);
        let symbol = if is_root() { "# " } else { "$ " };
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::new());
        let home = &self.policy.path.home_path;
        let cwd_s = cwd.to_string_lossy();
        let home_s = home.to_string_lossy().into_owned();
        let current = if cwd == *home {
            "~".to_string()
        } else {
            match self.prompt_short {
                Some(1) => cwd
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| cwd_s.into_owned()),
                Some(2) => cwd_s.into_owned(),
                _ => {
                    if cwd_s.starts_with(home_s.as_str()) {
                        format!("~{}", &cwd_s[home_s.len()..])
                    } else {
                        cwd_s.into_owned()
                    }
                }
            }
        };
        format!("{promptbase}:{current}{symbol}")
    }

    // -- warnings / termination (sec.warn_count semantics) ----------------

    /// Emit one warning effect: every message to stderr, counter updated;
    /// `Some(1)` when the session terminates (upstream `sys.exit(1)`).
    fn apply(&mut self, warning: Warning) -> Option<i32> {
        let effect = authorizer::apply_warning(self.warning_counter, &warning);
        self.warning_counter = effect.counter;
        let stderr = io::stderr();
        let mut locked = stderr.lock();
        for message in &effect.messages {
            let _ = writeln!(locked, "{message}");
        }
        if effect.terminate {
            return Some(1);
        }
        None
    }

    /// Emit the audit line for a denial (Q27): upstream `warn_count` /
    /// `warn_unknown_syntax` log the primary message through the session
    /// logger — `log.critical` for counted warnings, `log.warning` for the
    /// uncounted unknown-syntax path. A MINIMAL ECS line carrying the exact
    /// message text the loop already produces. A silent no-op unless audit
    /// is enabled and `loglevel > 0`; the side effect is cutover-only.
    fn audit_denial(&self, message: &str, counted: bool) {
        let level = if counted {
            LogLevel::Critical
        } else {
            LogLevel::Warning
        };
        let _ = audit::log_runtime_message(&self.audit, message, level);
    }

    /// Upstream `warn_unknown_syntax`: strict counts (`unknown syntax`
    /// template, decrement); non-strict writes to stderr, counter intact.
    fn unknown_syntax(&mut self, command: &str) -> Option<i32> {
        if self.strict {
            // Strict: counted (`warn_count`) -> CRITICAL audit line (Q27).
            let message = format!("lshell: unknown syntax: {command}");
            self.audit_denial(&message, true);
            return self.apply(Warning::Counted(message));
        }
        // Non-strict (`warn_unknown_syntax`): WARNING audit line (Q27).
        let message = format!("lshell: unknown syntax: {command}");
        self.audit_denial(&message, false);
        let stderr = io::stderr();
        let mut locked = stderr.lock();
        let _ = writeln!(locked, "lshell: unknown syntax: {command}");
        self.retcode = 1;
        None
    }

    // -- native do_* commands (shellcmd.py) --------------------------------

    /// `do_exit`: EOF's leading newline, the (unported) stopped-jobs check,
    /// and `disable_exit`. `Some(0)` exits; `None` keeps the session.
    fn do_exit(&mut self, line: &str) -> Action {
        if line == "EOF" {
            let stdout = io::stdout();
            let mut locked = stdout.lock();
            let _ = writeln!(locked);
        }
        if self.disable_exit != 1 {
            return Action::Exit(0);
        }
        Action::Continue
    }

    /// `do_help`: the sorted, deduplicated allowed list, columnized.
    fn do_help(&mut self) {
        let mut names: Vec<String> = Vec::new();
        for name in &self.policy.allowed {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        names.sort();
        let stdout = io::stdout();
        let mut locked = stdout.lock();
        columnize(&names, &mut locked);
    }

    // -- the command loop (cmdloop / onecmd / __getattr__) -----------------

    /// One prompt-and-read iteration. Returns the loop action.
    fn step(&mut self) -> Action {
        let prompt = self.update_prompt();
        self.ctx.conf.promptprint = prompt.clone();

        // Read one line (cooked mode; see read_line docs).
        let line = match self.read_line(&prompt) {
            LineRead::Line(l) => l,
            LineRead::Eof => "EOF".to_string(),
            LineRead::Interrupted => {
                // Upstream cmdloop's `except KeyboardInterrupt` branch:
                // `self.stdout.write("\n")` (the tty's OPOST turns it
                // into CRLF), then `continue` — re-prompt with the same
                // promptprint; the session lives.
                let stdout = io::stdout();
                let mut locked = stdout.lock();
                let _ = writeln!(locked);
                drop(locked);
                return Action::Continue;
            }
        };
        if line != "EOF" && !line.trim().is_empty() {
            // readline semantics: the accepted line joins the history.
            self.ctx.history.push(line.clone());
        }

        let stripped = line.trim().to_string();
        if stripped.is_empty() {
            return Action::Continue; // upstream emptyline
        }
        if stripped.starts_with('#') {
            // Comment/shebang lines are ignored (onecmd, upstream 0.11.1).
            return Action::Continue;
        }

        // Native do_* surface (cmd.Cmd method resolution).
        let first = stripped.split_whitespace().next().unwrap_or("");
        match first {
            "exit" | "quit" => return self.do_exit(first),
            "EOF" => return self.do_exit("EOF"),
            "help" => {
                self.do_help();
                return Action::Continue;
            }
            "lshow" | "policy_show" => {
                // Policy diagnostics (Python `policy_mode`) are not ported;
                // recorded gap: no output, retcode 0.
                return Action::Continue;
            }
            _ => {}
        }

        // Engine path: expand configured aliases first (upstream
        // `utils.get_aliases` inside `ShellCmd.__getattr__`, before
        // `cmd_parse_execute` — authorization therefore sees the
        // expanded line), then parse -> verdict -> path ->
        // builtin/executor. No configured aliases: the raw line flows
        // through unchanged (pre-fix byte parity).
        let expanded;
        let engine_line: &str = if self.aliases.is_empty() {
            &line
        } else {
            expanded = get_aliases(&stripped, &self.aliases);
            &expanded
        };
        let ast = match parser::parse(engine_line) {
            Ok(ast) => ast,
            Err(ParseError::Empty) => return Action::Continue,
            Err(_) => {
                if let Some(code) = self.unknown_syntax(engine_line) {
                    return Action::Exit(code);
                }
                return Action::Continue;
            }
        };
        if !ast.validate() {
            if let Some(code) = self.unknown_syntax(engine_line) {
                return Action::Exit(code);
            }
            return Action::Continue;
        }

        let verdict = authorizer::verdict_with_strict(&ast, &self.policy, self.strict);
        if !verdict.allow {
            if let Some(warning) = verdict.warning.clone() {
                // Command-authorization denial (Q27): emit the audit line
                // with the exact warning text before applying the counter.
                let (message, counted) = match &warning {
                    Warning::Counted(m) => (m.clone(), true),
                    Warning::Uncounted(m) => (m.clone(), false),
                };
                self.audit_denial(&message, counted);
                if let Some(code) = self.apply(warning) {
                    return Action::Exit(code);
                }
            }
            return Action::Continue;
        }

        // Path check (check_path subset; upstream runs it inside
        // authorize_line, before builtins/execution — a denied line is
        // warned and NOT executed).
        match self.check_paths(&ast) {
            PathOutcome::Clean => {}
            PathOutcome::Warned => return Action::Continue,
            PathOutcome::Terminated(code) => return Action::Exit(code),
        }

        self.run_segment(&ast, engine_line)
    }

    /// Read one line, cooked mode (upstream `input(prompt)` + the
    /// terminal's own echo): the prompt goes to stdout, the line comes
    /// from stdin; an empty read is EOF (Ctrl-D / end-of-input), and a
    /// SIGINT-during-read surfaces as [`LineRead::Interrupted`] (the
    /// upstream KeyboardInterrupt branch).
    ///
    /// Recorded deviation: the card names rustyline, but its raw-mode
    /// rendering (bracketed-paste/sync-output escapes, line-clear and
    /// cursor moves) cannot reproduce the recorded corpus byte-for-byte
    /// — the corpus was recorded through the upstream cooked-mode echo.
    /// Byte parity wins; the rustyline seam stays available for the
    /// robustness card if the CEO accepts escape-sequence drift.
    ///
    /// The read is a raw `read(2)` loop (not `std::io::Read`, which
    /// retries EINTR internally): the interrupt must reach the loop so
    /// the Ctrl-C branch can fire.
    fn read_line(&mut self, prompt: &str) -> LineRead {
        let stdout = io::stdout();
        let mut locked = stdout.lock();
        let _ = write!(locked, "{prompt}");
        let _ = locked.flush();
        drop(locked);

        SIGINT_RECEIVED.store(false, Ordering::SeqCst);
        let mut buf: Vec<u8> = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            // SAFETY: fd 0 is this process's stdin; `byte` is a local
            // one-byte buffer.
            let n = unsafe {
                nix::libc::read(
                    0,
                    byte.as_mut_ptr().cast::<std::ffi::c_void>(),
                    1,
                )
            };
            if n < 0 {
                let errno = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(0);
                if errno == nix::libc::EINTR {
                    if SIGINT_RECEIVED.load(Ordering::SeqCst) {
                        return LineRead::Interrupted;
                    }
                    continue;
                }
                return LineRead::Eof;
            }
            if n == 0 {
                // EOF without a newline: upstream `input()` raises
                // EOFError here (a partial line is never delivered).
                return LineRead::Eof;
            }
            // readline parity: with the tty's ECHO off (see
            // `disable_tty_echo`), the port echoes each input byte itself
            // as it reads it. Signal characters (Ctrl-C) are consumed by
            // ISIG before the port ever sees them, so they are never
            // echoed — exactly as upstream's readline never echoes them.
            if self.tty_echo && byte[0] != b'\r' {
                let stdout = io::stdout();
                let mut locked = stdout.lock();
                let _ = locked.write_all(&byte[..n as usize]);
                let _ = locked.flush();
            }
            if byte[0] == b'\n' {
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                return LineRead::Line(String::from_utf8_lossy(&buf).into_owned());
            }
            buf.push(byte[0]);
        }
    }

    /// Builtin dispatch or external execution for an allowed line.
    /// Builtin dispatch or external execution for an allowed line.
    fn run_segment(&mut self, _ast: &crate::parser::CommandAst, line: &str) -> Action {
        let single = {
            let segment = &_ast.segments[0];
            _ast.segments.len() == 1
                && segment.operator.is_none()
                && !segment.command.background
        };

        let (executable, argument) = match builtins::parse_target(line) {
            Some(pair) => pair,
            // shlex ValueError: the engine's unknown-syntax path.
            None => {
                if let Some(code) = self.unknown_syntax(line) {
                    return Action::Exit(code);
                }
                return Action::Continue;
            }
        };

        // Assignment-only lines (VAR=VALUE ...): set the env (upstream
        // engine execute). FORBIDDEN_ENVIRON is denied; the port emits the
        // message once (upstream double-emission: recorded gap).
        if executable.is_empty() {
            if let Some(split) = shlex::split(line) {
                for token in split {
                    if let Some((name, value)) = token.split_once('=') {
                        if builtins::is_forbidden_env_name(name) {
                            let stderr = io::stderr();
                            let mut locked = stderr.lock();
                            let _ = writeln!(locked, "lshell: forbidden environment variable: {name}");
                            drop(locked);
                            self.retcode = 126;
                            return Action::Continue;
                        }
                        std::env::set_var(name, value);
                    }
                }
            }
            self.retcode = 0;
            return Action::Continue;
        }

        if single && BUILTINS_LIST.iter().any(|&b| b == executable) {
            let mut stdout = io::stdout();
            let mut stderr = io::stderr();
            let mut outputs = Outputs {
                out: &mut stdout,
                err: &mut stderr,
            };
            let outcome =
                builtins::dispatch(line, &executable, &argument, &mut self.ctx, &mut outputs);
            match outcome {
                builtins::Outcome::Done(rc) => {
                    self.retcode = rc;
                    return Action::Continue;
                }
                builtins::Outcome::Shell(Delegate::Exit) => return self.do_exit(&executable),
                builtins::Outcome::Shell(Delegate::Help) => {
                    self.do_help();
                    return Action::Continue;
                }
                builtins::Outcome::Shell(Delegate::Lshow) => return Action::Continue,
            }
        }

        // External command: existence check (upstream `_command_exists`,
        // single-segment lines), then the ported executor. Pipelines and
        // `&&`/`||` chains run as one `bash -c` line (per-segment
        // authorization is a recorded gap); `&` runs in the foreground
        // (the executor card's job-table gap).
        if single {
            if let Some(missing) = missing_executable(&executable) {
                let stderr = io::stderr();
                let mut locked = stderr.lock();
                let _ = writeln!(locked, "lshell: command not found: \"{missing}\"");
                drop(locked);
                self.retcode = 127;
                return Action::Continue;
            }
        }
        let outcome = executor::exec_cmd(line, &self.policy.limits, &[]);
        self.retcode = outcome.retcode;
        Action::Continue
    }

    /// Path check (`check_path` subset): every path-like token of the
    /// line (expanded, canonicalized, most-specific-prefix ACL), then the
    /// current directory (upstream: warn, then `chdir` home).
    fn check_paths(&mut self, ast: &crate::parser::CommandAst) -> PathOutcome {
        let allowed = self.policy.path.allowed.clone();
        let denied = self.policy.path.denied.clone();

        let mut tokens: Vec<String> = Vec::new();
        for segment in &ast.segments {
            let words = &segment.command.tokens;
            let mut index = 0;
            while index < words.len() && words[index].contains('=') && !words[index].starts_with('-') {
                index += 1;
            }
            if index >= words.len() {
                continue;
            }
            let command = &words[index];
            let args = &words[index + 1..];
            if command == "cd" {
                if let Some(target) = args.first() {
                    tokens.push(target.clone());
                }
                continue;
            }
            for arg in args {
                if looks_like_path_token(arg) {
                    tokens.push(arg.clone());
                }
            }
        }

        for item in &tokens {
            let candidates = expand_shell_wildcards(item);
            if candidates.is_empty() {
                // Upstream: no candidates -> fail closed on the raw token.
                return self.warn_path(item);
            }
            for candidate in &candidates {
                if !builtins::is_path_allowed(candidate, &allowed, &denied) {
                    return self.warn_path(&format_path_for_message(candidate));
                }
            }
        }

        // Current-directory check (upstream check_path tail): deny ->
        // warn, then chdir home (the prompt follows on the next loop).
        let cwd = std::env::current_dir().unwrap_or_default();
        let cwd = builtins::py_realpath(&cwd);
        let cwd_s = cwd.to_string_lossy().into_owned();
        if !builtins::is_path_allowed(&cwd_s, &allowed, &denied) {
            let message = format_path_for_message(&cwd_s);
            if let PathOutcome::Terminated(code) = self.warn_path(&message) {
                return PathOutcome::Terminated(code);
            }
            let home = self.policy.path.home_path.clone();
            let _ = std::env::set_current_dir(&home);
        }
        PathOutcome::Clean
    }

    /// `warn_count("path", payload)`: the `forbidden path` message,
    /// counted; terminated when the warning limit drops below zero.
    fn warn_path(&mut self, payload: &str) -> PathOutcome {
        let message = format!("lshell: forbidden path: \"{payload}\"");
        // Path denial (Q27): upstream `warn_count("path", ...)` logs the
        // primary message at CRITICAL; emit the audit line first.
        self.audit_denial(&message, true);
        match self.apply(Warning::Counted(message)) {
            Some(code) => PathOutcome::Terminated(code),
            None => PathOutcome::Warned,
        }
    }

    // MARKER_PART4
}

/// Upstream `sec._looks_like_path_token`.
fn looks_like_path_token(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    token.starts_with(['/', '.', '~'])
        || token.contains('/')
        || token.contains('\\')
        || token.chars().any(|c| matches!(c, '*' | '?' | '[' | ']'))
}

/// Upstream `sec._format_path_for_message`: directories get a trailing
/// slash in user-facing messages.
fn format_path_for_message(path: &str) -> String {
    if Path::new(path).is_dir() && !path.ends_with('/') {
        format!("{path}/")
    } else {
        path.to_string()
    }
}

/// Upstream `sec.MAX_WILDCARD_MATCHES`: a pattern matching more candidates
/// than this fails closed (memory-abuse guard).
const MAX_WILDCARD_MATCHES: usize = 4096;

/// Upstream `sec.MAX_BRACE_EXPANSIONS`: a brace pattern expanding to more
/// than this many strings is malformed (fail closed).
const MAX_BRACE_EXPANSIONS: usize = 256;

/// Upstream `sec._EXTGLOB_OPENERS`: extglob operators that Python's glob
/// cannot expand (fail closed on the whole item).
const EXTGLOB_OPENERS: [&str; 5] =["@(", "!(", "+(", "*(", "?("];

/// Upstream `sec.expand_shell_wildcards`: expand `~`/`$var`, then brace-
/// expand (fail closed when malformed or over the fan-out limit), then
/// glob each pattern against the filesystem with CPython `glob` semantics
/// (`recursive=True`, hidden files excluded unless the pattern component
/// starts with `.`), dedupe realpaths, and fail closed (empty result ->
/// the caller warns the raw token) when the fan-out exceeds
/// [`MAX_WILDCARD_MATCHES`] or an unescaped extglob appears.
fn expand_shell_wildcards(item: &str) -> Vec<String> {
    // `_safe_expand_path`: expanduser then expandvars.
    let expanded = builtins::py_expandvars(&builtins::py_expanduser(item));

    // `_expand_brace_patterns`: None (malformed / over limit) -> [].
    let patterns = match expand_brace_patterns(&expanded) {
        Some(p) => p,
        None => return Vec::new(),
    };

    let mut items: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for pattern in &patterns {
        // `_contains_unescaped_extglob`: fail closed on the whole item.
        if contains_unescaped_extglob(pattern) {
            return Vec::new();
        }
        let mut matched = false;
        for m in iglob(pattern, false, true) {
            matched = true;
            let resolved = builtins::py_realpath(Path::new(&m))
                .to_string_lossy()
                .into_owned();
            if !seen.contains(&resolved) {
                seen.push(resolved.clone());
                items.push(resolved);
            }
            if items.len() > MAX_WILDCARD_MATCHES {
                return Vec::new();
            }
        }
        if !matched {
            // No match: upstream falls back to the realpath of the raw
            // pattern (the ACL still sees it).
            let resolved = builtins::py_realpath(Path::new(pattern))
                .to_string_lossy()
                .into_owned();
            if !seen.contains(&resolved) {
                seen.push(resolved.clone());
                items.push(resolved);
            }
            if items.len() > MAX_WILDCARD_MATCHES {
                return Vec::new();
            }
        }
    }
    items
}

/// Upstream `sec._expand_brace_patterns`: shell-style brace expansion with
/// a fan-out limit; `None` when malformed or the expansion exceeds
/// [`MAX_BRACE_EXPANSIONS`].
fn expand_brace_patterns(pattern: &str) -> Option<Vec<String>> {
    let mut expanded: Vec<String> = Vec::new();
    brace_walk(pattern, &mut expanded)?;
    Some(expanded)
}

/// The `_walk` closure of `_expand_brace_patterns`: expand the first
/// expandable brace group recursively; `None` on malformed/limit.
fn brace_walk(current: &str, expanded: &mut Vec<String>) -> Option<()> {
    if expanded.len() >= MAX_BRACE_EXPANSIONS {
        return None;
    }
    match find_expandable_brace_group(current) {
        BraceGroup::None => {
            expanded.push(current.to_string());
            Some(())
        }
        BraceGroup::Malformed => None,
        BraceGroup::Found {
            start,
            end,
            options,
        } => {
            let prefix = &current[..start];
            let suffix = &current[end + 1..];
            for option in &options {
                let mut next = String::new();
                next.push_str(prefix);
                next.push_str(option);
                next.push_str(suffix);
                brace_walk(&next, expanded)?;
            }
            Some(())
        }
    }
}

/// One result of `_find_expandable_brace_group`.
enum BraceGroup {
    /// No expandable group: the pattern is literal.
    None,
    /// Malformed brace syntax (unmatched `{`/`}`, dangling escape).
    Malformed,
    /// The first expandable group (byte offsets into the pattern).
    Found {
        start: usize,
        end: usize,
        options: Vec<String>,
    },
}

/// Upstream `sec._find_expandable_brace_group`: the first `{...}` group
/// with more than one comma-separated option (byte offsets).
fn find_expandable_brace_group(pattern: &str) -> BraceGroup {
    let bytes = pattern.as_bytes();
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if c == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if c != b'{' {
            i += 1;
            continue;
        }
        let Some(end) = find_matching_brace(pattern, i) else {
            return BraceGroup::Malformed;
        };
        let body = &pattern[i + 1..end];
        let options = match split_brace_options(body) {
            Some(o) => o,
            None => return BraceGroup::Malformed,
        };
        if !options.is_empty() {
            return BraceGroup::Found {
                start: i,
                end,
                options,
            };
        }
        i = end + 1;
    }
    BraceGroup::None
}

/// Upstream `sec._find_matching_brace`: index of the `}` matching
/// `pattern[start] == '{'` (None when unbalanced).
fn find_matching_brace(pattern: &str, start: usize) -> Option<usize> {
    let bytes = pattern.as_bytes();
    let mut escaped = false;
    let mut depth = 0i32;
    let mut i = start;
    while i < bytes.len() {
        let c = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if c == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
            if depth < 0 {
                return None;
            }
        }
        i += 1;
    }
    None
}

/// Upstream `sec._split_brace_options`: split one brace body into
/// top-level comma-separated options; `None` when malformed (dangling
/// escape or unbalanced `{}`); empty vec when there is a single option.
fn split_brace_options(body: &str) -> Option<Vec<String>> {
    let mut options: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    let mut depth = 0i32;
    for c in body.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' => {
                current.push(c);
                escaped = true;
            }
            '{' => {
                current.push(c);
                depth += 1;
            }
            '}' => {
                if depth == 0 {
                    return None;
                }
                current.push(c);
                depth -= 1;
            }
            ',' if depth == 0 => {
                options.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }
    if escaped || depth != 0 {
        return None;
    }
    options.push(current);
    if options.len() <= 1 {
        return Some(Vec::new());
    }
    Some(options)
}

/// Upstream `sec._contains_unescaped_extglob`: an unescaped extglob
/// operator (`@(`, `!(`, `+(`, `*(`, `?(`) anywhere but the last byte.
fn contains_unescaped_extglob(pattern: &str) -> bool {
    let chars: Vec<char> = pattern.chars().collect();
    let mut escaped = false;
    for i in 0..chars.len().saturating_sub(1) {
        let c = chars[i];
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        let two: String = chars[i..i + 2].iter().collect();
        if EXTGLOB_OPENERS.contains(&two.as_str()) {
            return true;
        }
    }
    false
}

/// Upstream CPython `glob.iglob` (recursive=True) for one pattern, ported
/// from `glob._iglob`/`_glob1`/`_glob0`/`_glob2` with `root_dir=""`,
/// `dir_fd=None` and the `dironly` flag threaded through the recursion.
/// Returns the matched pathnames in glob's order (directory listing order
/// preserved per component).
fn iglob(pathname: &str, dironly: bool, recursive: bool) -> Vec<String> {
    let (dirname, basename) = py_path_split(pathname);
    if !has_magic(pathname) {
        if !basename.is_empty() {
            if lexists(pathname) {
                return vec![pathname.to_string()];
            }
        } else if isdir(&dirname) {
            // Patterns ending with a slash match only directories.
            return vec![pathname.to_string()];
        }
        return Vec::new();
    }
    if dirname.is_empty() {
        if recursive && basename == "**" {
            return glob2("", dironly);
        }
        return glob1("", &basename, dironly);
    }
    // A magic dirname recurses with dironly=true (directories only).
    let dirs: Vec<String> = if has_magic(&dirname) {
        iglob(&dirname, true, recursive)
    } else {
        vec![dirname.clone()]
    };
    let mut out: Vec<String> = Vec::new();
    for d in dirs {
        // root_dir is "" throughout: _join("", d) == d.
        let names: Vec<String> = if has_magic(&basename) {
            if recursive && basename == "**" {
                glob2(&d, dironly)
            } else {
                glob1(&d, &basename, dironly)
            }
        } else {
            glob0(&d, &basename)
        };
        for name in names {
            out.push(path_join(&d, &name));
        }
    }
    out
}

/// `glob._glob1`: list `dirname`, drop hidden names unless the pattern
/// component is hidden, then fnmatch-filter (order preserved).
fn glob1(dirname: &str, pattern: &str, dironly: bool) -> Vec<String> {
    let mut names = list_dir(dirname, dironly);
    if !is_hidden(pattern) {
        names.retain(|n| !is_hidden(n));
    }
    names.retain(|n| fnmatch_match(pattern, n));
    names
}

/// `glob._glob0`: a literal basename — exists? (or, empty basename: the
/// dirname itself is a directory?).
fn glob0(dirname: &str, basename: &str) -> Vec<String> {
    if !basename.is_empty() {
        if lexists(&path_join(dirname, basename)) {
            return vec![basename.to_string()];
        }
        Vec::new()
    } else if isdir(dirname) {
        vec![basename.to_string()]
    } else {
        Vec::new()
    }
}

/// `glob._glob2` for the `**` pattern: the current directory (empty
/// string) plus every name recursively (hidden names excluded).
fn glob2(dirname: &str, dironly: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if dirname.is_empty() || isdir(dirname) {
        out.push(String::new());
    }
    for x in rlist_dir(dirname, dironly) {
        out.push(x.clone());
        let path = if dirname.is_empty() {
            x.clone()
        } else {
            path_join(dirname, &x)
        };
        for y in rlist_dir(&path, dironly) {
            out.push(path_join(&x, &y));
        }
    }
    out
}

/// `glob._rlistdir`: every (non-hidden) name under `dirname`, recursively,
/// as relative pathnames.
fn rlist_dir(dirname: &str, dironly: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in list_dir(dirname, dironly) {
        if is_hidden(&name) {
            continue;
        }
        out.push(name.clone());
        let path = if dirname.is_empty() {
            name.clone()
        } else {
            path_join(dirname, &name)
        };
        for y in rlist_dir(&path, dironly) {
            out.push(path_join(&name, &y));
        }
    }
    out
}

/// `glob._listdir`/`_iterdir`: directory entries (directories only when
/// `dironly`); an unreadable directory yields nothing.
fn list_dir(dirname: &str, dironly: bool) -> Vec<String> {
    let target = if dirname.is_empty() { "." } else { dirname };
    let Ok(entries) = std::fs::read_dir(target) else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        // `entry.is_dir()` follows symlinks (CPython's scandir entry).
        if !dironly || entry.metadata().is_ok_and(|m| m.is_dir()) {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names
}

/// `glob.has_magic`: any of `*`, `?`, `[`.
fn has_magic(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

/// `glob._ishidden`: a leading dot.
fn is_hidden(path: &str) -> bool {
    path.starts_with('.')
}

/// `glob._lexists`: lstat succeeds (a dangling symlink counts).
fn lexists(path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// `glob._isdir`: stat succeeds and it is a directory.
fn isdir(path: &str) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_dir())
}

/// `glob._join`: join two path fragments (empty side wins).
fn path_join(a: &str, b: &str) -> String {
    if a.is_empty() || b.is_empty() {
        if a.is_empty() {
            b.to_string()
        } else {
            a.to_string()
        }
    } else {
        format!("{a}/{b}")
    }
}

/// `posixpath.split`: split at the last `/`; trailing separators are
/// stripped from the head unless the head is all separators.
fn py_path_split(p: &str) -> (String, String) {
    let i = match p.rfind('/') {
        Some(i) => i + 1,
        None => 0,
    };
    let head = &p[..i];
    let tail = &p[i..];
    if !head.is_empty() && head.chars().all(|c| c == '/') {
        (head.to_string(), tail.to_string())
    } else if head.is_empty() {
        (String::new(), tail.to_string())
    } else {
        (head.trim_end_matches('/').to_string(), tail.to_string())
    }
}

/// `fnmatch` semantics for one pathname component (case-sensitive, as
/// `fnmatch.filter` uses `fnmatchcase` on POSIX): `*` any sequence, `?`
/// one character, `[seq]` a character set (`!` negation — `^` is literal,
/// as in fnmatch — `a-z` ranges, `]` literal when first), every other
/// character literal — including `\` (fnmatch has no escape character).
fn fnmatch_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    fm_eval(&p, 0, &t, 0)
}

/// The recursive core of `fnmatch_match`.
fn fm_eval(p: &[char], pi: usize, t: &[char], ti: usize) -> bool {
    if pi == p.len() {
        return ti == t.len();
    }
    match p[pi] {
        '*' => {
            let mut i = ti;
            loop {
                if fm_eval(p, pi + 1, t, i) {
                    return true;
                }
                if i >= t.len() {
                    return false;
                }
                i += 1;
            }
        }
        '?' => ti < t.len() && fm_eval(p, pi + 1, t, ti + 1),
        '[' => {
            if ti >= t.len() {
                return false;
            }
            match parse_fm_set(p, pi) {
                Some((set, next)) => set.contains(t[ti]) && fm_eval(p, next, t, ti + 1),
                // Unterminated `[`: fnmatch translates a literal `\[`.
                None => t[ti] == '[' && fm_eval(p, pi + 1, t, ti + 1),
            }
        }
        c => ti < t.len() && t[ti] == c && fm_eval(p, pi + 1, t, ti + 1),
    }
}

/// One parsed `[seq]`: which characters match and the index just past
/// the closing `]`.
struct FmSet {
    negate: bool,
    items: Vec<FmSetItem>,
}

/// One element of a character set: a single character or a range.
enum FmSetItem {
    Char(char),
    Range(char, char),
}

impl FmSet {
    fn contains(&self, c: char) -> bool {
        let mut hit = self.items.iter().any(|item| match item {
            FmSetItem::Char(x) => *x == c,
            FmSetItem::Range(a, b) => *a <= c && c <= *b,
        });
        if self.negate {
            hit = !hit;
        }
        hit
    }
}

/// Parse `[seq]` starting at `p[start] == '['`; `None` when unterminated
/// (fnmatch then treats `[` as literal). Follows fnmatch.translate: only
/// `!` right after `[` negates (`^` is literal, as in fnmatch); a `]` in
/// first position is literal; `-` between two characters is a range.
fn parse_fm_set(p: &[char], start: usize) -> Option<(FmSet, usize)> {
    let mut i = start + 1;
    let mut negate = false;
    if i < p.len() && p[i] == '!' {
        negate = true;
        i += 1;
    }
    if i < p.len() && p[i] == ']' {
        i += 1; // literal `]` in first position
    }
    let body_start = i;
    while i < p.len() && p[i] != ']' {
        i += 1;
    }
    if i >= p.len() {
        return None; // no closing `]`
    }
    // p[i] == ']': the set body is p[body_start..i].
    let mut items: Vec<FmSetItem> = Vec::new();
    let mut j = body_start;
    while j < i {
        // A `-` between two characters forms a range; a leading or
        // trailing `-` is a literal (fnmatch/RE set semantics).
        if j + 2 < i && p[j + 1] == '-' {
            items.push(FmSetItem::Range(p[j], p[j + 2]));
            j += 3;
        } else {
            items.push(FmSetItem::Char(p[j]));
            j += 1;
        }
    }
    Some((FmSet { negate, items }, i + 1))
}

/// The `check_paths` outcome: the line is clean, was warned (and must
/// NOT execute), or terminated the session.
enum PathOutcome {
    Clean,
    Warned,
    Terminated(i32),
}

/// One `read_line` outcome.
enum LineRead {
    Line(String),
    Eof,
    /// SIGINT arrived while the prompt was pending: upstream's
    /// `except KeyboardInterrupt` branch (write `\n`, re-prompt).
    Interrupted,
}

/// Ctrl-C latch: the SIGINT handler only sets this (a single atomic store —
/// async-signal-safe); `read_line` checks it when a read returns EINTR.
/// Upstream equivalent: the CPython-level KeyboardInterrupt raised inside
/// `input()`, caught by `cmdloop`/`cli.py`.
static SIGINT_RECEIVED: AtomicBool = AtomicBool::new(false);

/// The SIGINT handler: latch the interrupt, nothing else. The disposition
/// resets to default across `exec`, so an exec'd child still dies on
/// Ctrl-C exactly as upstream's does.
extern "C" fn on_sigint(_signum: nix::libc::c_int) {
    SIGINT_RECEIVED.store(true, Ordering::SeqCst);
}

/// Put the tty in the port's echo mode, returning the previous termios
/// for restoration: ECHO **off** (the kernel echoes nothing), ISIG on
/// (Ctrl-C raises SIGINT, never echoed), ICANON/IEXTEN untouched.
///
/// Why: upstream runs under GNU readline, which puts the tty in
/// non-canonical, non-echoing mode — readline echoes the line itself and
/// never echoes Ctrl-C (ISIG consumes it before readline sees it). The
/// port reads cooked (recorded deviation, see `read_line`), so the kernel
/// would echo the input — including a raw `\x03` for Ctrl-C — and the
/// transcript would diverge from the recorded journey. With ECHO off the
/// kernel echoes nothing; the port echoes each input byte itself as it
/// reads it (the readline equivalent), so ordinary lines, the Ctrl-C
/// newline-and-reprompt, and EOF are all byte-identical to upstream.
fn disable_tty_echo() -> Option<nix::libc::termios> {
    // SAFETY: fd 0 is this process's stdin; the termios structs are local.
    unsafe {
        let mut orig = std::mem::MaybeUninit::<nix::libc::termios>::uninit();
        if nix::libc::tcgetattr(0, orig.as_mut_ptr()) != 0 {
            return None;
        }
        let original = orig.assume_init();
        let mut t = original;
        t.c_lflag &= !(nix::libc::ECHO as nix::libc::tcflag_t);
        // tcsetattr's second argument is an *action* (TCSANOW/TCSADRAIN/
        // TCSAFLUSH), not the TCSETS ioctl number — TCSANOW: change now.
        if nix::libc::tcsetattr(0, nix::libc::TCSANOW as nix::libc::c_int, &t) != 0 {
            return None;
        }
        Some(original)
    }
}

/// Restore a termios snapshot taken by [`disable_tty_echo`] (best effort).
fn restore_termios(saved: &nix::libc::termios) {
    // SAFETY: fd 0 is this process's stdin; `saved` is a valid termios.
    unsafe {
        nix::libc::tcsetattr(0, nix::libc::TCSANOW as nix::libc::c_int, saved);
    }
}

/// Upstream `_command_exists` for a bare executable: shell builtins pass;
/// `/`-paths need an executable file; otherwise scan `$PATH`. `None` when
/// the command exists.
fn command_exists(executable: &str) -> bool {
    if executable.is_empty() {
        return false;
    }
    if SHELL_BUILTINS.contains(&executable) {
        return true;
    }
    if executable.contains('/') {
        let path = Path::new(executable);
        return path.is_file() && is_executable(path);
    }
    let path_env = std::env::var("PATH").unwrap_or_default();
    std::env::split_paths(&path_env).any(|dir| {
        let candidate = dir.join(executable);
        candidate.is_file() && is_executable(&candidate)
    })
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// The first pipeline-part executable that does not exist (upstream
/// `missing_executable` scan); `None` when every part resolves.
fn missing_executable(executable: &str) -> Option<String> {
    if !executable.is_empty()
        && !BUILTINS_LIST.contains(&executable)
        && !command_exists(executable)
    {
        return Some(executable.to_string());
    }
    None
}
// ---------------------------------------------------------------------------
// Entry point (behind the cutover flag; main.rs gates the call on
// flag::is_enabled(), D-T6)
// ---------------------------------------------------------------------------

/// Run the interactive restricted shell to completion; returns the process
/// exit code. Upstream `cli.main` + `ShellCmd.cmdloop` end-to-end.
pub fn run_main(args: Vec<String>) -> i32 {
    let cli = parse_cli(&args);
    // Upstream getopt raises during parsing — before -h/--help is even
    // looked at — so an unknown option wins over help: "lshell: missing
    // or unknown argument(s)" + usage, exit 1 (checkconfig.py
    // `getoptions` GetoptError branch; `utils.usage()` default exit 1).
    if cli.unknown {
        eprintln!("lshell: missing or unknown argument(s)");
        eprint!("{USAGE}");
        return 1;
    }
    // Upstream `CheckConfig.getoptions` handles -h/--help/--version
    // before the config file is touched: usage (or version) on stderr,
    // exit 0. The config is never read for these flags.
    if cli.help {
        eprint!("{USAGE}");
        return 0;
    }
    if cli.version {
        // upstream `utils.version`: "lshell-<ver> - Limited Shell" on
        // stderr, exit 0; the port reports its own identity.
        eprintln!("lshell.rs {} - Limited Shell", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    // Upstream realpaths the CLI config value (`conf["configfile"] =
    // os.path.realpath(value)`); the default is already absolute.
    let configfile = match &cli.configfile {
        Some(c) => builtins::py_realpath(Path::new(c))
            .to_string_lossy()
            .into_owned(),
        // Default search chain: /etc/lshell/lshell.conf, then
        // /etc/lshell.rs/lshell.conf (CEO request, 2026-12-24).
        None => first_existing(&[DEFAULT_CONFIG, DEFAULT_CONFIG_FALLBACK])
            .unwrap_or(DEFAULT_CONFIG)
            .to_string(),
    };

    // Upstream `check_config_file_exists`: a missing config file is the
    // exact message + usage, exit 1 — not a raw IO error.
    if !std::path::Path::new(&configfile).exists() {
        eprintln!("lshell: config file doesn't exist");
        eprint!("{USAGE}");
        return 1;
    }

    let content = match std::fs::read_to_string(&configfile) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lshell: config: cannot read '{configfile}': {e}");
            return 1;
        }
    };
    let raw = match parse::parse_config(&configfile, &content) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("lshell: config: {}", e.message());
            return 1;
        }
    };

    let user = username();
    // `[grp:*]` sections: the group list is a recorded gap (nix `user`
    // feature off); resolution runs with no groups.
    let groups: Vec<&str> = Vec::new();
    let resolved = match crate::config::resolve::resolve(
        &raw,
        &ResolveContext {
            username: &user,
            groups: &groups,
            path_env: None,
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("lshell: config: {}", e.message());
            return 1;
        }
    };

    let mut session = Session::new(resolved.policy, &raw, &cli, user.clone());

    // `timer`: wall-clock thread (upstream SIGALRM; recorded gap: the
    // raise lands in this thread, not the main one — same expiry bytes).
    if session.timer > 0 {
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(session_timer(session.timer)));
            let stdout = io::stdout();
            let mut locked = stdout.lock();
            let _ = writeln!(locked, "\nTime is up.");
            let _ = locked.flush();
            process::exit(0);
        });
    }

    // Ctrl-C: upstream `cmdloop` catches KeyboardInterrupt around the
    // prompt/input (and `cli.py` catches it around the whole session):
    // it writes a newline to stdout and re-prompts — the session lives.
    // The port mirrors that: the handler only latches the flag (an
    // async-signal-safe store); `read_line` surfaces the interrupt on
    // EINTR and `step()` emits the newline + re-prompts.
    unsafe {
        let _ = nix::sys::signal::sigaction(
            nix::sys::signal::Signal::SIGINT,
            &nix::sys::signal::SigAction::new(
                nix::sys::signal::SigHandler::Handler(on_sigint),
                nix::sys::signal::SaFlags::empty(),
                nix::sys::signal::SigSet::empty(),
            ),
        );
    }

    // readline parity: upstream's readline runs with ECHO off (it echoes
    // the line itself), so Ctrl-C is never echoed. The port reads cooked,
    // so on a tty stdin it turns ECHO off too and echoes each input byte
    // itself as it reads it (see `read_line`) — byte-identical to
    // readline's echo for ordinary lines, and Ctrl-C (consumed by ISIG)
    // is never echoed. Restored on exit (best effort).
    let termios_saved = if unsafe { nix::libc::isatty(0) } != 0 {
        disable_tty_echo()
    } else {
        None
    };
    session.tty_echo = termios_saved.is_some();

    // readline-style history: the file loads into the session history.
    {
        let hist = session.ctx.conf.history_file.clone();
        if let Ok(content) = std::fs::read_to_string(&hist) {
            for line in content.lines() {
                if !line.is_empty() {
                    session.ctx.history.push(line.to_string());
                }
            }
        }
    }

    // Intro banner (upstream cmdloop: `stdout.write(f"{self.intro}\n")`).
    if !session.intro.is_empty() {
        println!("{}", session.intro);
    }

    let action = loop {
        match session.step() {
            Action::Continue => {
                // readline semantics: remember the line for `history`.
                continue;
            }
            action => break action,
        }
    };

    // postloop: persist history (best effort; upstream logs on failure —
    // loglevel-gated, not observable at 0).
    {
        let hist = session.ctx.conf.history_file.clone();
        if !session.ctx.history.is_empty() {
            let _ = std::fs::write(&hist, session.ctx.history.join("\n") + "\n");
        }
    }

    // readline parity: restore the tty termios snapshot (if any).
    if let Some(saved) = &termios_saved {
        restore_termios(saved);
    }

    match action {
        Action::Exit(code) => code,
        Action::Continue => 0,
    }
}

/// Timer duration helper (identity; kept so the spawn closure above reads
/// cleanly and the value is typed once).
fn session_timer(seconds: u32) -> u64 {
    seconds as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--config <file>` and `--<param> <value>` parsing (journey CLI
    /// surface), with `--config=` sugar.
    #[test]
    fn cli_parses_config_and_overrides() {
        let args: Vec<String> = ["--config", "/tmp/x.conf", "--warning_counter", "1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let cli = parse_cli(&args);
        assert_eq!(cli.configfile.as_deref(), Some("/tmp/x.conf"));
        assert_eq!(
            cli.overrides,
            vec![("warning_counter".to_string(), "1".to_string())]
        );

        let args: Vec<String> = ["--config=/tmp/y.conf"].iter().map(|s| s.to_string()).collect();
        assert_eq!(parse_cli(&args).configfile.as_deref(), Some("/tmp/y.conf"));
    }

    /// `-h`/`--help`/`--version` parse as flags, not config overrides
    /// (upstream getopt handles them in `getoptions`, checkconfig.py).
    #[test]
    fn cli_parses_help_and_version_flags() {
        for flag in ["-h", "--help"] {
            let args: Vec<String> = [flag].iter().map(|s| s.to_string()).collect();
            let cli = parse_cli(&args);
            assert!(cli.help, "{flag} must set help");
            assert!(!cli.version, "{flag} must not set version");
            assert!(cli.overrides.is_empty(), "{flag} must not become an override");
        }
        let args: Vec<String> = ["--version"].iter().map(|s| s.to_string()).collect();
        let cli = parse_cli(&args);
        assert!(cli.version, "--version must set version");
        assert!(!cli.help, "--version must not set help");
        assert!(cli.overrides.is_empty(), "--version must not become an override");
    }

    /// run_main contract for the CLI flags: help -> usage, exit 0;
    /// version -> exit 0; a missing config file -> exit 1 (the config is
    /// never read for help/version).
    #[test]
    fn run_main_handles_help_version_and_missing_config() {
        assert_eq!(run_main(vec!["-h".to_string()]), 0, "-h must exit 0");
        assert_eq!(run_main(vec!["--help".to_string()]), 0, "--help must exit 0");
        assert_eq!(run_main(vec!["--version".to_string()]), 0, "--version must exit 0");
        assert_eq!(
            run_main(vec!["--config".to_string(), "/nonexistent/lshell-x.conf".to_string()]),
            1,
            "missing config must exit 1"
        );
    }

    /// `--log <path>` / `--log=<path>` map to the **logpath** override
    /// (upstream `conf["logpath"] = os.path.realpath(value)`), not to a
    /// `log` key nothing reads.
    #[test]
    fn cli_log_maps_to_logpath() {
        let args: Vec<String> = ["--log", "/tmp/lshell-x"].iter().map(|s| s.to_string()).collect();
        let cli = parse_cli(&args);
        assert!(!cli.unknown);
        assert_eq!(
            cli.overrides,
            vec![("logpath".to_string(), "/tmp/lshell-x".to_string())]
        );

        let args: Vec<String> = ["--log=/tmp/lshell-y"].iter().map(|s| s.to_string()).collect();
        let cli = parse_cli(&args);
        assert!(!cli.unknown);
        assert_eq!(
            cli.overrides,
            vec![("logpath".to_string(), "/tmp/lshell-y".to_string())]
        );

        // `--log` without a value is a getopt error upstream.
        let args: Vec<String> = ["--log".to_string()].into_iter().collect();
        assert!(parse_cli(&args).unknown, "--log needs a value");
    }

    /// `--<param>=<value>` sugar works for every configparam (upstream
    /// getopt long options), and unknown names are getopt errors.
    #[test]
    fn cli_param_equals_sugar_and_unknown_rejection() {
        let args: Vec<String> =
            ["--warning_counter=1"].iter().map(|s| s.to_string()).collect();
        let cli = parse_cli(&args);
        assert!(!cli.unknown);
        assert_eq!(
            cli.overrides,
            vec![("warning_counter".to_string(), "1".to_string())]
        );

        // unknown long option
        let args: Vec<String> = ["--bogus", "1"].iter().map(|s| s.to_string()).collect();
        assert!(parse_cli(&args).unknown, "--bogus must be rejected");

        // unknown short option
        let args: Vec<String> = ["-x"].iter().map(|s| s.to_string()).collect();
        assert!(parse_cli(&args).unknown, "-x must be rejected");

        // value-taking option without a value
        let args: Vec<String> = ["--warning_counter"].iter().map(|s| s.to_string()).collect();
        assert!(parse_cli(&args).unknown, "--warning_counter needs a value");

        // -c (ssh mode, excluded scope): flag + value skipped, no error
        let args: Vec<String> =
            ["-c", "rm -rf /", "--config", "/tmp/x.conf"].iter().map(|s| s.to_string()).collect();
        let cli = parse_cli(&args);
        assert!(!cli.unknown, "-c is excluded scope, not an error");
        assert_eq!(cli.configfile.as_deref(), Some("/tmp/x.conf"));

        // `--` ends option parsing (getopt semantics)
        let args: Vec<String> =
            ["--warning_counter", "1", "--", "--bogus"].iter().map(|s| s.to_string()).collect();
        let cli = parse_cli(&args);
        assert!(!cli.unknown, "args after -- are positional, not options");
        assert_eq!(
            cli.overrides,
            vec![("warning_counter".to_string(), "1".to_string())]
        );
    }

    /// The default-config search chain: first existing candidate wins;
    /// order matters; all-missing -> None (the caller reports the
    /// primary path in the missing-config error).
    #[test]
    fn default_config_search_chain() {
        // /etc and /tmp exist on every test machine; these paths are
        // never absent in a meaningful sense — the point is the ORDER.
        assert_eq!(first_existing(&["/nonexistent-a", "/etc"]), Some("/etc"));
        assert_eq!(first_existing(&["/etc", "/nonexistent-b"]), Some("/etc"));
        assert_eq!(first_existing(&["/nonexistent-c", "/nonexistent-d"]), None);
        // The real constants chain: primary wins when it exists (this
        // machine may or may not have it — assert conditionally).
        if std::path::Path::new(DEFAULT_CONFIG).exists() {
            assert_eq!(
                first_existing(&[DEFAULT_CONFIG, DEFAULT_CONFIG_FALLBACK]),
                Some(DEFAULT_CONFIG)
            );
        }
    }

    /// run_main: an unknown option is the upstream getopt error —
    /// "missing or unknown argument(s)", exit 1 — and it wins over -h
    /// (getopt raises during parsing, before help is looked at).
    #[test]
    fn run_main_rejects_unknown_arguments() {
        assert_eq!(
            run_main(vec!["--bogus".to_string()]),
            1,
            "unknown long option must exit 1"
        );
        assert_eq!(
            run_main(vec!["-h".to_string(), "--bogus".to_string()]),
            1,
            "unknown option must win over -h"
        );
    }

    /// Effective scalar precedence: [default] < [user] < CLI override.
    #[test]
    fn effective_scalar_precedence() {
        let raw = parse::parse_config(
            "<t>",
            "[default]\nallowed : ['ls']\nforbidden : []\nwarning_counter : 2\n[amy]\nwarning_counter : 5\n",
        )
        .unwrap();
        let cli_none = Cli::default();
        assert_eq!(
            effective_scalar(&raw, "amy", &cli_none, "warning_counter").as_deref(),
            Some("5")
        );
        assert_eq!(
            effective_scalar(&raw, "bob", &cli_none, "warning_counter").as_deref(),
            Some("2")
        );
        let cli = Cli {
            configfile: None,
            overrides: vec![("warning_counter".to_string(), "1".to_string())],
            help: false,
            version: false,
            unknown: false,
        };
        assert_eq!(
            effective_scalar(&raw, "amy", &cli, "warning_counter").as_deref(),
            Some("1")
        );
    }

    /// The `aliases` config value: the Python dict literal through the
    /// `effective_scalar` chain (user > group > default), plus the
    /// fail-closed malformed handling (no aliases, never a panic).
    #[test]
    fn alias_dict_parsed_from_config() {
        let raw = parse::parse_config(
            "<t>",
            "[default]\naliases : {'ll': 'ls -l', 'la': 'ls -a'}\n[amy]\naliases : {'x': 'echo x'}\n",
        )
        .unwrap();
        let cli_none = Cli::default();
        // [amy] overrides [default] wholesale (upstream checkconfig).
        assert_eq!(
            parse_alias_dict(
                effective_scalar(&raw, "amy", &cli_none, "aliases").as_deref()
            ),
            vec![("x".to_string(), "echo x".to_string())]
        );
        // A user without their own section falls through to [default].
        assert_eq!(
            parse_alias_dict(
                effective_scalar(&raw, "bob", &cli_none, "aliases").as_deref()
            ),
            vec![
                ("ll".to_string(), "ls -l".to_string()),
                ("la".to_string(), "ls -a".to_string())
            ]
        );
        // Missing/empty key -> no aliases (upstream default `{}`).
        assert!(parse_alias_dict(None).is_empty());
        assert!(parse_alias_dict(Some("")).is_empty());
        assert!(parse_alias_dict(Some("   ")).is_empty());
        assert!(parse_alias_dict(Some("{}")).is_empty());
        // Malformed values fail closed to no aliases.
        assert!(parse_alias_dict(Some("{'ll': 'ls -l'")).is_empty());
        assert!(parse_alias_dict(Some("[('ll', 'ls -l')]")).is_empty());
        assert!(parse_alias_dict(Some("{'ll': 1}")).is_empty());
        assert!(parse_alias_dict(Some("{'ll'}")).is_empty());
        assert!(parse_alias_dict(Some("ll: ls -l")).is_empty());
        assert!(parse_alias_dict(Some("{'ll': 'ls -l'")).is_empty());
        assert!(parse_alias_dict(Some("{'ll': \"ls -l")).is_empty());
    }

    /// The `get_aliases` port (upstream `utils.get_aliases`): multi-command
    /// lines, mid-pipeline expansion, the placeholder recursion protection,
    /// `;;` collapse and config-order processing.
    #[test]
    fn get_aliases_expands_configured_aliases() {
        let aliases = vec![("ll".to_string(), "ls -l".to_string())];

        // Multi-command line: the alias matches as a whole token after ';'.
        assert_eq!(get_aliases("echo a; ll", &aliases), "echo a; ls -l");
        // Mid-pipeline: the alias matches after '|'.
        assert_eq!(
            get_aliases("echo a | ll b", &aliases),
            "echo a | ls -l b"
        );
        // Alias at the line start (the `{before} {key}` replacement puts
        // a single space before the placeholder even when `before` is
        // empty — upstream's f-string does the same).
        assert_eq!(get_aliases("ll -a", &aliases), " ls -l -a");
        // `&&` / `||` separators.
        assert_eq!(
            get_aliases("true && ll", &aliases),
            "true && ls -l"
        );
        // `;;` collapse (one non-overlapping pass, like Python's replace).
        assert_eq!(
            get_aliases("echo a;;ll", &aliases),
            "echo a; ls -l"
        );
        assert_eq!(get_aliases("echo a;;;ll", &aliases), "echo a;; ls -l");
        // Lines with no alias token are untouched apart from `;;`.
        assert_eq!(get_aliases("echo hello", &aliases), "echo hello");
        // Empty alias table: upstream's default `{}` is still a dict, so
        // `get_aliases` runs and the `;;` collapse still applies (the
        // loop skips the expansion entirely when no aliases are
        // configured — pre-fix byte parity lives in `Session::step`).
        let none: Vec<(String, String)> = Vec::new();
        assert_eq!(get_aliases("echo a;;ll", &none), "echo a;ll");
    }

    /// The recursion protection: an expansion containing an alias key
    /// never re-expands (upstream substitutes the placeholder before the
    /// value goes in, then replaces it once).
    #[test]
    fn get_aliases_expansion_never_re_expands() {
        // Self-referencing value: 'a' -> 'a a' expands once, never twice
        // (the empty `before` group still contributes its one space).
        let aliases = vec![("a".to_string(), "a a".to_string())];
        assert_eq!(get_aliases("a", &aliases), " a a");
        // An earlier alias whose value contains a LATER alias key also
        // expands the later key (config order), while a key already
        // processed never re-runs: 'll' -> 'ls -l' keeps the 'l' tokens.
        let ordered = vec![
            ("ll".to_string(), "ls -l".to_string()),
            ("l".to_string(), "echo L".to_string()),
        ];
        assert_eq!(get_aliases("ll", &ordered), " ls -l");
        // Config order decides: 'x' first turns the line into 'll', which
        // the later 'll' alias then expands.
        let ordered2 = vec![
            ("x".to_string(), "ll".to_string()),
            ("ll".to_string(), "echo hi".to_string()),
        ];
        assert_eq!(get_aliases("x", &ordered2), " echo hi");
        // Reversed order: 'll' was already processed when 'x' introduces
        // it, so no re-expansion happens.
        let ordered3 = vec![
            ("ll".to_string(), "echo hi".to_string()),
            ("x".to_string(), "ll".to_string()),
        ];
        assert_eq!(get_aliases("x", &ordered3), " ll");
    }

    /// Q27: `audit_conf` populates the audit `SessionConf` from the resolved
    /// config — the `[global]` audit keys, the `int(...) == 1` switch
    /// semantics, and the username carried for the filename fallback.
    #[test]
    fn audit_conf_populated_from_resolved_config() {
        let raw = parse::parse_config(
            "<t>",
            "[global]\nsecurity_audit_json : 1\nlogpath : /var/log/lshell\nlogfilename : audit-%u\nloglevel : 2\nsession_id : s-9\n",
        )
        .unwrap();
        let conf = audit_conf(&raw, "ceo", &Cli::default());
        assert!(conf.security_audit_json);
        assert_eq!(conf.logpath.as_deref(), Some(Path::new("/var/log/lshell")));
        assert_eq!(conf.logfilename.as_deref(), Some("audit-%u"));
        assert_eq!(conf.loglevel, 2);
        assert_eq!(conf.session_id, "s-9");
        assert_eq!(conf.username, "ceo");
        assert!(conf.enabled(), "switch + directory enables audit");

        // Missing switch / loglevel -> disabled and level 0; no filename.
        let raw2 = parse::parse_config("<t>", "[global]\nlogpath : /tmp\n").unwrap();
        let conf2 = audit_conf(&raw2, "ceo", &Cli::default());
        assert!(!conf2.security_audit_json);
        assert_eq!(conf2.loglevel, 0);
        assert_eq!(conf2.logfilename, None);
    }

    /// Q27: the denial paths invoke the audit emitter — `warn_path` and
    /// `unknown_syntax` append the MINIMAL ECS line (exact message text,
    /// correct level, no `event.*` fields) to `<logpath>/<username>.log`.
    #[test]
    fn denial_paths_invoke_audit_emitter() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join("test-tmp")
            .join(format!("lshell_rs_d15_denial_{}_{}", std::process::id(), nanos));
        std::fs::create_dir_all(&dir).unwrap();

        let raw =
            parse::parse_config("<t>", "[default]\nallowed : ['ls']\nforbidden : []\n").unwrap();
        let mut session =
            Session::new(Policy::default(), &raw, &Cli::default(), "ceo".to_string());
        let mut audit = SessionConf::default();
        audit.security_audit_json = true;
        audit.logpath = Some(dir.clone());
        audit.loglevel = 2;
        audit.session_id = "s-42".to_string();
        audit.username = "ceo".to_string();
        session.audit = audit;

        // Path denial -> minimal CRITICAL line with the exact message (the
        // message's quotes are JSON-escaped as `\"` in the emitted line).
        session.warn_path("/forbidden");
        let path = dir.join("ceo.log");
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("\"log.level\": \"critical\""));
        assert!(content.contains("lshell: forbidden path: \\\"/forbidden\\\""));
        assert!(!content.contains("\"event."), "must be a minimal line");

        // Non-strict unknown syntax -> minimal WARNING line.
        session.strict = false;
        session.unknown_syntax("bogus$cmd");
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("\"log.level\": \"warning\""));
        assert!(content.contains("lshell: unknown syntax: bogus$cmd"));

        std::fs::remove_file(&path).unwrap();
    }

    /// `scalar_str`/`scalar_i32`: bare and quoted config values.
    #[test]
    fn scalar_helpers() {
        assert_eq!(scalar_str(Some("2"), "d"), "2");
        assert_eq!(scalar_str(Some("'txt'"), "d"), "txt");
        assert_eq!(scalar_str(None, "d"), "d");
        assert_eq!(scalar_i32(Some("1")), 1);
        assert_eq!(scalar_i32(Some("'0'")), 0);
        assert_eq!(scalar_i32(None), 0);
    }

    /// Upstream `sec._looks_like_path_token`.
    #[test]
    fn path_token_heuristic() {
        assert!(looks_like_path_token("/tmp/x"));
        assert!(looks_like_path_token("./x"));
        assert!(looks_like_path_token("~root"));
        assert!(looks_like_path_token("a/b"));
        assert!(looks_like_path_token("*.conf"));
        assert!(!looks_like_path_token("ls"));
        assert!(!looks_like_path_token("-rf"));
    }

    /// Upstream `cmd.columnize` shape: two short names on one row.
    #[test]
    fn columnize_two_items() {
        let mut out = Vec::new();
        let list = vec!["echo".to_string(), "ls".to_string()];
        columnize(&list, &mut out);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text, "echo  ls\n");
    }

    /// `format_path_for_message`: directories get the trailing slash.
    #[test]
    fn trailing_slash_for_directories() {
        assert_eq!(format_path_for_message("/"), "/");
        assert_eq!(format_path_for_message("/tmp"), "/tmp/");
        assert_eq!(format_path_for_message("/tmp/no-such-file-xyz"), "/tmp/no-such-file-xyz");
    }

    /// The flag gates the entry point at compile time: the default build
    /// has no `run_main` at all (D-T6, belt-and-braces next to main.rs).
    #[test]
    fn entry_is_feature_gated() {
        if cfg!(not(feature = "cutover")) {
            // Nothing to call; the assertion is that this test compiles
            // without any `run_main` reference in default builds.
            assert!(!crate::flag::feature_enabled());
        }
    }

    // -- wildcard expansion (sec.expand_shell_wildcards port) --------------

    /// `sec._expand_brace_patterns`: comma options fan out; no comma or
    /// malformed braces fail closed (None).
    #[test]
    fn brace_expansion() {
        assert_eq!(
            expand_brace_patterns("a{b,c}d"),
            Some(vec!["abd".to_string(), "acd".to_string()])
        );
        assert_eq!(expand_brace_patterns("plain"), Some(vec!["plain".to_string()]));
        assert_eq!(expand_brace_patterns("a{b,c{d,e}f}"), Some(vec![
            "ab".to_string(),
            "acdf".to_string(),
            "acef".to_string()
        ]));
        // Malformed: unmatched '{'.
        assert_eq!(expand_brace_patterns("a{b"), None);
        // Single option (no comma) is not a group: literal.
        assert_eq!(expand_brace_patterns("a{b}c"), Some(vec!["a{b}c".to_string()]));
    }

    /// `sec._contains_unescaped_extglob`: openers fail closed unless
    /// escaped.
    #[test]
    fn extglob_detection() {
        assert!(contains_unescaped_extglob("*(@foo)"));
        assert!(contains_unescaped_extglob("a?(b)c"));
        assert!(!contains_unescaped_extglob("\\*(@foo)"));
        assert!(!contains_unescaped_extglob("plain"));
    }

    /// `fnmatch` component semantics: `*`, `?`, `[seq]` (with `!`
    /// negation), literal `\` (no escape character in fnmatch).
    #[test]
    fn fnmatch_component_semantics() {
        assert!(fnmatch_match("*.txt", "notes.txt"));
        assert!(!fnmatch_match("*.txt", "notes.txt.bak"));
        assert!(fnmatch_match("a?c", "abc"));
        assert!(!fnmatch_match("a?c", "ac"));
        assert!(fnmatch_match("[!a]b", "cb"));
        assert!(!fnmatch_match("[!a]b", "ab"));
        assert!(fnmatch_match("[a-z]", "q"));
        assert!(!fnmatch_match("[a-z]", "Q"));
        // fnmatch has no escapes: backslash is literal.
        assert!(fnmatch_match("\\*", "\\*"));
        assert!(!fnmatch_match("\\*", "*"));
        // Unterminated '[' is literal.
        assert!(fnmatch_match("a[b", "a[b"));
    }

    /// `posixpath.split` semantics the iglob recursion relies on.
    #[test]
    fn path_split_matches_posixpath() {
        assert_eq!(py_path_split("a/b"), ("a".to_string(), "b".to_string()));
        assert_eq!(py_path_split("/a/b/"), ("/a/b".to_string(), String::new()));
        assert_eq!(py_path_split("/a//"), ("/a".to_string(), String::new()));
        assert_eq!(py_path_split("a"), (String::new(), "a".to_string()));
        assert_eq!(py_path_split("/"), ("/".to_string(), String::new()));
    }

    /// End-to-end `expand_shell_wildcards` over a tempdir fixture:
    /// `*` expands to the real matches (realpath-deduped), a no-match
    /// pattern falls back to the raw pattern's realpath, and an extglob
    /// fails closed. (Absolute patterns throughout: the test must not
    /// touch the process cwd — cargo test runs tests in parallel.)
    #[test]
    fn expand_wildcards_over_fixture() {
        let dir = std::env::temp_dir().join(format!("lshell-wc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"").unwrap();
        std::fs::write(dir.join("b.txt"), b"").unwrap();
        let root = dir.display().to_string();

        let mut matches = expand_shell_wildcards(&format!("{root}/*.txt"));
        matches.sort();
        assert_eq!(matches.len(), 2, "{matches:?}");
        assert!(matches[0].ends_with("/a.txt") && matches[1].ends_with("/b.txt"));

        // No match: the raw pattern's realpath is the single candidate.
        let only = expand_shell_wildcards(&format!("{root}/no-such-*.txt"));
        assert_eq!(only.len(), 1);
        assert!(only[0].ends_with("/no-such-*.txt"), "{only:?}");

        // Brace + glob combined: a.txt matches; c.txt has no match and
        // falls back to its own realpath (upstream's no-match branch).
        let mut braced = expand_shell_wildcards(&format!("{root}/{{a,c}}.txt"));
        braced.sort();
        assert_eq!(braced.len(), 2, "{braced:?}");
        assert!(braced[0].ends_with("/a.txt") && braced[1].ends_with("/c.txt"));

        // Extglob: fail closed (empty -> caller warns the raw token).
        assert!(expand_shell_wildcards(&format!("{root}/*(@a|b).txt")).is_empty());

        // Hidden files are excluded unless the pattern starts with '.'.
        std::fs::write(dir.join(".hidden.txt"), b"").unwrap();
        let vis = expand_shell_wildcards(&format!("{root}/*.txt"));
        assert_eq!(vis.len(), 2, "{vis:?}");
        let hid = expand_shell_wildcards(&format!("{root}/.hidden.txt"));
        assert_eq!(hid.len(), 1, "{hid:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `iglob` with `**` recursion matches at every depth (recursive=True),
    /// mirroring CPython `glob.iglob(pattern, recursive=True)`.
    #[test]
    fn iglob_recursive_double_star() {
        let dir = std::env::temp_dir().join(format!("lshell-ig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("x/y")).unwrap();
        std::fs::write(dir.join("x/y/deep.txt"), b"").unwrap();
        std::fs::write(dir.join("x/top.txt"), b"").unwrap();

        let mut found = iglob(&format!("{}/x/**/*.txt", dir.display()), false, true);
        found.sort();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().any(|p| p.ends_with("/x/top.txt")), "{found:?}");
        assert!(found.iter().any(|p| p.ends_with("/x/y/deep.txt")), "{found:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
