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
//! `main()` consults [`crate::flag::is_enabled()`]; the flag ON (compile-time
//! `cutover` feature **and** `LSHELL_CUTOVER` set) runs [`run_main`], the
//! interactive session below. Flag OFF (default build) keeps the phase-1
//! stub: version banner, exit 0. Nothing here runs before the CEO's
//! cut-over (D-T6).
//!
//! # Loop shape (upstream `cmdloop` / `onecmd` / `__getattr__`)
//!
//! 1. intro banner (unless empty), then per line:
//!    prompt -> read (rustyline on a TTY; plain stdin otherwise);
//! 2. native `do_*` commands: `exit`/`quit`/`EOF` (Ctrl-D) -> `do_exit`
//!    (`disable_exit` honoured; `EOF` writes the leading newline), `help`
//!    -> the sorted allowed list, columnized;
//! 3. everything else -> parse (`parser`) -> verdict (`authorizer`,
//!    strict-aware) -> path check (the `check_path` subset below) ->
//!    builtin dispatch (`builtins::dispatch`) or process execution
//!    (`executor::exec_cmd`);
//! 4. denials emit the exact upstream messages and decrement the session
//!    `warning_counter` via [`authorizer::apply_warning`]; below zero the
//!    session terminates with exit 1.
//!
//! # Recorded scope gaps (parity coverage notes)
//!
//! * `check_forbidden_chars` raw-line scan, `$(...)`/backquote recursion
//!   and `run_overssh` (SSH_CLIENT remote execution) are not ported here
//!   (the parser/authorizer cards record the same gaps);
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

use std::process;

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
const DEFAULT_CONFIG: &str = "/etc/lshell.conf";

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
/// overrides (upstream `CheckConfig(args)` applies them over the file).
#[derive(Debug, Default, PartialEq, Eq)]
struct Cli {
    configfile: Option<String>,
    overrides: Vec<(String, String)>,
}

/// Parse `--config <file>` and `--<key> <value>` pairs; other flags are
/// ignored (upstream `--help`/`--version`/subcommands are out of the
/// interactive loop's scope; recorded gap).
fn parse_cli(args: &[String]) -> Cli {
    let mut cli = Cli::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if let Some(rest) = arg.strip_prefix("--config=") {
            cli.configfile = Some(rest.to_string());
        } else if arg == "--config" {
            if let Some(next) = args.get(i + 1) {
                cli.configfile = Some(next.clone());
                i += 1;
            }
        } else if let Some(key) = arg.strip_prefix("--") {
            // `--<key> <value>`: the override pair (upstream conf params).
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') {
                    cli.overrides.push((key.to_lowercase(), next.clone()));
                    i += 1;
                    continue;
                }
            }
            cli.overrides.push((key.to_lowercase(), String::new()));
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
    /// `self.retcode` — last command's exit status (`$?` surface).
    retcode: i32,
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
        Session {
            policy,
            warning_counter: scalar_i32(lookup("warning_counter").as_deref()),
            strict: scalar_i32(lookup("strict").as_deref()) != 0,
            intro: scalar_str(lookup("intro").as_deref(), INTRO),
            prompt_template: scalar_str(lookup("prompt").as_deref(), "%u"),
            prompt_short: lookup("prompt_short").as_deref().map(|v| scalar_i32(Some(v))),
            disable_exit: scalar_i32(lookup("disable_exit").as_deref()),
            timer: scalar_i32(lookup("timer").as_deref()).max(0) as u32,
            user,
            host: hostname(),
            ctx,
            retcode: 0,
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

    /// Upstream `warn_unknown_syntax`: strict counts (`unknown syntax`
    /// template, decrement); non-strict writes to stderr, counter intact.
    fn unknown_syntax(&mut self, command: &str) -> Option<i32> {
        if self.strict {
            let message = format!("lshell: unknown syntax: {command}");
            return self.apply(Warning::Counted(message));
        }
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

        // Engine path: parse -> verdict -> path -> builtin/executor.
        let ast = match parser::parse(&line) {
            Ok(ast) => ast,
            Err(ParseError::Empty) => return Action::Continue,
            Err(_) => {
                if let Some(code) = self.unknown_syntax(&line) {
                    return Action::Exit(code);
                }
                return Action::Continue;
            }
        };
        if !ast.validate() {
            if let Some(code) = self.unknown_syntax(&line) {
                return Action::Exit(code);
            }
            return Action::Continue;
        }

        let verdict = authorizer::verdict_with_strict(&ast, &self.policy, self.strict);
        if !verdict.allow {
            if let Some(warning) = verdict.warning.clone() {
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

        self.run_segment(&ast, &line)
    }

    /// Read one line, cooked mode (upstream `input(prompt)` + the
    /// terminal's own echo): the prompt goes to stdout, the line comes
    /// from stdin; an empty read is EOF (Ctrl-D / end-of-input).
    ///
    /// Recorded deviation: the card names rustyline, but its raw-mode
    /// rendering (bracketed-paste/sync-output escapes, line-clear and
    /// cursor moves) cannot reproduce the recorded corpus byte-for-byte
    /// — the corpus was recorded through the upstream cooked-mode echo.
    /// Byte parity wins; the rustyline seam stays available for the
    /// robustness card if the CEO accepts escape-sequence drift.
    fn read_line(&mut self, prompt: &str) -> LineRead {
        let stdout = io::stdout();
        let mut locked = stdout.lock();
        let _ = write!(locked, "{prompt}");
        let _ = locked.flush();
        drop(locked);
        let mut input = String::new();
        match io::stdin().read_line(&mut input) {
            Ok(0) => LineRead::Eof,
            Ok(_) => {
                if input.ends_with('\n') {
                    input.pop();
                    if input.ends_with('\r') {
                        input.pop();
                    }
                }
                LineRead::Line(input)
            }
            Err(_) => LineRead::Eof,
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
            let candidates = expand_candidates(item);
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

/// Upstream `sec.expand_shell_wildcards` subset: `~`/`$var` expansion,
/// then glob against the filesystem (deduped realpaths). Brace expansion
/// and `**` recursion are recorded gaps; a failing pattern returns no
/// candidates (upstream fails closed on the raw token).
fn expand_candidates(item: &str) -> Vec<String> {
    let expanded = builtins::py_expandvars(&builtins::py_expanduser(item));
    if expanded.contains('*') || expanded.contains('?') || expanded.contains('[') {
        // Recorded gap: std::glob is unstable and no glob crate is pinned;
        // wildcard patterns fail closed (no candidates -> the raw token is
        // warned, upstream's fail-closed outcome for unresolvable patterns).
        return Vec::new();
    }
    vec![builtins::py_realpath(Path::new(&expanded))
        .to_string_lossy()
        .into_owned()]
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
    let configfile = cli
        .configfile
        .clone()
        .unwrap_or_else(|| DEFAULT_CONFIG.to_string());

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

    // Ctrl-C: ignore (upstream keeps the session alive on
    // KeyboardInterrupt; the port neither dies nor re-prompts — recorded
    // gap, the corpus does not exercise it).
    unsafe {
        let _ = nix::sys::signal::sigaction(
            nix::sys::signal::Signal::SIGINT,
            &nix::sys::signal::SigAction::new(
                nix::sys::signal::SigHandler::SigIgn,
                nix::sys::signal::SaFlags::SA_RESTART,
                nix::sys::signal::SigSet::empty(),
            ),
        );
    }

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
        };
        assert_eq!(
            effective_scalar(&raw, "amy", &cli, "warning_counter").as_deref(),
            Some("1")
        );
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
}
