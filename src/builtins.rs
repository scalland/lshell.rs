//! In-process builtin command dispatch — the port of upstream lshell 0.11.1's
//! `lshell/builtincmd.py` plus the dispatch half of `lshell/utils.py`
//! (`handle_builtin_command`) and the command-target parse
//! (`utils._parse_command`), at the pinned tag 0.11.1, commit `eb1b1362`
//! (`orig/lshell`). Parity is proven by replaying `corpus/builtins_parity.jsonl`
//! — recorded from the pinned Python original on this host (D-T5) via
//! `scripts/record_builtins_parity.py` — through `tests/builtins_parity.rs`.
//!
//! Observable interface (a function-level port):
//!
//! ```text
//! (full_command, executable, argument, Context) -> Outcome
//! ```
//!
//! `Outcome::Done(retcode)` is the upstream `handle_builtin_command` retcode;
//! `Outcome::Shell(delegate)` marks the three builtins upstream delegates to
//! `cmdstack` methods (`help` → `do_help`, `lshow` → `do_lshow`, `exit` →
//! `do_exit`) — those method bodies are the shellcmd card's parity scope; this
//! card reproduces the delegation boundary and the discarded retcode (upstream
//! keeps `retcode = 0` for all three, even when `do_lshow` returns 2).
//!
//! ## Upstream semantics reproduced
//!
//! * **Dispatch table** (order of upstream's `elif` chain): help, lshow,
//!   exit, history, cd, ls, export, source, fg, bg, jobs. Everything else in
//!   `BUILTINS_LIST` (notably `clear`) falls through the chain and returns 0
//!   with no output — reproduced exactly.
//! * **`cd`**: `~` expansion, quote stripping, the upstream wildcard branch
//!   (with its `directory.find("*")` truthiness quirk: a `*` at position 0
//!   skips the glob branch), `oldpwd` bookkeeping, `chdir(realpath(dir))`,
//!   the `lshell: {dir}: {strerror}` line **on stdout**, and the errno
//!   retcode. An empty target `chdir`s to `home_path`.
//! * **`export`/`source`**: shlex tokenization (a malformed quote yields
//!   `(0, None)` — a clean exit, never a panic), the forbidden-name check
//!   (`FORBIDDEN_ENVIRON` + `BASH_FUNC_*`), the dispatch-level
//!   `log.critical("lshell: forbidden environment variable: {var}")`, and
//!   source's `lshell: unable to read environment file: {path}` stderr line.
//! * **`history`**: writes the session history to `history_file`, prints
//!   `{i}:  {item}` lines, and reproduces both error paths (WARN on write
//!   failure; `** Unable to read the history file: …` with Python's
//!   `[Errno N] strerror: 'path'` text).
//! * **`ls`**: delegated to the ported executor (`crate::executor::exec_cmd`),
//!   exactly as upstream delegates to `utils.exec_cmd`.
//! * **jobs (`fg`/`bg`/`jobs`)**: the `BACKGROUND_JOBS` table semantics —
//!   status strings (Stopped/Completed/Killed/Timed Out), the `Done`/`Failed`
//!   completion lines (with upstream's fixed spacing), the `no such job` /
//!   `invalid job ID` / `current: no such job` / `bg not supported` messages,
//!   and `fg`'s resume path (SIGCONT to the job's process group, blocking
//!   wait, table update).
//! * **`lpath`/`lsudo`** policy views, byte-for-byte, including the
//!   specificity-based path ACL check (`sec._is_path_allowed`).
//!
//! ## Recorded divergences and gaps (parity coverage notes)
//!
//! * **SIGTSTP / Ctrl+Z suspend during `fg`**, the SIGINT-during-wait `130`
//!   path, and the background-job timeout timers (`_cancel_job_timeout`) need
//!   the interactive signal wiring of the shellcmd/executor cards; the fg
//!   resume path here is the synchronous SIGCONT+wait core.
//! * **Background job creation** (the executor's `&` branch) is not ported
//!   yet (see `executor.rs`); this module owns the job *table* the wiring
//!   will fill.
//! * `help`/`lshow`/`exit` method bodies (`do_help`/`do_lshow`/`do_exit`,
//!   incl. `disable_exit` and the stopped-jobs warning) are shellcmd's.
//! * Upstream `cmd_export` lets an `os.environ.update` `ValueError` escape for
//!   an empty variable name (`export =v`); the port exits cleanly with
//!   `(0, None)` instead — the "never panic" practice. Same for `~unknown`
//!   in `cmd_source` (upstream raises `KeyError`).
//! * `cmd_cd`'s empty-target branch: a failing `chdir(home_path)` returns the
//!   errno with no message (upstream lets the OSError escape uncaught); the
//!   port stays clean.
//! * `promptprint`/`updateprompt` is ported in full (incl. `$LPS1` and the
//!   `parse_ps1` placeholders); it is internal conf state, compared only
//!   where the corpus can pin it.
//!
//! ## Least privilege & the cutover flag
//!
//! No `setuid`, no root, no new `unsafe` beyond C-interop reads the upstream
//! already relies on (`getpwuid`, `geteuid`, `gethostname`, `strerror`). This
//! module is **not** wired into `run()`; the interactive shell activates it
//! only behind the crate's `cutover` feature (D-T6, `src/flag.rs`), which
//! defaults OFF — merging this port changes nothing at runtime until the
//! CEO's cut-over.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::config::resolve::Limits;
use crate::executor;

/// Upstream `builtincmd.builtins_list` — the commands the engine treats as
/// in-process builtins (in upstream's order).
pub const BUILTINS_LIST: [&str; 12] = [
    "cd",
    "ls",
    "clear",
    "exit",
    "export",
    "history",
    "lshow",
    "help",
    "fg",
    "bg",
    "jobs",
    "source",
];

/// Upstream `builtincmd.POLICY_COMMANDS`.
pub const POLICY_COMMANDS: [&str; 1] = ["lshow"];

/// Upstream `variables.FORBIDDEN_ENVIRON` — env var names blocked for
/// security reasons (byte-for-byte; the `BASH_FUNC_*` pattern lives in
/// [`is_forbidden_env_name`]).
pub const FORBIDDEN_ENVIRON: [&str; 25] = [
    "LD_AOUT_LIBRARY_PATH",
    "LD_AOUT_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LD_ORIGIN_PATH",
    "LD_DEBUG_OUTPUT",
    "LD_PROFILE",
    "GCONV_PATH",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "LOCPATH",
    "MALLOC_TRACE",
    "NLSPATH",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "TMPDIR",
    "TZDIR",
    "LD_USE_LOAD_BIAS",
    "LD_DEBUG",
    "LD_DYNAMIC_WEAK",
    "LD_SHOW_AUXV",
    "GETCONF_DIR",
    "LD_AUDIT",
    "NIS_PATH",
    "PATH",
];

/// Upstream `builtincmd._is_forbidden_env_name`: the forbidden list plus the
/// `^BASH_FUNC_.*$` pattern (bash function export smuggling).
pub fn is_forbidden_env_name(name: &str) -> bool {
    if FORBIDDEN_ENVIRON.contains(&name) {
        return true;
    }
    // re.compile(r"^BASH_FUNC_.*$") matches exactly the names that start
    // with "BASH_FUNC_" (the pattern spans the whole string).
    name.starts_with("BASH_FUNC_")
}

// ---------------------------------------------------------------------------
// Python-compatibility helpers (behaviour pinned by unit tests below)
// ---------------------------------------------------------------------------

/// C `strerror` text for an errno (upstream's `OSError.strerror`).
pub(crate) fn py_strerror(errno: i32) -> String {
    // SAFETY: strerror reads a static, thread-safe table; the returned
    // pointer lives for the process lifetime.
    let msg: Option<String> = unsafe {
        let ptr = nix::libc::strerror(errno);
        if ptr.is_null() {
            None
        } else {
            Some(std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned())
        }
    };
    msg.unwrap_or_else(|| format!("Unknown error {errno}"))
}

/// Python's `str(FileNotFoundError)` / `OSError` text:
/// `[Errno {n}] {strerror}: '{path}'`.
pub(crate) fn py_oserror_message(errno: i32, path: &str) -> String {
    format!("[Errno {errno}] {}: '{}'", py_strerror(errno), path)
}

/// `os.path.realpath` without the strict-existence requirement: resolve what
/// exists (symlinks included) and keep the remainder lexically, the way
/// POSIX `realpath(3)` / CPython do for non-existent tails.
pub(crate) fn py_realpath(path: &Path) -> PathBuf {
    if let Ok(resolved) = path.canonicalize() {
        return resolved;
    }
    // Longest existing prefix, then lexically append the missing tail.
    // (Component-based: `Path::file_name` is None for a `..` terminator.)
    let comps: Vec<std::path::Component> = path.components().collect();
    for i in (0..=comps.len()).rev() {
        let mut prefix: PathBuf = comps[..i].iter().collect();
        if prefix.as_os_str().is_empty() {
            prefix = if path.is_absolute() {
                PathBuf::from("/")
            } else {
                PathBuf::from(".")
            };
        }
        if let Ok(mut resolved) = prefix.canonicalize() {
            for comp in &comps[i..] {
                match comp {
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        resolved.pop();
                    }
                    other => resolved.push(other.as_os_str()),
                }
            }
            return resolved;
        }
    }
    path.to_path_buf()
}

/// `os.path.normpath` (lexical): collapse `.`/`..`, duplicate and trailing
/// slashes; keep the leading `/` for absolute paths.
pub(crate) fn py_normpath(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                match out.last() {
                    Some(&"..") | None => {
                        if !absolute {
                            out.push("..");
                        }
                    }
                    _ => {
                        out.pop();
                    }
                }
            }
            other => out.push(other),
        }
    }
    let mut joined = out.join("/");
    if absolute {
        joined = format!("/{joined}");
    }
    if joined.is_empty() {
        joined = ".".to_string();
    }
    joined
}

/// `os.path.commonpath([path, base]) == base` (upstream
/// `sec._is_path_within_base`): True when `path` is `base` or nested under
/// it. Mixed absolute/relative or no common root → false (upstream's
/// `ValueError` branch).
pub(crate) fn is_path_within_base(path: &str, base: &str) -> bool {
    let path_abs = path.starts_with('/');
    let base_abs = base.starts_with('/');
    if path_abs != base_abs {
        return false;
    }
    let p_comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    let b_comps: Vec<&str> = base.split('/').filter(|c| !c.is_empty()).collect();
    let mut common = 0;
    while common < p_comps.len() && common < b_comps.len() && p_comps[common] == b_comps[common]
    {
        common += 1;
    }
    // commonpath() == base means every base component matched.
    common == b_comps.len() && !b_comps.is_empty() || (base == "/" && path_abs)
}

/// `os.path.expanduser` (POSIX): `~`/`~/...` → `$HOME` (or the password
/// database), `~user...` → that user's home. An empty `$HOME` falls back to
/// the password database, as CPython does.
pub(crate) fn py_expanduser(path: &str) -> String {
    if !path.starts_with('~') {
        return path.to_string();
    }
    let (user, rest) = match path.find('/') {
        Some(0) => ("", &path[1..]),
        Some(i) => (&path[1..i], &path[i..]),
        None => (&path[1..], ""),
    };
    let home = if user.is_empty() {
        home_from_env_or_passwd()
    } else {
        // SAFETY: getpwnam reads the password database; the returned pointer
        // and its fields live until the next libc password call. We copy the
        // home directory out immediately. The name is NUL-terminated via
        // CString (a bare &str slice is NOT NUL-terminated — passing
        // `as_ptr` would read past the end).
        let Ok(user_c) = std::ffi::CString::new(user) else {
            return path.to_string();
        };
        unsafe {
            let pw = nix::libc::getpwnam(user_c.as_ptr());
            if pw.is_null() {
                None
            } else {
                std::ffi::CStr::from_ptr((*pw).pw_dir)
                    .to_string_lossy()
                    .into_owned()
                    .into()
            }
        }
    };
    match home {
        Some(h) => format!("{h}{rest}"),
        // Unknown user: upstream raises KeyError; the port leaves the path
        // unchanged (clean exit, recorded divergence).
        None => path.to_string(),
    }
}

/// `$HOME` or the uid's password-database home (CPython `expanduser`).
fn home_from_env_or_passwd() -> Option<String> {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return Some(h);
        }
    }
    // SAFETY: getpwuid reads the password database; copy the name out.
    let pw = unsafe { nix::libc::getpwuid(nix::libc::getuid()) };
    if pw.is_null() {
        return None;
    }
    Some(
        unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// `os.path.expandvars`: `$name` / `${name}` replaced from the environment;
/// unknown or malformed references stay literal (CPython's
/// `_expandvars` name pattern `_?[a-zA-Z]\w*`).
pub(crate) fn py_expandvars(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            // ${name} form
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(close) = input[i + 2..].find('}') {
                    let name = &input[i + 2..i + 2 + close];
                    if let Ok(value) = std::env::var(name) {
                        out.push_str(&value);
                        i = i + 2 + close + 1;
                        continue;
                    }
                    // Unknown name: emit "$" literally and rescan (CPython
                    // keeps going after the '$').
                    out.push('$');
                    i += 1;
                    continue;
                }
                // No closing '}': literal '$', rescan.
                out.push('$');
                i += 1;
                continue;
            }
            // $name form: name must start [A-Za-z_] then word chars
            // (CPython pattern `(_?[a-zA-Z]\w*)`).
            let mut j = i + 1;
            let starts_ok = j < bytes.len()
                && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_');
            if starts_ok {
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                let name = &input[i + 1..j];
                if let Ok(value) = std::env::var(name) {
                    out.push_str(&value);
                    i = j;
                    continue;
                }
            }
            out.push('$');
            i += 1;
            continue;
        }
        // Copy one UTF-8 char.
        let ch = input[i..].chars().next().expect("slice at char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Python `int(text)` for the job-id argument: surrounding whitespace,
/// optional sign, digits (single underscores between digits allowed).
/// Returns None where Python raises `ValueError`. Unicode-digit inputs are a
/// recorded gap (ASCII only here).
pub(crate) fn py_parse_int(text: &str) -> Option<i64> {
    let t = text.trim();
    let (neg, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty() {
        return None;
    }
    // Underscore rules: never first/last, never doubled.
    let mut prev_digit = false;
    for c in digits.chars() {
        if c == '_' {
            if !prev_digit {
                return None;
            }
            prev_digit = false;
            continue;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        prev_digit = true;
    }
    if !prev_digit {
        return None;
    }
    let cleaned: String = digits.chars().filter(|c| *c != '_').collect();
    let value: i64 = cleaned.parse().ok()?;
    Some(if neg { -value } else { value })
}

/// `str.strip()` then `.strip("'").strip('"')` (cd/source target cleanup).
pub(crate) fn py_strip_quotes(s: &str) -> String {
    s.trim().trim_matches('\'').trim_matches('"').to_string()
}

/// Split text into lines keeping each line's terminator (Python
/// `readlines()`), so `"{i}:  {item}"` prints byte-identically.
pub(crate) fn split_lines_keep_end(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        match rest.find('\n') {
            Some(idx) => {
                out.push(rest[..=idx].to_string());
                rest = &rest[idx + 1..];
            }
            None => {
                out.push(rest.to_string());
                rest = "";
            }
        }
    }
    out
}

/// `glob.has_magic`: `*`, `?`, `[` make a pattern a pattern.
fn has_magic(pattern: &str) -> bool {
    pattern.contains(['*', '?', '['])
}

/// fnmatch-style matcher for `glob` (upstream's wildcard `cd` support):
/// `*`, `?`, `[set]`, `[!set]` with ranges; backslash escapes are a recorded
/// gap (not needed for the parity corpus).
fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    glob_match_inner(&p, 0, &n, 0)
}

fn glob_match_inner(p: &[char], mut pi: usize, n: &[char], mut ni: usize) -> bool {
    while pi < p.len() {
        match p[pi] {
            '?' => {
                if ni >= n.len() {
                    return false;
                }
                pi += 1;
                ni += 1;
            }
            '*' => {
                // Try every suffix of n from ni.
                let mut k = ni;
                // A trailing '*' matches the rest.
                if pi + 1 == p.len() {
                    return true;
                }
                while k <= n.len() {
                    if glob_match_inner(p, pi + 1, n, k) {
                        return true;
                    }
                    k += 1;
                }
                return false;
            }
            '[' => {
                if ni >= n.len() {
                    return false;
                }
                // Find the closing ']'.
                let mut j = pi + 1;
                if j < p.len() && (p[j] == '!' || p[j] == '^') {
                    j += 1;
                }
                if j < p.len() && p[j] == ']' {
                    j += 1;
                }
                while j < p.len() && p[j] != ']' {
                    j += 1;
                }
                if j >= p.len() {
                    // No closing ']': fnmatch treats '[' as a literal.
                    return ni < n.len()
                        && n[ni] == '['
                        && glob_match_inner(&p[pi + 1..], 0, &n[ni + 1..], 0);
                }
                let negate = pi + 1 < p.len() && (p[pi + 1] == '!' || p[pi + 1] == '^');
                let set = &p[pi + 1 + usize::from(negate)..j];
                let matched = match_set(set, n[ni]);
                if matched == negate {
                    return false;
                }
                pi = j + 1;
                ni += 1;
            }
            other => {
                if ni >= n.len() || n[ni] != other {
                    return false;
                }
                pi += 1;
                ni += 1;
            }
        }
    }
    ni == n.len()
}

/// Match one char against an fnmatch set body (`a-z`, `abc`, ranges).
fn match_set(set: &[char], c: char) -> bool {
    let mut i = 0;
    while i < set.len() {
        if i + 2 < set.len() && set[i + 1] == '-' {
            if c >= set[i] && c <= set[i + 2] {
                return true;
            }
            i += 3;
            continue;
        }
        if set[i] == c {
            return true;
        }
        i += 1;
    }
    false
}

/// `glob.glob(pattern)` for the single-component-magic cases `cd` needs
/// (upstream's wildcard support): a magic-free pattern returns `[pattern]`
/// when it exists; otherwise the scan joins dirname/basename, skips hidden
/// entries unless the basename pattern starts with `.`.
pub(crate) fn py_glob(pattern: &str) -> Vec<String> {
    if !has_magic(pattern) {
        return match std::fs::metadata(pattern) {
            Ok(_) => vec![pattern.to_string()],
            Err(_) => Vec::new(),
        };
    }
    let (dir, base) = match pattern.rfind('/') {
        Some(idx) => (&pattern[..idx], &pattern[idx + 1..]),
        None => ("", pattern),
    };
    let scan = if dir.is_empty() { "." } else { dir };
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(scan) {
        Ok(entries) => entries,
        Err(_) => return out,
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    for name in names {
        if name.starts_with('.') && !base.starts_with('.') {
            continue;
        }
        if !glob_match(base, &name) {
            continue;
        }
        out.push(if dir.is_empty() {
            name
        } else {
            format!("{dir}/{name}")
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Prompt rendering (utils.getuser/gethostname/getpromptbase/parse_ps1/
// updateprompt) — cmd_cd updates conf["promptprint"] through it
// ---------------------------------------------------------------------------

/// `getpass.getuser()`: first non-empty of LOGNAME/USER/LNAME/USERNAME,
/// else the uid's password-database name.
pub(crate) fn getuser() -> String {
    for name in ["LOGNAME", "USER", "LNAME", "USERNAME"] {
        if let Ok(value) = std::env::var(name) {
            if !value.is_empty() {
                return value;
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

/// `os.uname()[1]` — the nodename via `gethostname`.
pub(crate) fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: gethostname writes at most sizeof(buf) bytes; the kernel
    // guarantees NUL termination within the buffer (or truncates cleanly).
    let len = unsafe { nix::libc::gethostname(buf.as_mut_ptr() as *mut _, buf.len()) };
    if len < 0 {
        return String::new();
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// Days-since-epoch → UTC civil time parts (Howard Hinnant's algorithm),
/// for the `$LPS1` time placeholders (`\t \T \A \@ \d`).
fn utc_parts(unix_secs: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hour = (secs / 3600) as u32;
    let min = (secs % 3600 / 60) as u32;
    let sec = (secs % 60) as u32;
    // 1970-01-01 was a Thursday; Sunday = 0.
    let weekday = (days + 4).rem_euclid(7) as u32;
    (y, m, d, hour, min, sec, weekday)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `time.gmtime()`-based strftime for the `$LPS1` placeholders. `fmt` is the
/// C format (`%H:%M:%S` etc.); `now` is injectable for deterministic tests.
fn strftime_utc(fmt: &str, now: i64) -> String {
    let (y, m, d, hour, min, sec, weekday) = utc_parts(now);
    let hour12 = {
        let h = hour % 12;
        if h == 0 {
            12
        } else {
            h
        }
    };
    let mut out = String::new();
    let mut rest = fmt;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        rest = &rest[idx + 1..];
        let spec = rest.chars().next();
        rest = match spec {
            None => break,
            Some(c) => &rest[c.len_utf8()..],
        };
        match spec {
            Some('H') => out.push_str(&format!("{hour:02}")),
            Some('M') => out.push_str(&format!("{min:02}")),
            Some('S') => out.push_str(&format!("{sec:02}")),
            Some('I') => out.push_str(&format!("{hour12:02}")),
            Some('p') => {
                out.push_str(if hour < 12 { "AM" } else { "PM" });
            }
            Some('a') => out.push_str(WEEKDAYS[weekday as usize]),
            Some('b') => out.push_str(MONTHS[(m - 1) as usize]),
            Some('d') => out.push_str(&format!("{d:02}")),
            Some('y') => out.push_str(&format!("{:02}", (y % 100).abs())),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => {}
        }
    }
    out.push_str(rest);
    out
}

/// Current UTC seconds since the epoch (for [`parse_ps1`]).
fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Upstream `utils.parse_ps1`: `$LPS1` placeholder replacement, in
/// upstream's dict order (`\u \h \H \w \W \$ \\ \t \T \A \@ \d`).
pub(crate) fn parse_ps1(ps1: &str, now: i64) -> String {
    let user = getuser();
    let host = hostname();
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let home = home_from_env_or_passwd().unwrap_or_default();
    let prompt_symbol = if unsafe { nix::libc::geteuid() } == 0 {
        "#"
    } else {
        "$"
    };
    let replacements: [(&str, String); 12] = [
        (r"\u", user),
        (r"\h", host.split('.').next().unwrap_or("").to_string()),
        (r"\H", host),
        (
            r"\w",
            if cwd.starts_with(&home) {
                cwd.replacen(&home, "~", 1)
            } else {
                cwd.clone()
            },
        ),
        (
            r"\W",
            Path::new(&cwd)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ),
        (r"\$", prompt_symbol.to_string()),
        (r"\\", "\\".to_string()),
        (r"\t", strftime_utc("%H:%M:%S", now)),
        (r"\T", strftime_utc("%I:%M:%S", now)),
        (r"\A", strftime_utc("%H:%M", now)),
        (r"\@", strftime_utc("%I:%M:%S%p", now)),
        (r"\d", strftime_utc("%a %b %d", now)),
    ];
    let mut result = ps1.to_string();
    for (placeholder, value) in replacements {
        result = result.replace(placeholder, &value);
    }
    result
}

/// Upstream `utils.getpromptbase`: `$LPS1` when set, else the configured
/// `prompt` with `%u`/`%h` substitution.
pub(crate) fn getpromptbase(conf: &Conf) -> String {
    if let Ok(ps1_env) = std::env::var("LPS1") {
        if !ps1_env.is_empty() {
            return parse_ps1(&ps1_env, now_unix());
        }
    }
    let promptbase = conf.prompt.clone();
    promptbase
        .replace("%u", &getuser())
        .replace("%h", hostname().split('.').next().unwrap_or(""))
}

/// Upstream `utils.updateprompt`: the prompt string for a path, including
/// the `~`-relativisation and the `# `/`$ ` privilege symbol.
pub(crate) fn updateprompt(path: &Path, conf: &Conf) -> String {
    let promptbase = getpromptbase(conf);
    let prompt_symbol = if unsafe { nix::libc::geteuid() } == 0 {
        "# "
    } else {
        "$ "
    };
    if std::env::var("LPS1").map(|v| !v.is_empty()).unwrap_or(false) {
        return promptbase;
    }
    let path_str = path.to_string_lossy();
    let home_str = conf.home_path.to_string_lossy().into_owned();
    let current_path = if path_str == home_str {
        "~".to_string()
    } else if conf.prompt_short == Some(1) {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else if conf.prompt_short == Some(2) {
        path_str.into_owned()
    } else if path_str.starts_with(&home_str) {
        format!("~{}", &path_str[home_str.len()..])
    } else {
        path_str.into_owned()
    };
    format!("{promptbase}:{current_path}{prompt_symbol}")
}

// ---------------------------------------------------------------------------
// Path-policy helpers (sec._split_path_acl_entries / _is_path_allowed)
// ---------------------------------------------------------------------------

/// Upstream `sec._split_path_acl_entries`: split the legacy `|`-joined ACL
/// string, trim, drop empties, canonicalize (`_safe_realpath`).
pub(crate) fn split_path_acl_entries(path_acl: &str) -> Vec<PathBuf> {
    if path_acl.is_empty() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    for token in path_acl.split('|') {
        let candidate = token.trim();
        if candidate.is_empty() {
            continue;
        }
        entries.push(py_realpath(Path::new(candidate)));
    }
    entries
}

/// Upstream `sec._is_path_allowed`: most-specific-prefix wins, ties favor
/// deny; an empty allow-list is unrestricted unless denied.
pub(crate) fn is_path_allowed(candidate: &str, allowed_roots: &[PathBuf], denied_roots: &[PathBuf]) -> bool {
    let specificity = |root: &Path| {
        let normalized = py_normpath(&root.to_string_lossy());
        if normalized == "/" {
            0
        } else {
            normalized.split('/').filter(|s| !s.is_empty()).count()
        }
    };
    let matching_allows: Vec<&PathBuf> = allowed_roots
        .iter()
        .filter(|root| is_path_within_base(candidate, &root.to_string_lossy()))
        .collect();
    let matching_denies: Vec<&PathBuf> = denied_roots
        .iter()
        .filter(|root| is_path_within_base(candidate, &root.to_string_lossy()))
        .collect();

    if allowed_roots.is_empty() {
        return matching_denies.is_empty();
    }
    if matching_allows.is_empty() {
        return false;
    }
    let best_allow = matching_allows.iter().map(|r| specificity(r) as i64).max().unwrap_or(0);
    let best_deny: i64 = matching_denies
        .iter()
        .map(|r| specificity(r) as i64)
        .max()
        .unwrap_or(-1);
    best_allow > best_deny
}

// ---------------------------------------------------------------------------
// Builtin command implementations (builtincmd.py)
// ---------------------------------------------------------------------------

/// Upstream `builtincmd.cmd_lpath`: the `Path Policy` view. Returns 0.
pub fn cmd_lpath(conf: &Conf, out: &mut dyn Write) -> i32 {
    let current_dir = py_realpath(&std::env::current_dir().unwrap_or_default());
    let current_dir_str = current_dir.to_string_lossy().into_owned();
    let allow = conf.path_allow.clone();
    let deny = conf.path_deny.clone();
    let allowed_roots = split_path_acl_entries(&allow);
    let denied_roots = split_path_acl_entries(&deny);
    let current_status = if is_path_allowed(&current_dir_str, &allowed_roots, &denied_roots) {
        "allowed"
    } else {
        "denied"
    };

    let _ = writeln!(out, "Path Policy");
    let _ = writeln!(out, "-----------");
    let _ = writeln!(out, "Current directory      : {current_dir_str} ({current_status})");
    let _ = writeln!(out, "\nAllowed paths\n-------------");
    let mut lpath_allowed: Vec<&str> = allow.split('|').filter(|p| !p.is_empty()).collect();
    lpath_allowed.sort();
    if !lpath_allowed.is_empty() {
        for path in &lpath_allowed {
            let _ = writeln!(out, "{path}");
        }
    } else {
        let _ = writeln!(out, "none");
    }

    let mut lpath_denied: Vec<&str> = deny.split('|').filter(|p| !p.is_empty()).collect();
    lpath_denied.sort();
    if !lpath_denied.is_empty() {
        let _ = writeln!(out, "\nDenied paths\n------------");
        for path in &lpath_denied {
            let _ = writeln!(out, "{path}");
        }
    }
    0
}

/// Upstream `builtincmd.cmd_lsudo`: the `Sudo Policy` view. Returns 0 when
/// sudo commands are configured, 1 when none are.
pub fn cmd_lsudo(conf: &Conf, out: &mut dyn Write) -> i32 {
    let mut sudo_commands = conf.sudo_commands.clone();
    sudo_commands.sort();
    let enabled = !sudo_commands.is_empty();

    let _ = writeln!(out, "Sudo Policy");
    let _ = writeln!(out, "-----------");
    let _ = writeln!(
        out,
        "Sudo access            : {}",
        if enabled { "enabled" } else { "disabled" }
    );
    if enabled {
        let _ = writeln!(out, "Allowed via sudo       : {}", sudo_commands.join(", "));
        return 0;
    }
    let _ = writeln!(out, "Allowed via sudo       : none");
    1
}

/// One log event upstream's `shell_context.log` would receive (level, text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogEvent {
    /// `log.error(...)`
    Error(String),
    /// `log.critical(...)`
    Critical(String),
}

/// Upstream `builtincmd.cmd_history`: persist the session history to
/// `conf.history_file` (the readline in-memory list — `history` here), then
/// print the file's lines numbered `{i}:  {item}`. Both error paths log
/// (WARN on write failure, `** Unable to read the history file: …` on read
/// failure) and return 1.
pub fn cmd_history(
    conf: &Conf,
    history: &[String],
    logs: &mut Vec<LogEvent>,
    out: &mut dyn Write,
) -> i32 {
    // readline.write_history_file(conf["history_file"])
    let mut payload = String::new();
    for item in history {
        payload.push_str(item);
        payload.push('\n');
    }
    if std::fs::write(&conf.history_file, payload.as_bytes()).is_err() {
        logs.push(LogEvent::Error(format!(
            "WARN: couldn't write history to file {}\n",
            conf.history_file.display()
        )));
        return 1;
    }
    print_history_file(&conf.history_file, logs, out)
}

/// The read-and-print half of [`cmd_history`], split out so the read-error
/// path is unit-testable without racing the write.
fn print_history_file(
    path: &Path,
    logs: &mut Vec<LogEvent>,
    out: &mut dyn Write,
) -> i32 {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            let errno = err.raw_os_error().unwrap_or(0);
            logs.push(LogEvent::Critical(format!(
                "** Unable to read the history file: {}",
                py_oserror_message(errno, &path.to_string_lossy())
            )));
            return 1;
        }
    };
    for (idx, item) in split_lines_keep_end(&text).into_iter().enumerate() {
        let _ = write!(out, "{}:  {item}", idx + 1);
    }
    0
}

/// Upstream `builtincmd.cmd_export`: `export` argument handling. Returns
/// `(retcode, forbidden var)`; a shlex `ValueError` (malformed quoting) is a
/// clean `(0, None)`, never a panic.
pub fn cmd_export(args: &str) -> (i32, Option<String>) {
    let tokens = match shlex::split(args) {
        Some(tokens) => tokens,
        None => return (0, None),
    };
    if tokens.len() >= 2 {
        if let Some((var, value)) = tokens[1].split_once('=') {
            if is_forbidden_env_name(var) {
                return (1, Some(var.to_string()));
            }
            // Upstream lets os.environ.update's ValueError escape for an
            // empty name ("export =v"); the port exits cleanly instead.
            if !var.is_empty() {
                std::env::set_var(var, value);
            }
        }
    }
    (0, None)
}

/// Upstream `builtincmd.cmd_source`: source an environment file — `export`
/// lines go through [`cmd_export`]; forbidden vars and unreadable files get
/// the upstream stderr texts.
pub fn cmd_source(envfile: &str, err: &mut dyn Write) -> i32 {
    let envfile = py_strip_quotes(envfile);
    // Upstream order: expandvars inside expanduser.
    let envfile = py_expanduser(&py_expandvars(&envfile));
    let mut retcode = 0;
    let text = match std::fs::read_to_string(&envfile) {
        Ok(text) => text,
        Err(_) => {
            let _ = writeln!(err, "lshell: unable to read environment file: {envfile}");
            return 1;
        }
    };
    for env_var in text.lines() {
        let line = env_var.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("export ") {
            let (export_ret, var) = cmd_export(line);
            if export_ret == 1 {
                if let Some(var) = var {
                    let _ = writeln!(
                        err,
                        "lshell: forbidden environment variable: {var}"
                    );
                    retcode = 1;
                }
            }
        }
    }
    retcode
}

/// Upstream `builtincmd.cmd_cd`: change directory with `~` expansion, quote
/// stripping, wildcard support (with upstream's `find("*")` truthiness
/// quirk), `-`/`oldpwd` handling, and the `lshell: {dir}: {strerror}` line
/// **on stdout** with the errno retcode. `conf` is updated in place
/// (`oldpwd`, `promptprint`).
pub fn cmd_cd(directory: &str, conf: &mut Conf, out: &mut dyn Write) -> i32 {
    let mut directory = py_expanduser(directory);
    directory = py_strip_quotes(&directory);

    if !directory.is_empty() {
        // Upstream: `if directory.find("*"):` — a `*` at position 0 is
        // falsy (skips the glob); not-found (-1) is truthy (runs it).
        if directory.find('*') != Some(0) {
            let wildall = py_glob(&directory);
            let mut wilddir: Vec<String> = wildall
                .into_iter()
                .filter(|item| std::fs::metadata(item).map(|m| m.is_dir()).unwrap_or(false))
                .collect();
            wilddir.sort();
            if let Some(first) = wilddir.into_iter().next() {
                directory = first;
            }
        }
        if directory == "-" {
            directory = conf.oldpwd.to_string_lossy().into_owned();
        }

        // Store the current directory in oldpwd (upstream: os.getcwd();
        // a vanished cwd raises upstream — the port keeps the old value).
        if let Ok(cwd) = std::env::current_dir() {
            conf.oldpwd = cwd;
        }

        let target = py_realpath(Path::new(&directory));
        match std::env::set_current_dir(&target) {
            Ok(()) => {
                let cwd =
                    std::env::current_dir().unwrap_or_else(|_| target.clone());
                conf.promptprint = updateprompt(&cwd, conf);
                0
            }
            Err(err) => {
                let errno = err.raw_os_error().unwrap_or(-1);
                let _ = writeln!(out, "lshell: {directory}: {}", py_strerror(errno));
                errno
            }
        }
    } else {
        // Empty target: go home. Upstream lets a chdir failure escape
        // uncaught; the port returns the errno with no message.
        match std::env::set_current_dir(&conf.home_path) {
            Ok(()) => {
                let cwd = std::env::current_dir().unwrap_or_else(|_| conf.home_path.clone());
                conf.promptprint = updateprompt(&cwd, conf);
                0
            }
            Err(err) => err.raw_os_error().unwrap_or(-1),
        }
    }
}

// ---------------------------------------------------------------------------
// Background jobs (builtincmd's BACKGROUND_JOBS table and friends)
// ---------------------------------------------------------------------------

/// One entry of upstream's `BACKGROUND_JOBS` (a tracked background job).
///
/// Upstream stores a `subprocess.Popen`; the port stores the observed job
/// state — `returncode` is `Popen.poll()` (`None` while running), `pid` the
/// child pid for the `fg` resume path, `timed_out` the
/// `lshell_timeout_triggered` marker. The executor's background branch
/// (a later card) fills this table; the timeout watchdog timers
/// (`_cancel_job_timeout`) belong to that wiring (recorded gap).
#[derive(Debug, Clone)]
pub struct Job {
    /// Child process id (`Popen.pid`); `None` until the wiring assigns one.
    pub pid: Option<u32>,
    /// Original command line (upstream's `lshell_cmd` attribute).
    pub command: String,
    /// `Popen.poll()`: `None` while running, the exit code or `-signal`
    /// (Python `Popen.returncode` semantics) once finished.
    pub returncode: Option<i32>,
    /// Upstream `lshell_timeout_triggered`.
    pub timed_out: bool,
}

impl Job {
    /// Upstream `job.poll()`.
    pub fn poll(&self) -> Option<i32> {
        self.returncode
    }
}

/// Upstream `builtincmd.get_job_status`.
pub fn get_job_status(job: &Job) -> &'static str {
    if job.timed_out {
        return "Timed Out";
    }
    match job.poll() {
        None => "Stopped",
        Some(0) => "Completed",
        Some(_) => "Killed",
    }
}

/// Upstream `builtincmd._job_command`.
pub fn job_command(job: &Job) -> &str {
    &job.command
}

/// Upstream `builtincmd.jobs`: drop finished jobs (cancelling their timeout
/// timers — a no-op until the executor wiring owns them), renumber the
/// survivors, and return `(idx, status, command)` rows.
pub fn jobs(table: &mut Vec<Job>) -> Vec<(usize, &'static str, String)> {
    let mut joblist = Vec::new();
    let mut active_jobs: Vec<Job> = Vec::new();
    for job in table.drain(..) {
        if job.poll().is_some() {
            // _cancel_job_timeout(job): the watchdog timer lives in the
            // executor wiring (recorded gap); nothing to cancel here.
            continue;
        }
        active_jobs.push(job);
        let idx = active_jobs.len();
        let status = get_job_status(&active_jobs[idx - 1]);
        let cmd = job_command(&active_jobs[idx - 1]).to_string();
        joblist.push((idx, status, cmd));
    }
    *table = active_jobs;
    joblist
}

/// Upstream `builtincmd.cmd_jobs`: list all backgrounded jobs with the
/// `+`/`-`/blank symbol rules. Returns 0 (the upstream `IndexError` guard is
/// unreachable in safe Rust).
pub fn cmd_jobs(table: &mut Vec<Job>, out: &mut dyn Write) -> i32 {
    let joblist = jobs(table);
    let job_count = joblist.len();
    for (i, (idx, status, cmd)) in joblist.iter().enumerate() {
        let i = i + 1; // upstream enumerates from 1
        let mut job_symbol = "+";
        if job_count > 1 {
            if i == job_count - 1 {
                job_symbol = "-";
            } else if i < job_count {
                job_symbol = " ";
            }
        }
        let _ = writeln!(out, "[{idx}]{job_symbol}  {status}        {cmd}");
    }
    0
}

/// Upstream `builtincmd.check_background_jobs`: report finished jobs
/// (Done/Failed, except user-interrupted `-2`), keep the running ones.
pub fn check_background_jobs(table: &mut Vec<Job>, out: &mut dyn Write) {
    let mut active_jobs: Vec<Job> = Vec::new();
    for (idx, job) in table.drain(..).enumerate() {
        let idx = idx + 1;
        if job.poll().is_none() {
            active_jobs.push(job);
            continue;
        }
        // _cancel_job_timeout(job): executor wiring (recorded gap).
        if job.timed_out {
            let _ = writeln!(out, "[{idx}]+  Timed Out               {}", job_command(&job));
            continue;
        }
        let status = if job.returncode == Some(0) {
            "Done"
        } else {
            "Failed"
        };
        let args = job_command(&job).to_string();
        // Only print if the job has not been interrupted by the user.
        if job.returncode != Some(-2) {
            let _ = writeln!(out, "[{idx}]+  {status}                    {args}");
        }
    }
    *table = active_jobs;
}

/// Upstream `builtincmd.cmd_bg_fg`: `bg` is never supported; `fg` resolves
/// the job id (invalid → message; absent → `current: no such job` /
/// `no such job`) and, for a running job, resumes it: SIGCONT to the job's
/// process group, blocking wait, table update. The Ctrl+Z/SIGTSTP suspend
/// dance and the SIGINT `130` path need the interactive signal wiring
/// (recorded gap; see the module docs).
pub fn cmd_bg_fg(job_type: &str, job_id_str: &str, table: &mut Vec<Job>, out: &mut dyn Write) -> i32 {
    if job_type == "bg" {
        let _ = writeln!(out, "lshell: bg not supported");
        return 1;
    }

    let job_id: i64;
    if !job_id_str.is_empty() {
        match py_parse_int(job_id_str) {
            Some(parsed) => job_id = parsed,
            None => {
                let _ = writeln!(out, "lshell: invalid job ID");
                return 1;
            }
        }
    } else if !table.is_empty() {
        job_id = table.len() as i64;
    } else {
        let _ = writeln!(out, "lshell: {job_type}: current: no such job");
        return 1;
    }

    if job_id > 0 && (job_id as usize) <= table.len() {
        let running = table[job_id as usize - 1].poll().is_none();
        if running {
            // Bring the job to the foreground and wait.
            if let Some(pid) = table[job_id as usize - 1].pid {
                if let Some(returncode) = resume_job(pid) {
                    table[job_id as usize - 1].returncode = Some(returncode);
                }
            }
            // Remove the job from the list if it has completed.
            if table[job_id as usize - 1].poll().is_some() {
                table.remove(job_id as usize - 1);
            }
            return 0;
        }
    }
    let _ = writeln!(out, "lshell: {job_type}: {job_id}: no such job");
    1
}

/// The `fg` resume core: SIGCONT to the job's process group, then a blocking
/// wait that records the exit status (Python `Popen.returncode` semantics:
/// exit code, or `-signal` when killed).
fn resume_job(pid: u32) -> Option<i32> {
    use nix::sys::signal::Signal;
    use nix::sys::wait::{waitpid, WaitStatus};
    use nix::unistd::{getpgid, Pid};

    let pid = Pid::from_raw(pid as i32);
    // Upstream: os.killpg(os.getpgid(job.pid), signal.SIGCONT). A job whose
    // pgid cannot be read stays un-signalled (upstream would raise; the port
    // stays clean and still waits — recorded alongside the signal gaps).
    if let Ok(pgid) = getpgid(Some(pid)) {
        let _ = nix::sys::signal::killpg(pgid, Signal::SIGCONT);
    }
    match waitpid(pid, None) {
        Ok(WaitStatus::Exited(_, code)) => Some(code),
        Ok(WaitStatus::Signaled(sig, ..)) => Some(-i32::from(sig)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Runtime context and dispatch
// ---------------------------------------------------------------------------

/// The runtime conf entries the builtins observe (upstream's `conf` dict,
/// narrowed to this module's keys). The shellcmd card assembles the full
/// runtime conf; this struct is the builtins' view of it.
#[derive(Debug, Clone)]
pub struct Conf {
    /// `conf["oldpwd"]` — previous directory for `cd -`.
    pub oldpwd: PathBuf,
    /// `conf["home_path"]` — home directory (`cd` with no target).
    pub home_path: PathBuf,
    /// `conf["promptprint"]` — rendered prompt (updated by `cd`).
    pub promptprint: String,
    /// `conf.get("prompt", "%u")` — prompt base template.
    pub prompt: String,
    /// `conf.get("prompt_short")` — 1: basename, 2: full path.
    pub prompt_short: Option<i32>,
    /// `conf["history_file"]` — history persistence path.
    pub history_file: PathBuf,
    /// `conf["path"][0]` — allowed path ACL (legacy `|`-joined string).
    pub path_allow: String,
    /// `conf["path"][1]` — denied path ACL.
    pub path_deny: String,
    /// `conf.get("sudo_commands", [])`.
    pub sudo_commands: Vec<String>,
    /// `conf["disable_exit"]` — read by shellcmd's `do_exit`.
    pub disable_exit: i32,
    /// Runtime limits for the `ls` delegation to [`executor::exec_cmd`].
    pub limits: Limits,
}

impl Default for Conf {
    fn default() -> Self {
        Self {
            oldpwd: PathBuf::new(),
            home_path: PathBuf::new(),
            promptprint: String::new(),
            prompt: "%u".to_string(),
            prompt_short: None,
            history_file: PathBuf::new(),
            path_allow: String::new(),
            path_deny: String::new(),
            sudo_commands: Vec::new(),
            disable_exit: 0,
            limits: Limits::default(),
        }
    }
}

/// The dispatch context: runtime conf, the readline in-memory history, the
/// background-jobs table, and the log sink (upstream's `shell_context.log`
/// `error`/`critical` calls land here as [`LogEvent`]s for the audit wiring).
#[derive(Debug, Default)]
pub struct Context {
    pub conf: Conf,
    pub history: Vec<String>,
    pub jobs: Vec<Job>,
    pub logs: Vec<LogEvent>,
}

/// Output sinks (upstream writes to `sys.stdout`/`sys.stderr`; the port
/// takes them as parameters so tests can capture them).
pub struct Outputs<'a> {
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
}

/// The builtins upstream delegates to `cmdstack` methods (shellcmd card).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delegate {
    /// `shell_context.do_help(executable)`
    Help,
    /// `shell_context.do_lshow(argument)`
    Lshow,
    /// `shell_context.do_exit(full_command)`
    Exit,
}

/// The dispatch outcome: an in-process retcode, or a shellcmd delegation.
/// Upstream's `handle_builtin_command` returns `retcode = 0` for all three
/// delegated builtins (the `do_*` return values are discarded; `do_exit`
/// normally ends the process via `sys.exit(0)` — shellcmd's scope).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Done(i32),
    Shell(Delegate),
}

/// Upstream `utils.handle_builtin_command`: the in-process builtin dispatch,
/// in upstream's `elif` order. Commands outside the chain (notably `clear`)
/// fall through to `Done(0)` with no output — reproduced exactly.
pub fn dispatch(
    full_command: &str,
    executable: &str,
    argument: &str,
    ctx: &mut Context,
    outputs: &mut Outputs,
) -> Outcome {
    match executable {
        "help" => Outcome::Shell(Delegate::Help),
        "lshow" => Outcome::Shell(Delegate::Lshow),
        "exit" => Outcome::Shell(Delegate::Exit),
        "history" => Outcome::Done(cmd_history(
            &ctx.conf,
            &ctx.history,
            &mut ctx.logs,
            outputs.out,
        )),
        "cd" => Outcome::Done(cmd_cd(argument, &mut ctx.conf, outputs.out)),
        "ls" => {
            // Upstream delegates to utils.exec_cmd; the ported executor is
            // the same seam (process-level parity via the corpus).
            let outcome = executor::exec_cmd(full_command, &ctx.conf.limits, &[]);
            Outcome::Done(outcome.retcode)
        }
        "export" => {
            let (retcode, var) = cmd_export(full_command);
            if retcode == 1 {
                if let Some(var) = var {
                    ctx.logs.push(LogEvent::Critical(format!(
                        "lshell: forbidden environment variable: {var}"
                    )));
                }
            }
            Outcome::Done(retcode)
        }
        "source" => Outcome::Done(cmd_source(argument, outputs.err)),
        "fg" | "bg" => Outcome::Done(cmd_bg_fg(executable, argument, &mut ctx.jobs, outputs.out)),
        "jobs" => Outcome::Done(cmd_jobs(&mut ctx.jobs, outputs.out)),
        _ => Outcome::Done(0),
    }
}

/// Upstream `utils._parse_command`, narrowed to what dispatch needs:
/// `(executable, argument)`, or `None` where shlex raises `ValueError`.
/// Assignment-prefix words are skipped (the executor's assignment handling
/// is the engine's, not this dispatch's).
pub fn parse_target(line: &str) -> Option<(String, String)> {
    let split = shlex::split(line)?;
    if split.is_empty() {
        return Some((String::new(), String::new()));
    }
    let mut position = 0;
    while position < split.len() && is_assignment_word(&split[position]) {
        position += 1;
    }
    if position >= split.len() {
        return Some((String::new(), String::new()));
    }
    let executable = split[position].clone();
    let argument = split[position + 1..].join(" ");
    Some((executable, argument))
}

/// Upstream `utils._is_assignment_word`: `^[A-Za-z_][A-Za-z0-9_]*=.*$`.
fn is_assignment_word(word: &str) -> bool {
    let Some(idx) = word.find('=') else {
        return false;
    };
    let name = &word[..idx];
    if name.is_empty() {
        return false;
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    // Env-mutating tests must not race each other (cargo test runs them in
    // parallel threads); same pattern as the flag module's ENV_LOCK.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    // cwd is process-global: every chdir-touching test serialises on this.
    static CWD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_env() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn lock_cwd() -> std::sync::MutexGuard<'static, ()> {
        CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn buf() -> Vec<u8> {
        Vec::new()
    }

    fn dispatch_case(
        ctx: &mut Context,
        executable: &str,
        argument: &str,
    ) -> (Outcome, String, String) {
        // Upstream's dispatch receives the full command line plus the
        // already-parsed executable/argument; rebuild the full line the same
        // way the engine would.
        let full_command = if argument.is_empty() {
            executable.to_string()
        } else {
            format!("{executable} {argument}")
        };
        let mut out = buf();
        let mut err = buf();
        let outcome = dispatch(&full_command, executable, argument, ctx, &mut Outputs {
            out: &mut out,
            err: &mut err,
        });
        (
            outcome,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    // -- constants and forbidden names --------------------------------------

    #[test]
    fn builtins_list_matches_upstream() {
        assert_eq!(
            BUILTINS_LIST,
            [
                "cd", "ls", "clear", "exit", "export", "history", "lshow",
                "help", "fg", "bg", "jobs", "source"
            ]
        );
        assert_eq!(POLICY_COMMANDS, ["lshow"]);
        assert!(FORBIDDEN_ENVIRON.contains(&"PATH"));
        assert!(FORBIDDEN_ENVIRON.contains(&"LD_PRELOAD"));
        assert!(FORBIDDEN_ENVIRON.contains(&"TMPDIR"));
        assert_eq!(FORBIDDEN_ENVIRON.len(), 25);
    }

    #[test]
    fn forbidden_env_names() {
        assert!(is_forbidden_env_name("PATH"));
        assert!(is_forbidden_env_name("LD_PRELOAD"));
        assert!(is_forbidden_env_name("TMPDIR"));
        // ^BASH_FUNC_.*$
        assert!(is_forbidden_env_name("BASH_FUNC_foo%%"));
        assert!(is_forbidden_env_name("BASH_FUNC_"));
        assert!(!is_forbidden_env_name("FOO"));
        assert!(!is_forbidden_env_name(""));
        assert!(!is_forbidden_env_name("xBASH_FUNC_y"));
    }

    // -- python-compat helpers ---------------------------------------------

    #[test]
    fn strerror_and_oserror_text() {
        assert_eq!(py_strerror(2), "No such file or directory");
        assert_eq!(py_strerror(13), "Permission denied");
        assert_eq!(
            py_oserror_message(2, "/x/y"),
            "[Errno 2] No such file or directory: '/x/y'"
        );
    }

    #[test]
    fn normpath_semantics() {
        assert_eq!(py_normpath("/a//b/./c"), "/a/b/c");
        assert_eq!(py_normpath("/a/b/../c"), "/a/c");
        assert_eq!(py_normpath("/a/"), "/a");
        assert_eq!(py_normpath("a/.."), ".");
        assert_eq!(py_normpath("/.."), "/");
        assert_eq!(py_normpath(""), ".");
        assert_eq!(py_normpath("./x"), "x");
    }

    #[test]
    fn path_within_base_semantics() {
        assert!(is_path_within_base("/var/log/x", "/var"));
        assert!(is_path_within_base("/var", "/var"));
        assert!(!is_path_within_base("/var2", "/var"));
        assert!(!is_path_within_base("/a", "/b"));
        assert!(!is_path_within_base("var", "/var")); // mixed → ValueError
        assert!(is_path_within_base("/x", "/"));
        assert!(is_path_within_base("/", "/"));
    }

    #[test]
    fn realpath_nonexistent_tail() {
        // Python: realpath('/tmp/nonexistent/x/../y') == '/tmp/nonexistent/y'
        let tmp = std::env::temp_dir();
        let input = tmp.join("lshell-p8-nope/x/../y");
        let expected = tmp.join("lshell-p8-nope/y");
        assert_eq!(py_realpath(&input), expected);
    }

    #[test]
    fn realpath_resolves_symlinks() {
        let dir = std::env::temp_dir().join(format!("lshell-p8-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        assert_eq!(
            py_realpath(&dir.join("link")),
            dir.join("real").canonicalize().unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expandvars_semantics() {
        let _guard = lock_env();
        std::env::set_var("LSHELL_P8_VAR", "value");
        assert_eq!(py_expandvars("$LSHELL_P8_VAR!"), "value!");
        assert_eq!(py_expandvars("${LSHELL_P8_VAR}!"), "value!");
        assert_eq!(py_expandvars("$LSHELL_P8_NOPE"), "$LSHELL_P8_NOPE");
        assert_eq!(py_expandvars("${LSHELL_P8_NOPE}"), "${LSHELL_P8_NOPE}");
        assert_eq!(py_expandvars("$LSHELL_P8_UNCLOSED"), "$LSHELL_P8_UNCLOSED");
        assert_eq!(py_expandvars("100$"), "100$");
        assert_eq!(py_expandvars("$"), "$");
        std::env::remove_var("LSHELL_P8_VAR");
    }

    #[test]
    fn expanduser_semantics() {
        let _guard = lock_env();
        let home = std::env::temp_dir().join("lshell-p8-home");
        std::env::set_var("HOME", &home);
        assert_eq!(py_expanduser("~"), home.to_string_lossy());
        assert_eq!(py_expanduser("~/x"), format!("{}/x", home.to_string_lossy()));
        assert_eq!(py_expanduser("/abs"), "/abs");
        // Unknown user: upstream raises KeyError; the port stays clean.
        assert_eq!(py_expanduser("~lshell_p8_nouser/x"), "~lshell_p8_nouser/x");
    }

    /// Regression (P10): the known-user branch must return the user's
    /// HOME DIRECTORY (pw_dir, NUL-terminated name into getpwnam) — not
    /// the username, and not a read past the &str slice end.
    #[test]
    fn expanduser_known_user_returns_home_dir() {
        // The expected home straight from /etc/passwd (no libc mirror).
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        let expected = passwd
            .lines()
            .filter_map(|line| line.split(':').next().map(|name| (name, line)))
            .find(|(name, _)| *name == "root")
            .map(|(_, line)| {
                line.split(':')
                    .nth(5)
                    .unwrap_or_default()
                    .to_string()
            });
        let Some(expected) = expected.filter(|h| !h.is_empty()) else {
            return; // no root entry: nothing to assert
        };
        assert_eq!(py_expanduser("~root"), expected);
        assert_eq!(py_expanduser("~root/x"), format!("{}/x", expected));
    }

    #[test]
    fn parse_int_semantics() {
        assert_eq!(py_parse_int("1"), Some(1));
        assert_eq!(py_parse_int(" 12 "), Some(12));
        assert_eq!(py_parse_int("+3"), Some(3));
        assert_eq!(py_parse_int("-4"), Some(-4));
        assert_eq!(py_parse_int("1_0"), Some(10));
        assert_eq!(py_parse_int("_1"), None);
        assert_eq!(py_parse_int("1_"), None);
        assert_eq!(py_parse_int("1__0"), None);
        assert_eq!(py_parse_int("abc"), None);
        assert_eq!(py_parse_int(""), None);
        assert_eq!(py_parse_int("1.5"), None);
    }

    #[test]
    fn strip_quotes_and_lines() {
        assert_eq!(py_strip_quotes("  'dir'  "), "dir");
        assert_eq!(py_strip_quotes("\"q\""), "q");
        // Python: strip("'") then strip('"') — "'mixed\"" → "mixed".
        assert_eq!(py_strip_quotes("'mixed\""), "mixed");
        assert_eq!(
            split_lines_keep_end("a\nb"),
            vec!["a\n".to_string(), "b".to_string()]
        );
        assert!(split_lines_keep_end("").is_empty());
    }

    #[test]
    fn glob_semantics() {
        let _cwd = lock_cwd();
        assert!(has_magic("a*"));
        assert!(!has_magic("plain"));
        // Non-magic: exists → [pattern], else [].
        let dir = std::env::temp_dir().join(format!("lshell-p8-glob-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("alpha")).unwrap();
        std::fs::create_dir(dir.join("beta")).unwrap();
        std::fs::write(dir.join("zeta"), b"").unwrap();
        let saved = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        assert_eq!(py_glob("alpha"), vec!["alpha".to_string()]);
        assert_eq!(py_glob("nope"), Vec::<String>::new());
        let mut star = py_glob("*");
        star.sort();
        assert_eq!(star, vec!["alpha", "beta", "zeta"]);
        let d = py_glob("d*");
        assert!(d.is_empty());
        std::env::set_current_dir(saved).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- path-policy helpers ------------------------------------------------

    #[test]
    fn split_acl_entries() {
        let tmp = std::env::temp_dir();
        let entries = split_path_acl_entries(&format!("/tmp||{}/usr", tmp.to_string_lossy()));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], py_realpath(Path::new("/tmp")));
        assert!(split_path_acl_entries("").is_empty());
        assert!(split_path_acl_entries(" | ").is_empty());
    }

    #[test]
    fn path_allowed_specificity() {
        // Pinned against the actual upstream code (the docstring's claim is
        // misleading — the algorithm denies deeper-deny matches, verified on
        // the host): most-specific prefix wins, ties favor deny.
        let root = PathBuf::from("/");
        let var = PathBuf::from("/var");
        let varlog = PathBuf::from("/var/log");
        // '/' allow loses to '/var' + '/var/log' deny on specificity.
        assert!(!is_path_allowed(
            "/var/log/syslog",
            std::slice::from_ref(&root),
            &[var.clone(), varlog.clone()]
        ));
        assert!(!is_path_allowed("/var", std::slice::from_ref(&root), std::slice::from_ref(&var)));
        // A deeper allow beats a shallower deny.
        assert!(is_path_allowed("/var/log/x", std::slice::from_ref(&varlog), std::slice::from_ref(&var)));
        // Empty allow-list: unrestricted unless denied.
        assert!(is_path_allowed("/etc", &[], &[]));
        assert!(!is_path_allowed("/etc", &[], &[PathBuf::from("/etc")]));
        // No matching allow → denied.
        assert!(!is_path_allowed("/opt", std::slice::from_ref(&var), &[]));
    }

    // -- cmd_lpath / cmd_lsudo ----------------------------------------------

    #[test]
    fn lpath_output_and_retcode() {
        let _cwd = lock_cwd();
        let conf = Conf {
            path_allow: "/tmp|/usr".to_string(),
            path_deny: "/tmp/x".to_string(),
            ..Default::default()
        };
        let mut out = buf();
        let ret = cmd_lpath(&conf, &mut out);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(ret, 0);
        assert!(text.starts_with("Path Policy\n-----------\nCurrent directory      : "));
        assert!(text.contains("\nAllowed paths\n-------------\n"));
        // Sorted, non-empty entries of the raw allow string.
        assert!(text.contains("/tmp\n/usr\n"));
        assert!(text.contains("\nDenied paths\n------------\n/tmp/x\n"));
        // Status line reflects the ACL check on the real cwd.
        let cwd = py_realpath(&std::env::current_dir().unwrap());
        let expected_status =
            if is_path_allowed(&cwd.to_string_lossy(), &[PathBuf::from("/tmp"), PathBuf::from("/usr")], &[PathBuf::from("/tmp/x")])
            { "allowed" } else { "denied" };
        assert!(text.contains(&format!("({expected_status})")));
    }

    #[test]
    fn lpath_empty_lists_print_none() {
        let conf = Conf::default();
        let mut out = buf();
        let ret = cmd_lpath(&conf, &mut out);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(ret, 0);
        assert!(text.contains("Allowed paths\n-------------\nnone\n"));
        assert!(!text.contains("Denied paths"));
    }

    #[test]
    fn lsudo_enabled_and_disabled() {
        let mut conf = Conf::default();
        let mut out = buf();
        assert_eq!(cmd_lsudo(&conf, &mut out), 1);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Sudo Policy\n-----------\nSudo access            : disabled\nAllowed via sudo       : none\n"
        );

        let mut out = buf();
        conf.sudo_commands = vec!["systemctl".into(), "apt".into()];
        assert_eq!(cmd_lsudo(&conf, &mut out), 0);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Sudo Policy\n-----------\nSudo access            : enabled\nAllowed via sudo       : apt, systemctl\n"
        );
    }

    // -- cmd_history ---------------------------------------------------------

    #[test]
    fn history_writes_and_prints_numbered() {
        let dir = std::env::temp_dir().join(format!("lshell-p8-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let conf = Conf {
            history_file: dir.join("hist"),
            ..Default::default()
        };
        let history: Vec<String> = vec!["cmd1".into(), "cmd2".into()];
        let mut logs = Vec::new();
        let mut out = buf();
        let ret = cmd_history(&conf, &history, &mut logs, &mut out);
        assert_eq!(ret, 0);
        assert!(logs.is_empty());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "1:  cmd1\n2:  cmd2\n"
        );
        assert_eq!(
            std::fs::read_to_string(&conf.history_file).unwrap(),
            "cmd1\ncmd2\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_write_failure_warns() {
        // A directory path: write fails (IsADirectoryError upstream).
        let conf = Conf {
            history_file: std::env::temp_dir(),
            ..Default::default()
        };
        let mut logs = Vec::new();
        let mut out = buf();
        let ret = cmd_history(&conf, &["x".to_string()], &mut logs, &mut out);
        assert_eq!(ret, 1);
        assert_eq!(logs.len(), 1);
        assert_eq!(
            logs[0],
            LogEvent::Error(format!(
                "WARN: couldn't write history to file {}\n",
                conf.history_file.display()
            ))
        );
        assert!(out.is_empty());
    }

    #[test]
    fn history_read_failure_critical() {
        let missing = std::env::temp_dir().join("lshell-p8-missing-hist-file");
        let _ = std::fs::remove_file(&missing);
        let mut logs = Vec::new();
        let mut out = buf();
        let ret = print_history_file(&missing, &mut logs, &mut out);
        assert_eq!(ret, 1);
        assert_eq!(
            logs[0],
            LogEvent::Critical(format!(
                "** Unable to read the history file: [Errno 2] No such file or directory: '{}'",
                missing.display()
            ))
        );
    }

    // -- cmd_export / dispatch export ---------------------------------------

    #[test]
    fn export_valid_forbidden_and_malformed() {
        let _guard = lock_env();
        // Valid: sets the env var.
        std::env::remove_var("LSHELL_P8_EXPORT");
        assert_eq!(cmd_export("export LSHELL_P8_EXPORT=hello"), (0, None));
        assert_eq!(std::env::var("LSHELL_P8_EXPORT").unwrap(), "hello");
        // Only the first assignment token (tokens[1]) is honoured.
        std::env::remove_var("LSHELL_P8_SECOND");
        assert_eq!(cmd_export("export LSHELL_P8_X=1 LSHELL_P8_SECOND=2"), (0, None));
        assert!(std::env::var("LSHELL_P8_SECOND").is_err());
        // Forbidden names.
        assert_eq!(cmd_export("export LD_PRELOAD=evil"), (1, Some("LD_PRELOAD".into())));
        assert_eq!(cmd_export("export PATH=evil"), (1, Some("PATH".into())));
        assert_eq!(
            cmd_export("export BASH_FUNC_foo%%=x"),
            (1, Some("BASH_FUNC_foo%%".into()))
        );
        // No assignment / no '=' / bare: clean no-ops.
        assert_eq!(cmd_export("export"), (0, None));
        assert_eq!(cmd_export("export NOEQ"), (0, None));
        // Malformed quoting: shlex ValueError → clean (0, None), no panic.
        assert_eq!(cmd_export("export \"unterminated"), (0, None));
        // Empty name: upstream raises ValueError; the port exits cleanly.
        std::env::remove_var("LSHELL_P8_EMPTY");
        assert_eq!(cmd_export("export =v"), (0, None));
    }

    #[test]
    fn dispatch_export_logs_forbidden() {
        let _guard = lock_env();
        let mut ctx = Context::default();
        let (outcome, out, err) = dispatch_case(&mut ctx, "export", "LD_PRELOAD=evil");
        assert_eq!(outcome, Outcome::Done(1));
        assert!(out.is_empty() && err.is_empty());
        assert_eq!(
            ctx.logs,
            vec![LogEvent::Critical(
                "lshell: forbidden environment variable: LD_PRELOAD".into()
            )]
        );
    }

    // -- cmd_source ----------------------------------------------------------

    #[test]
    fn source_exports_and_reports_forbidden() {
        let _guard = lock_env();
        let dir = std::env::temp_dir().join(format!("lshell-p8-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let envfile = dir.join("env");
        std::fs::write(
            &envfile,
            "# comment\n\nexport LSHELL_P8_SRC=sv\nexport LD_PRELOAD=evil\n",
        )
        .unwrap();
        std::env::remove_var("LSHELL_P8_SRC");
        let mut err = buf();
        let ret = cmd_source(&format!("'{}'", envfile.display()), &mut err);
        assert_eq!(ret, 1);
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "lshell: forbidden environment variable: LD_PRELOAD\n"
        );
        assert_eq!(std::env::var("LSHELL_P8_SRC").unwrap(), "sv");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn source_missing_file_reports_path() {
        let dir = std::env::temp_dir().join(format!("lshell-p8-src-miss-{}", std::process::id()));
        let missing = dir.join("no-env-file");
        let mut err = buf();
        let ret = cmd_source(&missing.to_string_lossy(), &mut err);
        assert_eq!(ret, 1);
        assert_eq!(
            String::from_utf8(err).unwrap(),
            format!("lshell: unable to read environment file: {}\n", missing.display())
        );
    }

    #[test]
    fn source_expands_vars_in_path() {
        let _guard = lock_env();
        let dir = std::env::temp_dir();
        let name = format!("lshell-p8-varfile-{}", std::process::id());
        let path = dir.join(&name);
        std::env::set_var("LSHELL_P8_FNAME", path.to_string_lossy().as_ref());
        std::fs::write(&path, "export LSHELL_P8_VARED=1\n").unwrap();
        std::env::remove_var("LSHELL_P8_VARED");
        let mut err = buf();
        let ret = cmd_source("$LSHELL_P8_FNAME", &mut err);
        assert_eq!(ret, 0, "err was {}", String::from_utf8(err).unwrap());
        assert_eq!(std::env::var("LSHELL_P8_VARED").unwrap(), "1");
        let _ = std::fs::remove_file(&path);
        std::env::remove_var("LSHELL_P8_FNAME");
    }

    // -- cmd_cd ---------------------------------------------------------------

    fn cd_sandbox() -> (std::path::PathBuf, std::path::PathBuf) {
        // Caller holds CWD_LOCK. Creates home/ + dir/{alpha,beta} under a
        // fresh tempdir; returns (root, home).
        let root = std::env::temp_dir().join(format!("lshell-p8-cd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home")).unwrap();
        std::fs::create_dir_all(root.join("dir/alpha")).unwrap();
        std::fs::create_dir_all(root.join("dir/beta")).unwrap();
        (root.clone(), root.join("home"))
    }

    #[test]
    fn cd_valid_relative_absolute_and_oldpwd() {
        let _cwd = lock_cwd();
        let (root, home) = cd_sandbox();
        let saved = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root).unwrap();
        let mut conf = Conf {
            home_path: home.clone(),
            oldpwd: home.clone(),
            ..Default::default()
        };

        let mut out = buf();
        assert_eq!(cmd_cd("dir", &mut conf, &mut out), 0);
        assert_eq!(std::env::current_dir().unwrap(), root.join("dir").canonicalize().unwrap());
        assert_eq!(conf.oldpwd, root.canonicalize().unwrap());
        assert!(!conf.promptprint.is_empty());

        // Absolute path.
        let mut out = buf();
        assert_eq!(cmd_cd(&root.join("home").to_string_lossy(), &mut conf, &mut out), 0);
        assert_eq!(std::env::current_dir().unwrap(), home.canonicalize().unwrap());

        std::env::set_current_dir(saved).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cd_missing_prints_upstream_line_and_errno() {
        let _cwd = lock_cwd();
        let (root, home) = cd_sandbox();
        let saved = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root).unwrap();
        let mut conf = Conf {
            home_path: home,
            ..Default::default()
        };
        let mut out = buf();
        let ret = cmd_cd("no-such-dir", &mut conf, &mut out);
        assert_eq!(ret, 2);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "lshell: no-such-dir: No such file or directory\n"
        );
        // oldpwd was still updated before the failed chdir (upstream order).
        assert_eq!(conf.oldpwd, root.canonicalize().unwrap());

        std::env::set_current_dir(saved).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cd_dash_returns_to_oldpwd() {
        let _cwd = lock_cwd();
        let (root, home) = cd_sandbox();
        let saved = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root).unwrap();
        let mut conf = Conf {
            home_path: home.clone(),
            oldpwd: root.join("dir"),
            ..Default::default()
        };

        let mut out = buf();
        assert_eq!(cmd_cd("-", &mut conf, &mut out), 0);
        assert_eq!(std::env::current_dir().unwrap(), root.join("dir").canonicalize().unwrap());

        std::env::set_current_dir(saved).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cd_empty_goes_home() {
        let _cwd = lock_cwd();
        let (root, home) = cd_sandbox();
        let saved = std::env::current_dir().unwrap();
        std::env::set_current_dir(root.join("dir")).unwrap();
        let mut conf = Conf {
            home_path: home.clone(),
            ..Default::default()
        };

        let mut out = buf();
        assert_eq!(cmd_cd("", &mut conf, &mut out), 0);
        assert_eq!(std::env::current_dir().unwrap(), home.canonicalize().unwrap());

        std::env::set_current_dir(saved).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cd_strips_quotes_and_expands_tilde() {
        let _cwd = lock_cwd();
        let (root, home) = cd_sandbox();
        let saved = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root).unwrap();
        let mut conf = Conf {
            home_path: home.clone(),
            ..Default::default()
        };

        // Quoted target.
        let mut out = buf();
        assert_eq!(cmd_cd("'dir'", &mut conf, &mut out), 0);
        assert_eq!(std::env::current_dir().unwrap(), root.join("dir").canonicalize().unwrap());

        // ~ expansion via HOME.
        let _env = lock_env();
        std::env::set_var("HOME", &root);
        let mut out = buf();
        assert_eq!(cmd_cd("~", &mut conf, &mut out), 0);
        assert_eq!(std::env::current_dir().unwrap(), root.canonicalize().unwrap());

        std::env::set_current_dir(saved).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cd_wildcard_picks_first_directory() {
        let _cwd = lock_cwd();
        let (root, home) = cd_sandbox();
        let saved = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root).unwrap();
        std::fs::create_dir_all(root.join("dga")).unwrap();
        std::fs::create_dir_all(root.join("dgb")).unwrap();
        let mut conf = Conf {
            home_path: home,
            ..Default::default()
        };

        // "d*" (find → 2, truthy): glob branch runs, first sorted dir wins.
        let mut out = buf();
        assert_eq!(cmd_cd("d*", &mut conf, &mut out), 0);
        assert_eq!(std::env::current_dir().unwrap(), root.join("dga").canonicalize().unwrap());

        std::env::set_current_dir(saved).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cd_leading_star_skips_glob_branch() {
        // Upstream quirk: directory.find("*") == 0 is falsy → no globbing.
        let _cwd = lock_cwd();
        let (root, home) = cd_sandbox();
        let saved = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root).unwrap();
        std::fs::create_dir_all(root.join("xga")).unwrap();
        let mut conf = Conf {
            home_path: home,
            ..Default::default()
        };

        let mut out = buf();
        let ret = cmd_cd("*ga", &mut conf, &mut out);
        assert_eq!(ret, 2);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "lshell: *ga: No such file or directory\n"
        );

        std::env::set_current_dir(saved).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cd_to_file_is_not_a_directory() {
        let _cwd = lock_cwd();
        let (root, home) = cd_sandbox();
        let saved = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root).unwrap();
        std::fs::write(root.join("afile"), b"x").unwrap();
        let mut conf = Conf {
            home_path: home,
            ..Default::default()
        };

        let mut out = buf();
        let ret = cmd_cd("afile", &mut conf, &mut out);
        assert_eq!(ret, 20);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "lshell: afile: Not a directory\n"
        );

        std::env::set_current_dir(saved).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    // -- dispatch ------------------------------------------------------------

    #[test]
    fn dispatch_delegates_help_lshow_exit() {
        let mut ctx = Context::default();
        assert_eq!(dispatch_case(&mut ctx, "help", ""), (Outcome::Shell(Delegate::Help), String::new(), String::new()));
        assert_eq!(dispatch_case(&mut ctx, "lshow", "sudo"), (Outcome::Shell(Delegate::Lshow), String::new(), String::new()));
        assert_eq!(dispatch_case(&mut ctx, "exit", ""), (Outcome::Shell(Delegate::Exit), String::new(), String::new()));
    }

    #[test]
    fn dispatch_clear_and_unknown_are_silent_noops() {
        // Upstream's elif chain has no "clear" branch: falls through, ret 0.
        let mut ctx = Context::default();
        let (outcome, out, err) = dispatch_case(&mut ctx, "clear", "");
        assert_eq!(outcome, Outcome::Done(0));
        assert!(out.is_empty() && err.is_empty());
        let (outcome, out, err) = dispatch_case(&mut ctx, "not-a-builtin", "");
        assert_eq!(outcome, Outcome::Done(0));
        assert!(out.is_empty() && err.is_empty());
    }

    #[test]
    fn dispatch_cd_and_source_errors() {
        let _cwd = lock_cwd();
        let mut ctx = Context::default();
        ctx.conf.home_path = std::env::temp_dir();
        let (outcome, out, _) = dispatch_case(&mut ctx, "cd", "lshell-p8-no-such");
        assert_eq!(outcome, Outcome::Done(2));
        assert_eq!(out, "lshell: lshell-p8-no-such: No such file or directory\n");

        let mut ctx = Context::default();
        let missing = std::env::temp_dir().join("lshell-p8-dispatch-no-env");
        let (outcome, _, err) = dispatch_case(&mut ctx, "source", &missing.to_string_lossy());
        assert_eq!(outcome, Outcome::Done(1));
        assert_eq!(
            err,
            format!("lshell: unable to read environment file: {}\n", missing.display())
        );
    }

    #[test]
    fn dispatch_history_write_error() {
        let mut ctx = Context::default();
        ctx.conf.history_file = std::env::temp_dir(); // a directory: write fails
        let (outcome, out, _) = dispatch_case(&mut ctx, "history", "");
        assert_eq!(outcome, Outcome::Done(1));
        assert!(out.is_empty());
        assert!(matches!(ctx.logs[0], LogEvent::Error(_)));
    }

    #[test]
    fn dispatch_ls_runs_through_executor() {
        // Upstream delegates `ls` to exec_cmd; the port does the same. The
        // child's own output goes to the real fds (process-level parity is
        // the corpus harness's job); here we pin the retcode path.
        let mut ctx = Context::default();
        let (outcome, _, _) = dispatch_case(&mut ctx, "ls", "");
        assert_eq!(outcome, Outcome::Done(0));
    }

    #[test]
    fn dispatch_jobs_family_empty_table() {
        let mut ctx = Context::default();
        let (outcome, out, _) = dispatch_case(&mut ctx, "jobs", "");
        assert_eq!(outcome, Outcome::Done(0));
        assert!(out.is_empty());

        let (outcome, out, _) = dispatch_case(&mut ctx, "fg", "");
        assert_eq!(outcome, Outcome::Done(1));
        assert_eq!(out, "lshell: fg: current: no such job\n");

        let (outcome, out, _) = dispatch_case(&mut ctx, "fg", "abc");
        assert_eq!(outcome, Outcome::Done(1));
        assert_eq!(out, "lshell: invalid job ID\n");

        let (outcome, out, _) = dispatch_case(&mut ctx, "fg", "9");
        assert_eq!(outcome, Outcome::Done(1));
        assert_eq!(out, "lshell: fg: 9: no such job\n");

        let (outcome, out, _) = dispatch_case(&mut ctx, "bg", "");
        assert_eq!(outcome, Outcome::Done(1));
        assert_eq!(out, "lshell: bg not supported\n");
    }

    // -- jobs ------------------------------------------------------------------

    fn job(command: &str, returncode: Option<i32>, timed_out: bool) -> Job {
        Job {
            pid: None,
            command: command.into(),
            returncode,
            timed_out,
        }
    }

    #[test]
    fn job_status_strings() {
        assert_eq!(get_job_status(&job("a", None, false)), "Stopped");
        assert_eq!(get_job_status(&job("a", Some(0), false)), "Completed");
        assert_eq!(get_job_status(&job("a", Some(1), false)), "Killed");
        assert_eq!(get_job_status(&job("a", None, true)), "Timed Out");
        assert_eq!(job_command(&job("sleep 5", None, false)), "sleep 5");
    }

    #[test]
    fn jobs_filters_finished_and_renumbers() {
        let mut table = vec![
            job("done-job", Some(0), false),
            job("run1", None, false),
            job("killed", Some(1), false),
            job("run2", None, false),
        ];
        let rows = jobs(&mut table);
        assert_eq!(
            rows,
            vec![
                (1, "Stopped", "run1".to_string()),
                (2, "Stopped", "run2".to_string()),
            ]
        );
        assert_eq!(table.len(), 2);
        assert_eq!(table[0].command, "run1");
    }

    #[test]
    fn cmd_jobs_symbol_rules() {
        // One running job: "+".
        let mut table = vec![job("sleep 5", None, false)];
        let mut out = buf();
        assert_eq!(cmd_jobs(&mut table, &mut out), 0);
        assert_eq!(String::from_utf8(out).unwrap(), "[1]+  Stopped        sleep 5\n");

        // Two running: second-to-last gets "-", last keeps "+".
        let mut table = vec![job("a", None, false), job("b", None, false)];
        let mut out = buf();
        cmd_jobs(&mut table, &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "[1]-  Stopped        a\n[2]+  Stopped        b\n"
        );

        // Three: first gets a blank, middle "-", last "+".
        let mut table = vec![
            job("a", None, false),
            job("b", None, false),
            job("c", None, false),
        ];
        let mut out = buf();
        cmd_jobs(&mut table, &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "[1]   Stopped        a\n[2]-  Stopped        b\n[3]+  Stopped        c\n"
        );
    }

    #[test]
    fn check_background_jobs_messages() {
        let mut table = vec![
            job("ok", Some(0), false),
            job("bad", Some(1), false),
            job("interrupted", Some(-2), false),
            // A timed-out job is finished (the watchdog killed it): the
            // timer sets both markers together upstream.
            job("slept", Some(-9), true),
            job("running", None, false),
        ];
        let mut out = buf();
        check_background_jobs(&mut table, &mut out);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            "[1]+  Done                    ok\n[2]+  Failed                    bad\n[4]+  Timed Out               slept\n"
        );
        // Only the running job stays.
        assert_eq!(table.len(), 1);
        assert_eq!(table[0].command, "running");
    }

    #[test]
    fn fg_with_finished_job_is_no_such_job() {
        let mut table = vec![job("done", Some(0), false)];
        let mut out = buf();
        assert_eq!(cmd_bg_fg("fg", "1", &mut table, &mut out), 1);
        assert_eq!(String::from_utf8(out).unwrap(), "lshell: fg: 1: no such job\n");
    }

    #[test]
    fn fg_resumes_and_reaps_a_real_child() {
        // A real (already-exited) child: fg reaps it, removes it, returns 0.
        let mut child = std::process::Command::new("true")
            .spawn()
            .expect("spawn true");
        let pid = child.id();
        let mut table = vec![Job {
            pid: Some(pid),
            command: "true".into(),
            returncode: None,
            timed_out: false,
        }];
        let mut out = buf();
        assert_eq!(cmd_bg_fg("fg", "", &mut table, &mut out), 0);
        assert!(out.is_empty());
        assert!(table.is_empty());
        // The child was reaped by the wait inside fg.
        let _ = child.wait();
    }

    // -- parse_target ----------------------------------------------------------

    #[test]
    fn parse_target_semantics() {
        assert_eq!(
            parse_target("cd /a b"),
            Some(("cd".into(), "/a b".to_string()))
        );
        assert_eq!(
            parse_target("export A=1"),
            Some(("export".into(), "A=1".to_string()))
        );
        // Assignment prefixes are skipped (executor handles them).
        assert_eq!(
            parse_target("FOO=1 ls -l"),
            Some(("ls".into(), "-l".to_string()))
        );
        assert_eq!(parse_target(""), Some((String::new(), String::new())));
        assert_eq!(parse_target("   "), Some((String::new(), String::new())));
        // shlex ValueError → None (caller handles; dispatch never panics).
        assert_eq!(parse_target("\"unterminated"), None);
    }

    // -- prompt rendering --------------------------------------------------------

    #[test]
    fn strftime_utc_matches_python() {
        // Pinned against this host's CPython/glibc (recording env, D-T5).
        assert_eq!(strftime_utc("%H:%M:%S", 1_766_500_000), "14:26:40");
        assert_eq!(strftime_utc("%I:%M:%S", 1_766_500_000), "02:26:40");
        assert_eq!(strftime_utc("%I:%M:%S%p", 1_766_500_000), "02:26:40PM");
        assert_eq!(strftime_utc("%H:%M", 1_766_500_000), "14:26");
        assert_eq!(strftime_utc("%a %b %d", 1_766_500_000), "Tue Dec 23");
    }

    #[test]
    fn updateprompt_paths_and_symbol() {
        let _guard = lock_env();
        std::env::remove_var("LPS1");
        let home = PathBuf::from("/home/p8user");
        let conf = Conf {
            prompt: "p".into(),
            home_path: home.clone(),
            ..Default::default()
        };
        let symbol = if unsafe { nix::libc::geteuid() } == 0 { "# " } else { "$ " };

        // Path == home → "~".
        assert_eq!(updateprompt(&home, &conf), format!("p:~{symbol}"));
        // Nested under home → ~suffix (string prefix, as upstream).
        assert_eq!(
            updateprompt(&home.join("work/x"), &conf),
            format!("p:~/work/x{symbol}")
        );
        // Elsewhere → full path.
        assert_eq!(
            updateprompt(Path::new("/opt"), &conf),
            format!("p:/opt{symbol}")
        );
        // prompt_short 1 → basename.
        let mut short = conf.clone();
        short.prompt_short = Some(1);
        assert_eq!(
            updateprompt(&home.join("work/x"), &short),
            format!("p:x{symbol}")
        );
        // prompt_short 2 → full path.
        let mut short2 = conf.clone();
        short2.prompt_short = Some(2);
        assert_eq!(
            updateprompt(&home.join("work/x"), &short2),
            format!("p:/home/p8user/work/x{symbol}")
        );
    }

    #[test]
    fn getpromptbase_lps1_and_substitutions() {
        let _guard = lock_env();
        let conf = Conf {
            prompt: "%u@%h".into(),
            ..Default::default()
        };
        std::env::set_var("LPS1", "PS1SET");
        assert_eq!(getpromptbase(&conf), "PS1SET");
        std::env::remove_var("LPS1");
        let base = getpromptbase(&conf);
        assert!(base.starts_with(&getuser()));
        assert!(base.contains('@'));
        // parse_ps1 replaces \u literally.
        assert!(parse_ps1(r"\u-work", 0).ends_with("-work"));
    }

    #[test]
    fn conf_defaults() {
        let conf = Conf::default();
        assert_eq!(conf.prompt, "%u");
        assert_eq!(conf.disable_exit, 0);
        assert!(conf.sudo_commands.is_empty());
    }
}