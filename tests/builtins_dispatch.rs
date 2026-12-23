//! T4 integration tests: builtins dispatch (`lshell_rs::builtins::dispatch`).
//!
//! Encodes card T4's acceptance criteria for the P8 builtins port:
//! * G1 builtin coverage — every entry of upstream's `builtins_list`
//!   (`BUILTINS_LIST`, 12 commands) is exercised below;
//! * each builtin has at least one valid + one malformed case;
//! * output text parity — expected strings are the recorded upstream
//!   0.11.1 texts (the parity corpus pins these byte-for-byte; this file
//!   pins the dispatch-level contract);
//! * malformed handling — malformed args exit cleanly with the upstream
//!   message, never a panic.
//!
//! P8 landed in phase 3 (merge aeff193); this card sits after it, so these
//! tests encode existing behaviour and are expected green.
//!
//! Run: `cargo test --test builtins_dispatch`

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use lshell_rs::builtins::{
    self, parse_target, BUILTINS_LIST, Conf, Context, Job, LogEvent, Outputs, Outcome, Delegate,
};

/// cwd and the process env are global: serialise every dispatch test.
static LOCK: Mutex<()> = Mutex::new(());

/// A fresh sandbox dir per test (temp dir + tag; best-effort cleanup).
fn sandbox(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("t4_dispatch_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home")).unwrap();
    std::fs::create_dir_all(root.join("adir")).unwrap();
    root
}

fn ctx(root: &Path) -> Context {
    Context {
        conf: Conf {
            home_path: root.join("home"),
            history_file: root.join("history.txt"),
            ..Conf::default()
        },
        ..Context::default()
    }
}

fn run(
    ctx: &mut Context,
    full: &str,
    exe: &str,
    arg: &str,
) -> (Outcome, Vec<u8>, Vec<u8>) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let outcome = builtins::dispatch(
        full,
        exe,
        arg,
        ctx,
        &mut Outputs {
            out: &mut out,
            err: &mut err,
        },
    );
    (outcome, out, err)
}

fn text(buf: &[u8]) -> &str {
    std::str::from_utf8(buf).expect("utf-8 output")
}

fn has_log(logs: &[LogEvent], want: &str) -> bool {
    logs.iter()
        .any(|e| match e {
            LogEvent::Error(m) | LogEvent::Critical(m) => m == want,
        })
}

// --- G1 coverage: the 12 upstream builtins, all exercised below -----------

#[test]
fn g1_builtin_coverage() {
    let expected = [
        "cd", "ls", "clear", "exit", "export", "history", "lshow", "help", "fg", "bg", "jobs",
        "source",
    ];
    assert_eq!(BUILTINS_LIST, expected);
    // Unknown commands fall through the upstream elif chain: clean 0, no output.
    let _g = LOCK.lock().unwrap();
    let root = sandbox("coverage");
    let mut c = ctx(&root);
    let (outcome, out, _) = run(&mut c, "notabuiltin", "notabuiltin", "");
    assert_eq!(outcome, Outcome::Done(0));
    assert!(out.is_empty());
}

// --- cd -------------------------------------------------------------------

#[test]
fn cd_valid_and_malformed() {
    let _g = LOCK.lock().unwrap();
    let root = sandbox("cd");
    let orig = std::env::current_dir().unwrap();
    let target = std::fs::canonicalize(root.join("adir")).unwrap();

    // valid: existing dir → 0, cwd changed, oldpwd bookkeeping
    let mut c = ctx(&root);
    let (outcome, out, _) = run(&mut c, "cd adir", "cd", target.to_str().unwrap());
    assert_eq!(outcome, Outcome::Done(0));
    assert!(out.is_empty());
    assert_eq!(std::env::current_dir().unwrap(), target);
    assert_eq!(c.conf.oldpwd, orig.canonicalize().unwrap());
    // valid: empty target → home
    let (outcome, out, _) = run(&mut c, "cd", "cd", "");
    assert_eq!(outcome, Outcome::Done(0));
    assert!(out.is_empty());
    assert_eq!(std::env::current_dir().unwrap(), std::fs::canonicalize(root.join("home")).unwrap());
    std::env::set_current_dir(&orig).unwrap();

    // malformed: nonexistent dir → errno retcode, upstream message on stdout
    let mut c = ctx(&root);
    let missing = root.join("no-such-dir");
    let (outcome, out, _) = run(&mut c, "cd missing", "cd", missing.to_str().unwrap());
    assert_eq!(outcome, Outcome::Done(2));
    assert_eq!(text(&out), format!("lshell: {}: No such file or directory\n", missing.display()));
    std::env::set_current_dir(&orig).unwrap();
}

// --- ls (delegates to the ported executor) --------------------------------

#[test]
fn ls_valid_and_malformed() {
    let _g = LOCK.lock().unwrap();
    let root = sandbox("ls");
    let orig = std::env::current_dir().unwrap();
    std::env::set_current_dir(&root).unwrap();

    // valid: `ls` in a readable dir → 0
    let mut c = ctx(&root);
    let (outcome, _, _) = run(&mut c, "ls", "ls", "");
    assert_eq!(outcome, Outcome::Done(0));

    // malformed: `ls` on a missing path → nonzero (ls's own exit code)
    let (outcome, _, _) = run(&mut c, "ls missing-dir", "ls", "missing-dir");
    assert_ne!(outcome, Outcome::Done(0));
    std::env::set_current_dir(&orig).unwrap();
}

// --- clear (falls through the upstream chain: never dispatched) -----------

#[test]
fn clear_falls_through() {
    let _g = LOCK.lock().unwrap();
    let root = sandbox("clear");
    let mut c = ctx(&root);
    let (outcome, out, _) = run(&mut c, "clear", "clear", "");
    assert_eq!(outcome, Outcome::Done(0));
    assert!(out.is_empty());
    // malformed args change nothing: still the fall-through 0
    let (outcome, out, _) = run(&mut c, "clear --bogus", "clear", "--bogus");
    assert_eq!(outcome, Outcome::Done(0));
    assert!(out.is_empty());
}

// --- exit / help / lshow (delegated to cmdstack methods) -----------------

#[test]
fn delegated_builtins() {
    let _g = LOCK.lock().unwrap();
    let root = sandbox("deleg");
    let mut c = ctx(&root);
    // valid + malformed all delegate; dispatch discards the do_* retcode
    assert_eq!(run(&mut c, "exit", "exit", "").0, Outcome::Shell(Delegate::Exit));
    assert_eq!(run(&mut c, "exit --force", "exit", "--force").0, Outcome::Shell(Delegate::Exit));
    assert_eq!(run(&mut c, "help", "help", "").0, Outcome::Shell(Delegate::Help));
    assert_eq!(run(&mut c, "help ???", "help", "???").0, Outcome::Shell(Delegate::Help));
    assert_eq!(run(&mut c, "lshow", "lshow", "").0, Outcome::Shell(Delegate::Lshow));
    assert_eq!(run(&mut c, "lshow extra", "lshow", "extra").0, Outcome::Shell(Delegate::Lshow));
}

// --- export ---------------------------------------------------------------

#[test]
fn export_valid_and_malformed() {
    let _g = LOCK.lock().unwrap();
    let root = sandbox("export");
    let mut c = ctx(&root);
    // valid: allowed var is set, retcode 0
    let (outcome, _, _) = run(&mut c, "export TT_T4_VAR=42", "export", "TT_T4_VAR=42");
    assert_eq!(outcome, Outcome::Done(0));
    assert_eq!(std::env::var("TT_T4_VAR").unwrap(), "42");
    // malformed: forbidden var → 1 + critical log, upstream text
    let (outcome, _, _) = run(&mut c, "export LD_PRELOAD=evil", "export", "LD_PRELOAD=evil");
    assert_eq!(outcome, Outcome::Done(1));
    assert!(has_log(&c.logs, "lshell: forbidden environment variable: LD_PRELOAD"));
    // malformed quoting: clean 0, never a panic (recorded divergence)
    c.logs.clear();
    let (outcome, _, _) = run(&mut c, "export 'unterminated", "export", "'unterminated");
    assert_eq!(outcome, Outcome::Done(0));
    assert!(c.logs.is_empty());
}

// --- history --------------------------------------------------------------

#[test]
fn history_valid_and_malformed() {
    let _g = LOCK.lock().unwrap();
    let root = sandbox("history");
    let mut c = ctx(&root);
    c.history = vec!["ls".to_string(), "cd ~".to_string()];
    // valid: persists + numbered `{i}:  {item}` lines on stdout
    let (outcome, out, _) = run(&mut c, "history", "history", "");
    assert_eq!(outcome, Outcome::Done(0));
    assert_eq!(text(&out), "1:  ls\n2:  cd ~\n");
    // malformed: unwritable history file → 1 + WARN log, upstream text
    c.conf.history_file = root.join("no-such-dir").join("history.txt");
    let (outcome, _, _) = run(&mut c, "history", "history", "");
    assert_eq!(outcome, Outcome::Done(1));
    assert!(has_log(
        &c.logs,
        &format!(
            "WARN: couldn't write history to file {}\n",
            c.conf.history_file.display()
        )
    ));
}

// --- source ----------------------------------------------------------------

#[test]
fn source_valid_and_malformed() {
    let _g = LOCK.lock().unwrap();
    let root = sandbox("source");
    let envfile = root.join("envfile");
    std::fs::write(&envfile, b"export TT_T4_SRC_VAR=sv\n").unwrap();
    let mut c = ctx(&root);
    // valid: export lines applied, retcode 0
    let (outcome, _, _) = run(&mut c, "source envfile", "source", envfile.to_str().unwrap());
    assert_eq!(outcome, Outcome::Done(0));
    assert_eq!(std::env::var("TT_T4_SRC_VAR").unwrap(), "sv");
    // malformed: unreadable file → 1 + upstream stderr text
    let missing = root.join("missing-envfile");
    let (outcome, _, err) = run(&mut c, "source missing", "source", missing.to_str().unwrap());
    assert_eq!(outcome, Outcome::Done(1));
    assert_eq!(text(&err), format!("lshell: unable to read environment file: {}\n", missing.display()));
    // malformed: forbidden var inside the file → 1 + stderr text
    let bad = root.join("bad-envfile");
    std::fs::write(&bad, b"export LD_PRELOAD=evil\n").unwrap();
    let (outcome, _, err) = run(&mut c, "source bad", "source", bad.to_str().unwrap());
    assert_eq!(outcome, Outcome::Done(1));
    assert_eq!(text(&err), "lshell: forbidden environment variable: LD_PRELOAD\n");
}

// --- fg (valid resume + the three malformed messages) ----------------------

#[test]
fn fg_valid_and_malformed() {
    let _g = LOCK.lock().unwrap();
    let root = sandbox("fg");
    let mut c = ctx(&root);
    // malformed: no jobs at all → `current: no such job`
    let (outcome, out, _) = run(&mut c, "fg", "fg", "");
    assert_eq!(outcome, Outcome::Done(1));
    assert_eq!(text(&out), "lshell: fg: current: no such job\n");
    // malformed: non-numeric id → `invalid job ID`
    let (outcome, out, _) = run(&mut c, "fg abc", "fg", "abc");
    assert_eq!(outcome, Outcome::Done(1));
    assert_eq!(text(&out), "lshell: invalid job ID\n");
    // malformed: id beyond the table → `no such job`
    let (outcome, out, _) = run(&mut c, "fg 7", "fg", "7");
    assert_eq!(outcome, Outcome::Done(1));
    assert_eq!(text(&out), "lshell: fg: 7: no such job\n");
    // valid: a running job is resumed (SIGCONT + wait), removed, retcode 0.
    // A forked child that exits immediately: waitpid reaps it deterministically.
    // SAFETY (test): fork in a multithreaded test process is safe here —
    // the child arm only calls process::exit (async-signal-safe), never
    // touches user code or libc stdio; the parent reaps it via fg's wait.
    let pid = match unsafe { nix::unistd::fork() }.expect("fork") {
        nix::unistd::ForkResult::Child => std::process::exit(0),
        nix::unistd::ForkResult::Parent { child } => child,
    };
    c.jobs = vec![Job {
        pid: Some(pid.as_raw() as u32),
        command: "true".to_string(),
        returncode: None,
        timed_out: false,
    }];
    let (outcome, out, _) = run(&mut c, "fg", "fg", "");
    assert_eq!(outcome, Outcome::Done(0));
    assert!(out.is_empty());
    assert!(c.jobs.is_empty(), "completed job removed from the table");
}

// --- bg (never supported upstream) ----------------------------------------

#[test]
fn bg_valid_and_malformed() {
    let _g = LOCK.lock().unwrap();
    let root = sandbox("bg");
    let mut c = ctx(&root);
    let (outcome, out, _) = run(&mut c, "bg", "bg", "");
    assert_eq!(outcome, Outcome::Done(1));
    assert_eq!(text(&out), "lshell: bg not supported\n");
    // any id behaves the same: bg is never supported
    let (outcome, out, _) = run(&mut c, "bg 1", "bg", "1");
    assert_eq!(outcome, Outcome::Done(1));
    assert_eq!(text(&out), "lshell: bg not supported\n");
}

// --- jobs -----------------------------------------------------------------

#[test]
fn jobs_valid_and_malformed() {
    let _g = LOCK.lock().unwrap();
    let root = sandbox("jobs");
    let mut c = ctx(&root);
    // malformed: empty table → 0, no output
    let (outcome, out, _) = run(&mut c, "jobs", "jobs", "");
    assert_eq!(outcome, Outcome::Done(0));
    assert!(out.is_empty());
    // valid: running job listed with the `+` symbol; finished jobs dropped
    c.jobs = vec![
        Job { pid: None, command: "sleep 1".to_string(), returncode: None, timed_out: false },
        Job { pid: None, command: "true".to_string(), returncode: Some(0), timed_out: false },
    ];
    let (outcome, out, _) = run(&mut c, "jobs", "jobs", "");
    assert_eq!(outcome, Outcome::Done(0));
    assert_eq!(text(&out), "[1]+  Stopped        sleep 1\n");
    assert_eq!(c.jobs.len(), 1, "finished job dropped by the renumber pass");
}

// --- dispatch boundary: parse_target (upstream `_parse_command`) ----------

#[test]
fn parse_target_malformed_never_panics() {
    assert_eq!(parse_target("cd /tmp"), Some(("cd".into(), "/tmp".into())));
    assert_eq!(parse_target("VAR=1 ls"), Some(("ls".into(), String::new())));
    assert_eq!(parse_target(""), Some((String::new(), String::new())));
    // shlex ValueError upstream → None, never a panic
    assert_eq!(parse_target("export 'unterminated"), None);
}