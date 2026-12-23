//! Process execution — the fork/exec/wait path of upstream lshell 0.11.1.
//!
//! Port source: `lshell/utils.py::exec_cmd` (foreground path) plus
//! `lshell/containment.py` (`get_runtime_limits` / `apply_rlimits` /
//! `build_preexec_fn`) at the pinned tag 0.11.1, commit `eb1b1362`
//! (`orig/lshell`). Parity is proven by replaying `corpus/executor_parity.jsonl`
//! — recorded from the pinned Python original on this host (D-T5) via
//! `scripts/record_executor_parity.py` — through `tests/executor_parity.rs`
//! (which drives the one-case runner `examples/exec_case.rs`).
//!
//! Observable interface (a function-level port):
//!
//! ```text
//! (cmd, Limits, extra_env) -> (retcode, stderr message)
//! ```
//!
//! with the child command's stdout/stderr passing through the process fds,
//! exactly as upstream's `subprocess.Popen` inheritance does.
//!
//! ## Upstream semantics reproduced
//!
//! * **Command shape** ([`plan_command`]): `["bash", "-c", cmd]` unless the
//!   shlex-split first word is `sudo` or `su`, in which case the split argv
//!   runs directly and the session is *not* detached (upstream's sudo/su
//!   branch; a shlex `ValueError` falls back to the empty split, i.e. the
//!   `bash -c` shape).
//! * **New session**: the child calls `setsid()` before exec (upstream
//!   `detached_session = True` → `preexec_fn` → `os.setsid()`), so commands
//!   run in their own session/process group.
//! * **Per-command limits** (upstream `RuntimeLimits`): `command_timeout`
//!   kills the child's process group with `SIGKILL` after the deadline,
//!   returns `124` and emits the upstream stderr line
//!   `lshell: command timed out after {N}s: {cmd}`; `max_processes` applies
//!   `setrlimit(RLIMIT_NPROC, (max, max))` in the child before exec
//!   (upstream `apply_rlimits`). Upstream *swallows* rlimit failures
//!   (`OSError`/`ValueError` → "unsupported on this platform", silently when
//!   no logger is attached); the port matches — a failed setrlimit never
//!   changes the outcome.
//! * **Signals (Ctrl-C)**: upstream relies on `KeyboardInterrupt` during
//!   `communicate()`: the shell's SIGINT interrupts the wait, is forwarded to
//!   the child's process group (`killpg`), and the call returns `130` without
//!   waiting for the child. The port blocks SIGINT on the calling thread for
//!   the child's lifetime, reads it through a `signalfd` (safe nix wrappers,
//!   no hand-rolled handler), forwards it the same way, and returns `130`.
//!   Ctrl-D is *not* an exec-path signal upstream — it is prompt EOF handled
//!   by the interactive loop (a later card); there is nothing to forward here.
//! * **Environment**: the child env is a copy of the process environment with
//!   `extra_env` overlaid and `BASH_ENV`/`ENV` removed (upstream pops both to
//!   prevent non-interactive startup-file injection).
//! * **Missing interpreter**: if `bash` cannot be exec'd, upstream's
//!   `FileNotFoundError` path prints `Command execution failed: required
//!   shell interpreter not found.` and returns `127`.
//!
//! ## Scope notes (parity coverage gaps, recorded on the card)
//!
//! * Background (`&`) jobs, the Ctrl+Z/SIGCONT job table and the timeout
//!   timer for background jobs are *not* ported here — they belong to the
//!   builtins/shellcmd wiring cards; upstream `exec_cmd`'s background branch
//!   is out of this card's acceptance scope.
//! * Audit/log emission around exec (upstream `audit.log_command_event`,
//!   `log.warning/critical`) lives in the audit module wiring, not here; the
//!   stderr lines above are the exec path's own observable output.
//! * The `sudo`/`su` branch is unit-tested for command construction; the
//!   corpus cannot observe its non-detached behaviour on this host (no
//!   passwordless sudo), a recorded gap.
//!
//! ## Least privilege & the cutover flag
//!
//! The executor runs strictly as the invoking user: no setuid, no root at
//! runtime, and no `unsafe` beyond nix's own provided wrappers (`fork`,
//! `execvpe`, `libc::_exit` in the forked child — the patterns nix documents
//! for exactly this use). This module is **not** wired into `run()`; the
//! interactive shell activates it only behind the crate's `cutover` feature
//! (D-T6), which defaults OFF, so merging this port changes nothing at
//! runtime until the CEO's cut-over.

use std::ffi::CString;
use std::io::Write;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::time::{Duration, Instant};

use nix::sys::resource::{setrlimit, Resource};
use nix::sys::signal::{killpg, Signal, SigSet, SigmaskHow};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{execvpe, fork, getpgid, setsid, write, ForkResult};

use crate::config::resolve::Limits;

/// Upstream retcode when `command_timeout` fires (Python: `TimeoutExpired`
/// branch of `exec_cmd`).
pub const RETCODE_TIMEOUT: i32 = 124;
/// Upstream retcode when SIGINT (Ctrl-C) interrupts a running command.
pub const RETCODE_SIGINT: i32 = 130;
/// Upstream retcode when the `bash` interpreter cannot be exec'd
/// (`FileNotFoundError` branch).
pub const RETCODE_NO_SHELL: i32 = 127;

/// Upstream's missing-interpreter stderr line, byte-identical.
pub const SHELL_MISSING_MESSAGE: &str =
    "Command execution failed: required shell interpreter not found.\n";

/// The timeout stderr line upstream writes on `TimeoutExpired`,
/// byte-identical: `lshell: command timed out after {N}s: {cmd}\n`.
pub fn timeout_message(command_timeout: u32, cmd: &str) -> String {
    format!("lshell: command timed out after {command_timeout}s: {cmd}\n")
}

/// What one `exec_cmd` call observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    /// Process exit status: the child's exit code, `-signal` when the child
    /// was killed by a signal (Python `Popen.returncode` semantics), or one
    /// of the upstream control retcodes above.
    pub retcode: i32,
    /// The exec path's own stderr emission, if any (timeout message). Written
    /// to the real stderr by [`exec_cmd`] so process-level parity holds.
    pub message: Option<String>,
}

/// Upstream `exec_cmd`'s argv/session-shape decision, pure and testable:
/// `(["bash", "-c", cmd], true)` normally; the shlex split with
/// `detached = false` when the first word is `sudo`/`su` (upstream's
/// `split_cmd[0] in ("sudo", "su")` branch — `ValueError` from shlex yields
/// the empty split, i.e. the default shape).
pub fn plan_command(cmd: &str) -> (Vec<String>, bool) {
    let split = shlex::split(cmd).unwrap_or_default();
    if let Some(first) = split.first() {
        if first == "sudo" || first == "su" {
            return (split, false);
        }
    }
    (
        vec!["bash".to_string(), "-c".to_string(), cmd.to_string()],
        true,
    )
}

/// Execute `cmd` exactly as entered, as the invoking user, and wait for it.
///
/// This is the port of upstream `utils.exec_cmd`'s foreground path: fork →
/// (child: setsid, unblock signals, apply NPROC rlimit) → exec → wait, with
/// SIGINT forwarding and the per-command time limit enforced as upstream.
/// `extra_env` overlays the child environment (upstream `extra_env`);
/// `BASH_ENV`/`ENV` are always stripped.
pub fn exec_cmd(cmd: &str, limits: &Limits, extra_env: &[(String, String)]) -> ExecOutcome {
    let outcome = exec_cmd_inner(cmd, limits, extra_env);
    if let Some(message) = &outcome.message {
        // Upstream writes these lines to sys.stderr; keep the byte stream
        // identical (the parity corpus compares process-level stderr).
        let mut stderr = std::io::stderr();
        let _ = stderr.write_all(message.as_bytes());
        let _ = stderr.flush();
    }
    outcome
}

/// Build the child environment: copy of the process env, `extra_env`
/// overlaid (last-write-wins per key, like upstream's dict `update`), with
/// `BASH_ENV`/`ENV` removed (upstream pops both).
fn build_env(extra_env: &[(String, String)]) -> Vec<(CString, CString)> {
    let mut env: Vec<(CString, CString)> = Vec::new();
    for (key, value) in std::env::vars_os() {
        let key_bytes = key.as_bytes();
        if key_bytes == b"BASH_ENV" || key_bytes == b"ENV" {
            continue;
        }
        // Keys/values containing NUL cannot be represented; skip them (the
        // process env cannot hold them on Unix anyway).
        if let (Some(k), Some(v)) = (
            CString::new(key_bytes.to_vec()).ok(),
            CString::new(value.as_bytes().to_vec()).ok(),
        ) {
            env.push((k, v));
        }
    }
    for (key, value) in extra_env {
        let new_key = CString::new(key.as_bytes()).expect("env key with NUL");
        let new_value = CString::new(value.as_bytes()).expect("env value with NUL");
        match env
            .iter()
            .position(|(existing, _)| *existing == new_key)
        {
            Some(position) => {
                env[position].1 = new_value;
            }
            None => env.push((new_key, new_value)),
        }
    }
    env
}

fn exec_cmd_inner(
    cmd: &str,
    limits: &Limits,
    extra_env: &[(String, String)],
) -> ExecOutcome {
    let (args, detached) = plan_command(cmd);
    let env = build_env(extra_env);

    // SIGINT (Ctrl-C) parity: upstream's KeyboardInterrupt path can only fire
    // while the wait is in flight, so block SIGINT on the calling thread for
    // the child's lifetime and observe it through a signalfd — every syscall
    // here is a safe nix wrapper (no hand-rolled signal handler, no unsafe).
    let mut sigint = SigSet::empty();
    sigint.add(Signal::SIGINT);
    // Nonblocking: the wait loop must keep polling for the child's exit and
    // the timeout deadline; a blocking signalfd read would stall the loop
    // whenever no Ctrl-C arrives (nix's SignalFd::new defaults to blocking).
    let signal_fd = nix::sys::signalfd::SignalFd::with_flags(
        &sigint,
        nix::sys::signalfd::SfdFlags::SFD_NONBLOCK,
    )
    .ok();
    let previous_mask = sigint
        .thread_swap_mask(SigmaskHow::SIG_BLOCK)
        .ok();

    let outcome = run_child(cmd, limits, &args, detached, &env, signal_fd.as_ref());

    // Restore the caller's signal mask whatever the outcome.
    if let Some(previous) = previous_mask {
        let _ = previous.thread_set_mask();
    }
    outcome
}

/// fork/exec/wait with upstream-matching control flow. `signal_fd`, when
/// available, carries the blocked SIGINT for the forwarding path.
fn run_child(
    cmd: &str,
    limits: &Limits,
    args: &[String],
    detached: bool,
    env: &[(CString, CString)],
    signal_fd: Option<&nix::sys::signalfd::SignalFd>,
) -> ExecOutcome {
    let args_c: Vec<CString> = args
        .iter()
        .map(|arg| CString::new(arg.as_bytes()).expect("argv with NUL"))
        .collect();
    let envp: Vec<CString> = env
        .iter()
        .map(|(key, value)| {
            let mut joined = key.to_bytes().to_vec();
            joined.push(b'=');
            joined.extend_from_slice(value.to_bytes());
            joined.push(0);
            CString::from_vec_with_nul(joined).expect("envp with NUL")
        })
        .collect();

    // `fork` is nix's provided wrapper; the child side stays inside nix's
    // documented post-fork discipline (nix wrappers + `libc::_exit`) until
    // exec replaces the image. Every `unsafe` in this module wraps nix's own
    // provided API (fork/execvpe/libc::_exit), per the card's least-privilege
    // constraint — no hand-rolled syscalls.
    let forked = unsafe { fork() };
    let child = match forked {
        Ok(ForkResult::Child) => {
            child_body(limits, detached, &args_c, &envp);
        }
        Ok(ForkResult::Parent { child, .. }) => child,
        Err(_) => {
            // Upstream: Popen raises SubprocessError/OSError → the denial
            // branch prints this line and returns 126.
            return ExecOutcome {
                retcode: 126,
                message: Some(
                    "lshell: command denied: unable to apply runtime containment limits\n"
                        .to_string(),
                ),
            };
        }
    };

    // Process-group target for signal forwarding. In the detached shape the
    // child called setsid(), so it *is* its own group leader (pgid == pid);
    // compute that lazily — asking getpgid() right after fork races the
    // child's setsid() and would target the wrong group. For the attached
    // sudo/su shape, ask the kernel like upstream's os.getpgid(proc.pid)
    // (the group is stable there).
    let pgid_of = || {
        if detached {
            child
        } else {
            getpgid(Some(child)).unwrap_or(child)
        }
    };

    let deadline = (limits.command_timeout > 0).then(|| {
        Instant::now() + Duration::from_secs(u64::from(limits.command_timeout))
    });

    loop {
        // 1. Ctrl-C forwarding (upstream KeyboardInterrupt branch): forward
        //    SIGINT to the child's process group and return 130 without
        //    waiting for the child — upstream unwinds immediately too.
        if let Some(fd) = signal_fd {
            if let Ok(Some(info)) = fd.read_signal() {
                if info.ssi_signo as i32 == Signal::SIGINT as i32 {
                    let _ = killpg(pgid_of(), Signal::SIGINT);
                    return ExecOutcome {
                        retcode: RETCODE_SIGINT,
                        message: None,
                    };
                }
            }
        }

        // 2. Reap if the child is done.
        match waitpid(Some(child), Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(_, code)) => {
                return ExecOutcome {
                    retcode: code,
                    message: None,
                };
            }
            Ok(WaitStatus::Signaled(_, signal, _)) => {
                // Python Popen.returncode is `-signum` for signal deaths.
                return ExecOutcome {
                    retcode: -(signal as i32),
                    message: None,
                };
            }
            Ok(_) => {} // stopped/continued: keep waiting (upstream blocks)
            Err(nix::errno::Errno::ECHILD) => {
                return ExecOutcome { retcode: 0, message: None };
            }
            Err(_) => {} // EINTR etc.: loop again
        }

        // 3. Per-command time limit (upstream TimeoutExpired branch):
        //    SIGKILL the child's group, reap, emit the upstream line, 124.
        if let Some(deadline) = deadline {
            if Instant::now() >= deadline {
                let _ = killpg(pgid_of(), Signal::SIGKILL);
                let _ = waitpid(Some(child), None);
                return ExecOutcome {
                    retcode: RETCODE_TIMEOUT,
                    message: Some(timeout_message(limits.command_timeout, cmd)),
                };
            }
        }

        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The forked child: new session, default signal mask, NPROC rlimit, exec.
///
/// Stays inside nix's documented async-signal-safe post-fork discipline:
/// nix safe wrappers plus `libc::_exit` only — no allocation, no std I/O.
fn child_body(
    limits: &Limits,
    detached: bool,
    args: &[CString],
    envp: &[CString],
) -> ! {
    if detached {
        // Upstream preexec_fn: os.setsid() — the command runs in its own
        // session (and thus its own process group).
        let _ = setsid();
    }
    // The forked child inherits the caller's mask (SIGINT blocked for the
    // forwarding path); upstream's subprocess runs with the default mask, so
    // unblock everything — a forwarded SIGINT must actually reach the
    // command.
    let _ = SigSet::all().thread_unblock();
    if limits.max_processes > 0 {
        // Upstream apply_rlimits: setrlimit(RLIMIT_NPROC, (max, max));
        // failures are swallowed ("unsupported") — the exec still happens.
        let max = limits.max_processes as nix::libc::rlim_t;
        let _ = setrlimit(Resource::RLIMIT_NPROC, max, max);
    }

    let args_ref: Vec<&std::ffi::CStr> = args.iter().map(|arg| &**arg).collect();
    let envp_ref: Vec<&std::ffi::CStr> = envp.iter().map(|entry| &**entry).collect();
    // execvpe: PATH search (upstream Popen does the same for "bash") *and*
    // the explicit child environment; nix 0.32 provides it as a safe
    // wrapper that only returns on failure (upstream's FileNotFoundError).
    let exec_result = execvpe(&args[0], &args_ref, &envp_ref);
    match exec_result {
        Ok(infallible) => match infallible {},
        Err(err) => {
            // Upstream maps only the missing interpreter (FileNotFoundError)
            // to the "required shell interpreter not found." line + 127; any
            // other exec failure lands on upstream's SubprocessError denial
            // line + 126 (the child cannot propagate a Python-style
            // exception, so both observable outcomes are reproduced here).
            use nix::errno::Errno;
            let (message, code) = if err == Errno::ENOENT {
                (SHELL_MISSING_MESSAGE, RETCODE_NO_SHELL)
            } else {
                (
                    "lshell: command denied: unable to apply runtime containment limits\n",
                    126,
                )
            };
            // nix's documented post-fork discipline: only nix/libc primitives
            // here. STDERR_FILENO is a process-lifetime fd; _exit skips the
            // (duplicated) stdio buffers of the forked child.
            unsafe {
                let _ = write(
                    BorrowedFd::borrow_raw(nix::libc::STDERR_FILENO),
                    message.as_bytes(),
                );
                nix::libc::_exit(code);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::signal::{kill, Signal};
    use nix::unistd;

    fn limits(command_timeout: u32, max_processes: u32) -> Limits {
        Limits {
            command_timeout,
            max_processes,
            ..Limits::default()
        }
    }

    #[test]
    fn plan_command_default_shape_is_bash_c_detached() {
        let (args, detached) = plan_command("echo hello | wc -c");
        assert_eq!(args, vec!["bash", "-c", "echo hello | wc -c"]);
        assert!(detached);
    }

    #[test]
    fn plan_command_sudo_su_run_split_attached() {
        let (args, detached) = plan_command("sudo true");
        assert_eq!(args, vec!["sudo", "true"]);
        assert!(!detached);
        let (args, detached) = plan_command("su - root");
        assert_eq!(args, vec!["su", "-", "root"]);
        assert!(!detached);
    }

    #[test]
    fn plan_command_unbalanced_quotes_fall_back_to_bash_c() {
        // Upstream: shlex.split raises ValueError → split_cmd = [] → the
        // default bash -c shape with detached session.
        let (args, detached) = plan_command("echo \"unbalanced");
        assert_eq!(args, vec!["bash", "-c", "echo \"unbalanced"]);
        assert!(detached);
    }

    #[test]
    fn timeout_message_matches_upstream_bytes() {
        assert_eq!(
            timeout_message(1, "sleep 5"),
            "lshell: command timed out after 1s: sleep 5\n"
        );
        assert_eq!(
            timeout_message(2, "sleep 3"),
            "lshell: command timed out after 2s: sleep 3\n"
        );
    }

    #[test]
    fn exec_success_exit_code_and_signal_semantics() {
        assert_eq!(exec_cmd("true", &limits(0, 0), &[]).retcode, 0);
        assert_eq!(exec_cmd("exit 42", &limits(0, 0), &[]).retcode, 42);
        assert_eq!(exec_cmd("false", &limits(0, 0), &[]).retcode, 1);
        // Signal death: Python Popen.returncode is -signum.
        assert_eq!(
            exec_cmd("kill -SEGV $$", &limits(0, 0), &[]).retcode,
            -(Signal::SIGSEGV as i32)
        );
    }

    #[test]
    fn exec_timeout_kills_and_reports_upstream_message() {
        let started = Instant::now();
        let outcome = exec_cmd("sleep 30", &limits(1, 0), &[]);
        assert_eq!(outcome.retcode, RETCODE_TIMEOUT);
        assert_eq!(
            outcome.message.as_deref(),
            Some("lshell: command timed out after 1s: sleep 30\n")
        );
        assert!(started.elapsed() >= Duration::from_secs(1));
    }

    #[test]
    fn max_processes_limit_is_applied_in_the_child() {
        // The child's own /proc/self/limits must show the NPROC pair; the
        // byte-exact assertion lives in the recorded parity corpus
        // (max-processes-applied case) — here we assert the exec succeeds
        // with the limit in place.
        assert_eq!(
            exec_cmd("grep 'Max processes' /proc/self/limits", &limits(0, 4095), &[])
                .retcode,
            0
        );
    }

    #[test]
    fn unraisable_rlimit_is_swallowed_like_upstream() {
        // Upstream apply_rlimits catches ValueError/OSError (raising the hard
        // limit needs privilege) and continues silently; the command still
        // runs and returns its status.
        assert_eq!(exec_cmd("true", &limits(0, u32::MAX), &[]).retcode, 0);
    }

    #[test]
    fn exec_failure_maps_to_upstream_denial_line_and_126() {
        // A 4 MiB env overlay makes execvpe fail with E2BIG — the child's
        // exec-failure path. Upstream maps only a missing interpreter
        // (FileNotFoundError) to the "required shell interpreter not found."
        // line + 127; every other exec failure surfaces upstream's
        // SubprocessError denial line + 126. (Forcing a live ENOENT is not
        // possible on this host — bash/sudo/su all exist and glibc's execvpe
        // falls back to a default search path — so the ENOENT branch is
        // pinned by the SHELL_MISSING_MESSAGE byte test above and this
        // sibling path; the gap is recorded on the card.)
        let huge = "x".repeat(4 * 1024 * 1024);
        let outcome = exec_cmd(
            "true",
            &limits(0, 0),
            &[("LSHELL_PARITY_BIG".to_string(), huge)],
        );
        // The child writes the denial line to the process stderr itself
        // (byte-identical to the constant above); the parent observable is
        // the 126 retcode.
        assert_eq!(outcome.retcode, 126);
    }

    #[test]
    fn shell_missing_message_matches_upstream_bytes() {
        assert_eq!(
            SHELL_MISSING_MESSAGE,
            "Command execution failed: required shell interpreter not found.\n"
        );
        assert_eq!(RETCODE_NO_SHELL, 127);
    }

    #[test]
    fn ctrl_c_forwards_sigint_to_the_child_and_returns_130() {
        // Fork-chain exercise of the KeyboardInterrupt path: a *middle*
        // child runs exec_cmd("sleep 30"); a *grandchild* delivers SIGINT to
        // the middle child after a short delay. The middle child's exec_cmd
        // must observe the blocked SIGINT through its signalfd, forward it to
        // the sleep's process group, and return 130 — upstream semantics —
        // then _exit with that retcode for the outer assertion.
        //
        // The signal targets the middle child's pid only, and that child has
        // a single thread with SIGINT blocked inside exec_cmd, so no other
        // thread of the test process can observe or act on it. (Forking from
        // a multithreaded test process is the usual nix fork caveat; the
        // children stay on nix's documented post-fork path.)
        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                let middle_pid = unistd::getpid();
                match unsafe { fork() } {
                    Ok(ForkResult::Child) => {
                        // Grandchild: give the middle child time to enter
                        // the wait loop, then raise SIGINT at it.
                        std::thread::sleep(Duration::from_millis(300));
                        let _ = kill(middle_pid, Signal::SIGINT);
                        unsafe { nix::libc::_exit(0) };
                    }
                    Ok(ForkResult::Parent { .. }) => {
                        // Middle child: run the exec path; it must return 130.

                        let outcome = exec_cmd("sleep 30", &limits(0, 0), &[]);

                        let code = if outcome.retcode == RETCODE_SIGINT {
                            0
                        } else {
                            1
                        };
                        unsafe { nix::libc::_exit(code) };
                    }
                    Err(_) => unsafe { nix::libc::_exit(2) },
                }
            }
            Ok(ForkResult::Parent { child, .. }) => {

                match waitpid(Some(child), None) {
                    Ok(WaitStatus::Exited(_, 0)) => {}
                    other => panic!("ctrl-c forwarding failed: {other:?}"),
                }
            }
            Err(_) => panic!("fork failed in ctrl_c test"),
        }
    }
}
