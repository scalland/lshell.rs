//! P7 parity replay: the recorded executor corpus vs the Rust port.
//!
//! Replays `corpus/executor_parity.jsonl` — recorded from the pinned Python
//! original (lshell 0.11.1, `orig/lshell` @ eb1b1362) via
//! `scripts/record_executor_parity.py` — against `lshell_rs::executor`.
//!
//! Each case runs in a forked child whose fds 1/2 are redirected to two
//! pipes, so the comparison is at the *process* level, exactly like the
//! recording: (retcode, stdout bytes, stderr bytes). The child applies the
//! case's `env_set` overrides to its own environment before calling the
//! port, mirroring how the recorder set them in the original's process.
//!
//! Run: `cargo test --test executor_parity`

use std::io::Read;
use std::os::unix::io::AsRawFd;

use nix::unistd::{fork, pipe, ForkResult};

use lshell_rs::config::resolve::Limits;
use lshell_rs::executor::exec_cmd;

struct Case {
    id: String,
    cmd: String,
    command_timeout: u32,
    max_processes: u32,
    extra_env: Vec<(String, String)>,
    env_set: Vec<(String, String)>,
    expect_retcode: i32,
    expect_stdout: String,
    expect_stderr: String,
}

fn parse_case(line: &str) -> Case {
    let value: serde_json::Value = serde_json::from_str(line).expect("corpus line parses");
    let get = |key: &str| {
        value
            .get(key)
            .unwrap_or_else(|| panic!("case missing key '{key}'"))
            .clone()
    };
    let limits = value.get("limits").cloned().unwrap_or_default();
    let expect = get("expect");
    Case {
        id: get("id").as_str().expect("id is a string").to_string(),
        cmd: get("cmd").as_str().expect("cmd is a string").to_string(),
        command_timeout: limits
            .get("command_timeout")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as u32,
        max_processes: limits
            .get("max_processes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as u32,
        extra_env: get("extra_env")
            .as_object()
            .map(|map| {
                map.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().expect("env value").to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        env_set: get("env_set")
            .as_object()
            .map(|map| {
                map.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().expect("env value").to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        expect_retcode: expect
            .get("retcode")
            .and_then(serde_json::Value::as_i64)
            .expect("expect.retcode") as i32,
        expect_stdout: expect
            .get("stdout")
            .and_then(serde_json::Value::as_str)
            .expect("expect.stdout")
            .to_string(),
        expect_stderr: expect
            .get("stderr")
            .and_then(serde_json::Value::as_str)
            .expect("expect.stderr")
            .to_string(),
    }
}

fn run_case(case: &Case) -> (i32, Vec<u8>, Vec<u8>) {
    // Two pipes: one for the child's stdout, one for its stderr — the
    // recording compared the two streams separately.
    let (out_r, out_w) = pipe().expect("pipe");
    let (err_r, err_w) = pipe().expect("pipe");

    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            // Child: point fds 1/2 at the pipes, apply env overrides, run
            // the port. Post-fork discipline: nix primitives + _exit only
            // (the env overrides use std::env, the one caveat of forking a
            // multithreaded test process — single-threaded children here).
            unsafe {
                let _ = nix::libc::dup2(out_w.as_raw_fd(), 1);
                let _ = nix::libc::dup2(err_w.as_raw_fd(), 2);
            }
            // Dropping the OwnedFd handles closes exactly once (no manual
            // close, no double-close).
            drop(out_w);
            drop(err_w);
            drop(out_r);
            drop(err_r);
            for (key, value) in &case.env_set {
                std::env::set_var(key, value);
            }
            let limits = Limits {
                command_timeout: case.command_timeout,
                max_processes: case.max_processes,
                ..Limits::default()
            };
            let outcome = exec_cmd(&case.cmd, &limits, &case.extra_env);
            let code = outcome.retcode.clamp(0, 255);
            unsafe { nix::libc::_exit(code) };
        }
        Ok(ForkResult::Parent { child, .. }) => {
            drop(out_w);
            drop(err_w);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            // Read to EOF: the write ends close when the child exits.
            let mut out_file = std::fs::File::from(out_r);
            let mut err_file = std::fs::File::from(err_r);
            out_file.read_to_end(&mut stdout).expect("read child stdout");
            err_file.read_to_end(&mut stderr).expect("read child stderr");
            match nix::sys::wait::waitpid(Some(child), None) {
                Ok(nix::sys::wait::WaitStatus::Exited(_, code)) => (code, stdout, stderr),
                other => panic!("case {}: waitpid failed: {other:?}", case.id),
            }
        }
        Err(e) => panic!("case {}: fork failed: {e:?}", case.id),
    }
}

#[test]
fn replay_executor_corpus() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let corpus_path = manifest.join("corpus/executor_parity.jsonl");
    let content = std::fs::read_to_string(&corpus_path)
        .unwrap_or_else(|e| panic!("cannot read corpus {}: {e}", corpus_path.display()));

    let mut cases = 0;
    let mut passed = 0;
    let mut mismatches = Vec::new();

    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let case = parse_case(line);
        cases += 1;
        let (retcode, stdout, stderr) = run_case(&case);
        let stdout = String::from_utf8_lossy(&stdout).into_owned();
        let stderr = String::from_utf8_lossy(&stderr).into_owned();

        let mut problems = Vec::new();
        if retcode != case.expect_retcode {
            problems.push(format!(
                "retcode: original {:?} vs port {:?}",
                case.expect_retcode, retcode
            ));
        }
        if stdout != case.expect_stdout {
            problems.push(format!(
                "stdout: original {:?} vs port {:?}",
                case.expect_stdout, stdout
            ));
        }
        if stderr != case.expect_stderr {
            problems.push(format!(
                "stderr: original {:?} vs port {:?}",
                case.expect_stderr, stderr
            ));
        }
        if problems.is_empty() {
            passed += 1;
        } else {
            mismatches.push(format!("{}: {}", case.id, problems.join("; ")));
        }
    }

    assert!(cases > 0, "corpus is empty — record it first");
    assert!(
        mismatches.is_empty(),
        "parity mismatches ({}/{} passed):\n{}",
        passed,
        cases,
        mismatches.join("\n")
    );
    eprintln!("parity: {passed}/{cases} cases replay identically");
}