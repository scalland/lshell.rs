//! P8 parity replay: the recorded builtins corpus vs the Rust port.
//!
//! Replays `corpus/builtins_parity.jsonl` — recorded from the pinned Python
//! original (lshell 0.11.1, `orig/lshell` @ eb1b1362) via
//! `scripts/record_builtins_parity.py` — against `lshell_rs::builtins`.
//!
//! Each case runs in a forked child (env isolation + fd-level capture, the
//! same discipline as `tests/executor_parity.rs`): the child applies the
//! case's `env_set`, enters a fresh sandbox mirroring the recorder's
//! (paths tokenised `<ROOT>` in the corpus are substituted with the
//! harness's own root), invokes the port's dispatch/builtin function with
//! stdout/stderr as the sinks, and reports the structured result (retcode,
//! env delta, oldpwd, log events, delegation marker, remaining jobs) over a
//! third pipe. The parent compares every field against the recorded
//! expectation.
//!
//! Run: `cargo test --test builtins_parity`

use std::collections::BTreeMap;
use std::io::{Read, Write as _};
use std::os::unix::io::AsRawFd;

use nix::unistd::{fork, pipe, ForkResult};
use serde_json::{json, Value};

use lshell_rs::builtins::{
    self, check_background_jobs, cmd_lpath, cmd_lsudo, dispatch, Conf, Context, Job, LogEvent,
    Outputs, Outcome,
};

struct Case {
    id: String,
    kind: String,
    executable: String,
    argument: String,
    full_command: String,
    conf: Value,
    env_set: Vec<(String, String)>,
    history: Vec<String>,
    jobs: Vec<(String, Option<i32>, bool)>,
    expect: Value,
}

fn parse_case(line: &str) -> Case {
    let value: Value = serde_json::from_str(line).expect("corpus line parses");
    let get = |key: &str| {
        value
            .get(key)
            .unwrap_or_else(|| panic!("case missing key '{key}'"))
            .clone()
    };
    Case {
        id: get("id").as_str().expect("id is a string").to_string(),
        kind: get("kind").as_str().expect("kind is a string").to_string(),
        executable: get("executable").as_str().expect("executable").to_string(),
        argument: get("argument").as_str().expect("argument").to_string(),
        full_command: get("full_command").as_str().expect("full_command").to_string(),
        conf: get("conf"),
        env_set: get("env_set")
            .as_object()
            .map(|map| {
                map.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().expect("env value").to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        history: get("history")
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|v| v.as_str().expect("history line").to_string())
                    .collect()
            })
            .unwrap_or_default(),
        jobs: get("jobs")
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|v| {
                        (
                            v.get("command")
                                .and_then(Value::as_str)
                                .expect("job command")
                                .to_string(),
                            v.get("returncode").and_then(Value::as_i64).map(|c| c as i32),
                            v.get("timed_out").and_then(Value::as_bool).unwrap_or(false),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
        expect: get("expect"),
    }
}

/// The recorder's sandbox structure (scripts/record_builtins_parity.py).
fn sandbox(root: &std::path::Path) {
    std::fs::create_dir_all(root.join("home")).unwrap();
    std::fs::create_dir_all(root.join("dir/alpha")).unwrap();
    std::fs::create_dir_all(root.join("dir/beta")).unwrap();
    std::fs::create_dir_all(root.join("dga")).unwrap();
    std::fs::create_dir_all(root.join("dgb")).unwrap();
    std::fs::create_dir_all(root.join("xga")).unwrap();
    std::fs::write(root.join("afile"), b"x").unwrap();
    std::fs::write(
        root.join("envfile"),
        b"# comment\n\nexport LSHELL_P8_SRC=sv\nexport LD_PRELOAD=evil\n",
    )
    .unwrap();
}

fn tokenise(value: String, root: &std::path::Path) -> String {
    value.replace("<ROOT>", &root.to_string_lossy())
}

fn env_snapshot() -> BTreeMap<String, String> {
    std::env::vars().collect()
}

fn run_case(case: &Case, root: &std::path::Path) -> Value {
    // Pipes: child stdout, child stderr, and the structured result.
    let (out_r, out_w) = pipe().expect("pipe");
    let (err_r, err_w) = pipe().expect("pipe");
    let (res_r, res_w) = pipe().expect("pipe");

    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            unsafe {
                let _ = nix::libc::dup2(out_w.as_raw_fd(), 1);
                let _ = nix::libc::dup2(err_w.as_raw_fd(), 2);
            }
            drop(out_w);
            drop(err_w);
            // res_w stays with the child: it writes the structured result.

            for (key, value) in &case.env_set {
                std::env::set_var(key, tokenise(value.clone(), root));
            }
            std::env::set_current_dir(root).expect("enter sandbox");

            // Conf from the case (defaults mirror the recorder's driver).
            let conf_str = |key: &str, default: std::path::PathBuf| {
                case.conf
                    .get(key)
                    .and_then(Value::as_str)
                    .map(|v| tokenise(v.to_string(), root))
                    .map(std::path::PathBuf::from)
                    .unwrap_or(default)
            };
            let mut conf = Conf {
                oldpwd: conf_str("oldpwd", root.to_path_buf()),
                home_path: conf_str("home_path", root.join("home")),
                history_file: conf_str("history_file", root.join("hist")),
                ..Conf::default()
            };
            if let Some(path) = case.conf.get("path").and_then(Value::as_array) {
                conf.path_allow = path.first().and_then(Value::as_str).unwrap_or("").to_string();
                conf.path_deny = path.get(1).and_then(Value::as_str).unwrap_or("").to_string();
            }
            if let Some(sudo) = case.conf.get("sudo_commands").and_then(Value::as_array) {
                conf.sudo_commands = sudo
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect();
            }

            let mut ctx = Context {
                conf,
                history: case.history.clone(),
                jobs: case
                    .jobs
                    .iter()
                    .map(|(command, returncode, timed_out)| Job {
                        pid: None,
                        command: command.clone(),
                        returncode: *returncode,
                        timed_out: *timed_out,
                    })
                    .collect(),
                logs: Vec::new(),
            };

            let before = env_snapshot();
            let mut stdout = std::io::stdout();
            let mut stderr = std::io::stderr();
            let mut retcode: i32;
            let mut delegates: Vec<String> = Vec::new();
            let mut exited = false;
            match case.kind.as_str() {
                "dispatch" => {
                    let outcome = dispatch(
                        &tokenise(case.full_command.clone(), root),
                        &case.executable,
                        &tokenise(case.argument.clone(), root),
                        &mut ctx,
                        &mut Outputs {
                            out: &mut stdout,
                            err: &mut stderr,
                        },
                    );
                    match outcome {
                        Outcome::Done(code) => retcode = code,
                        Outcome::Shell(delegate) => {
                            retcode = 0; // upstream discards the do_* retcodes
                            match delegate {
                                builtins::Delegate::Help => delegates.push("help".into()),
                                builtins::Delegate::Lshow => delegates.push("lshow".into()),
                                builtins::Delegate::Exit => {
                                    delegates.push("exit".into());
                                    // The recorder's shim do_exit raises
                                    // SystemExit(0): the exit semantics are
                                    // shellcmd's; the marker is the boundary.
                                    exited = true;
                                }
                            }
                        }
                    }
                }
                "lpath" => retcode = cmd_lpath(&ctx.conf, &mut stdout),
                "lsudo" => retcode = cmd_lsudo(&ctx.conf, &mut stdout),
                "checkjobs" => {
                    check_background_jobs(&mut ctx.jobs, &mut stdout);
                    retcode = 0;
                }
                other => panic!("case {}: unknown kind {other}", case.id),
            }
            let _ = stdout.flush();
            let _ = stderr.flush();

            let after = env_snapshot();
            let mut env_delta = serde_json::Map::new();
            for (key, value) in &after {
                if before.get(key) != Some(value) {
                    env_delta.insert(key.clone(), json!(value));
                }
            }
            for key in before.keys() {
                if !after.contains_key(key) {
                    env_delta.insert(key.clone(), Value::Null);
                }
            }

            let result = json!({
                "retcode": retcode,
                "env_delta": env_delta,
                "oldpwd": ctx.conf.oldpwd.to_string_lossy(),
                "log_events": ctx.logs.iter().map(|event| match event {
                    LogEvent::Error(msg) => json!(["error", msg]),
                    LogEvent::Critical(msg) => json!(["critical", msg]),
                }).collect::<Vec<_>>(),
                "delegates": delegates,
                "exited": exited,
                "remaining_jobs": ctx.jobs.iter().map(|job| job.command.clone()).collect::<Vec<_>>(),
            });
            let mut res = std::fs::File::from(res_w);
            res.write_all(result.to_string().as_bytes()).unwrap();
            drop(res);
            let code = (retcode).clamp(0, 255);
            unsafe { nix::libc::_exit(code) };
        }
        Ok(ForkResult::Parent { child, .. }) => {
            drop(out_w);
            drop(err_w);
            drop(res_w);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut raw_result = Vec::new();
            std::fs::File::from(out_r).read_to_end(&mut stdout).expect("read stdout");
            std::fs::File::from(err_r).read_to_end(&mut stderr).expect("read stderr");
            std::fs::File::from(res_r)
                .read_to_end(&mut raw_result)
                .expect("read result");
            match nix::sys::wait::waitpid(Some(child), None) {
                Ok(nix::sys::wait::WaitStatus::Exited(_, _)) => {}
                other => panic!("case {}: waitpid failed: {other:?}", case.id),
            }
            let mut result: Value =
                serde_json::from_slice(&raw_result).expect("result JSON parses");
            result["stdout"] = json!(String::from_utf8_lossy(&stdout));
            result["stderr"] = json!(String::from_utf8_lossy(&stderr));
            result
        }
        Err(e) => panic!("case {}: fork failed: {e:?}", case.id),
    }
}

fn compare(expect: &Value, got: &Value, root: &std::path::Path) -> Vec<String> {
    let mut problems = Vec::new();
    let root_str = root.to_string_lossy().into_owned();
    // Deep <ROOT> substitution: expected values may nest paths inside
    // arrays (log events) and objects (env deltas).
    fn tokenise_value(value: Value, root_str: &str) -> Value {
        match value {
            Value::String(s) => Value::String(s.replace("<ROOT>", root_str)),
            Value::Array(items) => {
                Value::Array(items.into_iter().map(|v| tokenise_value(v, root_str)).collect())
            }
            Value::Object(map) => Value::Object(
                map.into_iter()
                    .map(|(k, v)| (k, tokenise_value(v, root_str)))
                    .collect(),
            ),
            other => other,
        }
    }
    let mut check = |field: &str, expected: Value| {
        let expected = tokenise_value(expected, &root_str);
        if got.get(field) != Some(&expected) {
            problems.push(format!(
                "{field}: original {:?} vs port {:?}",
                expected,
                got.get(field)
            ));
        }
    };
    for field in [
        "retcode",
        "stdout",
        "stderr",
        "env_delta",
        "oldpwd",
        "log_events",
        "delegates",
        "exited",
        "remaining_jobs",
    ] {
        if let Some(expected) = expect.get(field) {
            check(field, expected.clone());
        }
    }
    problems
}

#[test]
fn replay_builtins_corpus() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let corpus_path = manifest.join("corpus/builtins_parity.jsonl");
    let content = std::fs::read_to_string(&corpus_path)
        .unwrap_or_else(|e| panic!("cannot read corpus {}: {e}", corpus_path.display()));

    let mut cases = 0;
    let mut passed = 0;
    let mut mismatches = Vec::new();

    for (index, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let case = parse_case(line);
        cases += 1;
        let root = std::env::temp_dir().join(format!(
            "lshell-p8-replay-{}-{}",
            std::process::id(),
            index
        ));
        let _ = std::fs::remove_dir_all(&root);
        sandbox(&root);

        let got = run_case(&case, &root);
        let problems = compare(&case.expect, &got, &root);
        if problems.is_empty() {
            passed += 1;
        } else {
            mismatches.push(format!("{}: {}", case.id, problems.join("; ")));
        }
        let _ = std::fs::remove_dir_all(&root);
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