//! T13 — integration tests for the RESOLVED policy (P5, `config::resolve`):
//! section precedence (`user > group > default`, primary group winning),
//! `+`/`-` list-edit semantics, `include_dir` overlays, and the ±
//! list-edit ORDER-INDEPENDENCE property — the property round-2 moved out
//! of T10 because it needs P5's resolved policy (T10's header says the
//! same). Gate: Q2 (`cargo test --locked`); phase 4, after P5 landed.
//!
//! Seeded from the pinned upstream 0.11.1 (tag `eb1b1362`):
//! * `test/test_config.py` — test_55 (all-minus), test_58 (plus/minus
//!   chain), test_59a/b/c (forbidden removals);
//! * `test/test_policy.py` — test_resolve_policy_precedence_and_overrides,
//!   test_resolve_policy_plus_minus_supported_for_all_list_merge_keys;
//! * `lshell/checkconfig.py` — `get_config` precedence chain and
//!   `minusplus` merge semantics; `lshell/configschema.py` —
//!   `parse_config_value` DEDUP (`list(set(...))` over DEDUP_LIST_KEYS).
//!
//! Upstream fidelity note (why some tests here are RED against the current
//! port): upstream `minusplus` re-reads the stored list through
//! `_parse_config_value` at the START OF EVERY ± operation, and
//! `parse_config_value` dedups DEDUP_LIST_KEYS (`list(set(...))`). A `+`
//! that re-adds an item already in the list therefore stores a duplicate,
//! but the NEXT operation sees the deduped list — so
//! `['ls'] + ['ls'] - ['ls']` resolves to `[]` upstream, while the current
//! port (minusplus without the per-operation dedup) keeps `['ls']`. The
//! `duplicate_*` tests and the reference-semantics property below pin the
//! upstream behavior; they stay red until P5's fidelity fix merges, and
//! go green with it (verified against the pinned original:
//! `minusplus({'allowed': \"['ls']\"}, 'allowed', \"+ ['ls']\")` →
//! `{'allowed': \"['ls', 'ls']\"}`, then `"- ['ls']"` → `{'allowed': '[]'}`).
//!
//! Run: cargo test --test config_resolve_policy

use std::collections::BTreeSet;

use proptest::prelude::*;

use lshell_rs::config::parse::{parse_config, parse_sources};
use lshell_rs::config::resolve::{resolve, ResolveContext};

/// Resolve one inline config as `alice` with no groups, empty PATH.
fn resolve_as_alice(text: &str) -> lshell_rs::config::resolve::Resolved {
    let raw = parse_config("<lshell.conf>", text).expect("fixture config must parse");
    let ctx = ResolveContext {
        username: "alice",
        groups: &[],
        path_env: Some(""),
    };
    resolve(&raw, &ctx).expect("resolve must succeed for a valid fixture")
}

/// Membership view of a resolved list (upstream `list(set(...))` dedup is
/// order-nondeterministic; the port keeps first-occurrence order — both
/// are equivalent at the membership boundary, so compare as sets).
fn membership(items: &[String]) -> BTreeSet<String> {
    items.iter().cloned().collect()
}

// ---------------------------------------------------------------------------
// Precedence: user > group > default (checkconfig.get_config chain).
// ---------------------------------------------------------------------------

const PRECEDENCE_FIXTURE: &str = "[default]\n\
allowed : ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n\
\n\
[grp:ops]\n\
allowed : ['ls', 'cat']\n\
forbidden : [';', '|']\n\
\n\
[alice]\n\
allowed : ['ls', 'echo']\n";

#[test]
fn user_section_overrides_group_and_default() {
    // The [alice] section is applied last and wins: effective allowed is
    // the user list, not the group's or the default's.
    let raw = parse_config("<lshell.conf>", PRECEDENCE_FIXTURE).unwrap();
    let ctx = ResolveContext {
        username: "alice",
        groups: &["ops"],
        path_env: Some(""),
    };
    let r = resolve(&raw, &ctx).unwrap();
    assert_eq!(r.policy.allowed, vec!["ls", "echo"]);
    // No [alice] forbidden: the group's replacement stands.
    assert_eq!(r.policy.forbidden, vec![";", "|"]);
    assert!(r.warnings.is_empty());
}

#[test]
fn group_section_overrides_default() {
    // Without a user section, the group section wins over [default].
    let text = "[default]\n\
allowed : ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n\
\n\
[grp:ops]\n\
allowed : ['ls', 'cat']\n\
forbidden : [';', '|']\n";
    let raw = parse_config("<lshell.conf>", text).unwrap();
    let ctx = ResolveContext {
        username: "alice",
        groups: &["ops"],
        path_env: Some(""),
    };
    let r = resolve(&raw, &ctx).unwrap();
    assert_eq!(r.policy.allowed, vec!["ls", "cat"]);
    assert_eq!(r.policy.forbidden, vec![";", "|"]);
}

#[test]
fn primary_group_section_wins_over_other_groups() {
    // Groups arrive in os.getgroups() order (primary FIRST); resolution
    // applies them reversed so the primary group's section wins.
    let text = "[default]\n\
allowed : ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n\
\n\
[grp:ops]\n\
allowed : ['ops-cmd']\n\
\n\
[grp:dev]\n\
allowed : ['dev-cmd']\n";
    let raw = parse_config("<lshell.conf>", text).unwrap();

    let ctx = ResolveContext {
        username: "alice",
        groups: &["ops", "dev"],
        path_env: Some(""),
    };
    assert_eq!(resolve(&raw, &ctx).unwrap().policy.allowed, vec!["ops-cmd"]);

    let ctx = ResolveContext {
        username: "alice",
        groups: &["dev", "ops"],
        path_env: Some(""),
    };
    assert_eq!(resolve(&raw, &ctx).unwrap().policy.allowed, vec!["dev-cmd"]);
}

// ---------------------------------------------------------------------------
// +/- list-edit semantics (checkconfig.get_config_sub / minusplus).
// ---------------------------------------------------------------------------

#[test]
fn plus_token_extends_inherited_list() {
    let text = "[default]\n\
allowed : ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n\
\n\
[alice]\n\
allowed : + ['echo']\n";
    let r = resolve_as_alice(text);
    assert_eq!(r.policy.allowed, vec!["ls", "echo"]);
    assert!(r.warnings.is_empty());
}

#[test]
fn minus_token_removes_inherited_item() {
    let text = "[default]\n\
allowed : ['ls', 'cat']\n\
forbidden : [';']\n\
warning_counter : 2\n\
\n\
[alice]\n\
allowed : - ['ls']\n";
    let r = resolve_as_alice(text);
    assert_eq!(r.policy.allowed, vec!["cat"]);
    assert!(r.warnings.is_empty());
}

#[test]
fn minus_of_missing_item_warns_and_keeps_list() {
    // Upstream minusplus logs "-['x'] ignored in '<key>' list." and keeps
    // the list; the port surfaces it as a warning, never a failure.
    let text = "[default]\n\
allowed : ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n\
\n\
[alice]\n\
allowed : - ['nope']\n";
    let r = resolve_as_alice(text);
    assert_eq!(r.policy.allowed, vec!["ls"]);
    assert_eq!(r.warnings, vec!["-['nope'] ignored in 'allowed' list."]);
}

#[test]
fn plus_minus_chain_test_58_semantics() {
    // Upstream test_58_allowed_plus_minus_list: adding then removing the
    // same fresh item leaves the base list untouched.
    let text = "[default]\n\
allowed : ['ls'] + ['echo'] - ['echo']\n\
forbidden : [';']\n\
warning_counter : 2\n";
    let r = resolve_as_alice(text);
    assert_eq!(r.policy.allowed, vec!["ls"]);
    assert!(r.warnings.is_empty());
}

#[test]
fn all_minus_list_test_55_semantics() {
    // Upstream test_55_allowed_all_minus_list: `all` expands to the shell
    // builtins (+ PATH executables; empty PATH entry warns), then the `-`
    // token removes from the expanded list.
    let text = "[default]\n\
allowed : all - ['exit']\n\
forbidden : [';']\n\
warning_counter : 2\n";
    let r = resolve_as_alice(text);
    // 22 builtins minus the removed "exit"; no PATH executables (empty PATH).
    assert_eq!(r.policy.allowed.len(), 21);
    assert!(!r.policy.allowed.contains(&"exit".to_string()));
    assert!(r.policy.allowed.contains(&"cd".to_string()));
    assert_eq!(r.warnings, vec!["PATH entry \"\" does not exist"]);
}

// ---------------------------------------------------------------------------
// Upstream fidelity: minusplus dedups the stored list at the START of every
// ± operation (parse_config_value -> list(set(...)) on DEDUP_LIST_KEYS), so
// a duplicate-then-remove chain empties the list. Verified against the
// pinned original eb1b1362 (see the file header). RED against the current
// port until P5's minusplus reproduces the per-operation dedup.
// ---------------------------------------------------------------------------

#[test]
fn duplicate_plus_then_minus_empties_like_upstream() {
    // Upstream: "['ls']" --+['ls']--> "['ls', 'ls']" --parse dedup-->
    // ['ls'] --remove--> [] . The port currently keeps ['ls'].
    let text = "[default]\n\
allowed : ['ls'] + ['ls'] - ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n";
    let r = resolve_as_alice(text);
    assert!(
        r.policy.allowed.is_empty(),
        "upstream resolves this to [] (minusplus dedups at each operation); got {:?}",
        r.policy.allowed
    );
}

#[test]
fn minus_then_duplicate_plus_keeps_item_like_upstream() {
    // Control (passes today AND after the fix): upstream order
    // "['ls']" --minus--> [] --plus--> ['ls'].
    let text = "[default]\n\
allowed : ['ls'] - ['ls'] + ['ls']\n\
forbidden : [';']\n\
warning_counter : 2\n";
    let r = resolve_as_alice(text);
    assert_eq!(r.policy.allowed, vec!["ls"]);
}

#[test]
fn duplicate_chain_on_forbidden_empties_like_upstream() {
    // Same fidelity gap on another DEDUP/merge key: upstream ends with an
    // empty forbidden list; the port currently keeps [';'].
    let text = "[default]\n\
allowed : ['ls']\n\
forbidden : [';'] + [';'] - [';']\n\
warning_counter : 2\n";
    let r = resolve_as_alice(text);
    assert!(
        r.policy.forbidden.is_empty(),
        "upstream resolves this to [] (minusplus dedups at each operation); got {:?}",
        r.policy.forbidden
    );
}

// ---------------------------------------------------------------------------
// include_dir: upstream config.read([configfile, *glob(include_dir/*)]) —
// the overlay files parse INTO the same RawConfig (glob I/O belongs to the
// runtime wiring card), so their sections join the normal precedence chain.
// ---------------------------------------------------------------------------

#[test]
fn include_dir_overlay_sections_join_precedence_chain() {
    let main = "[global]\nlogpath : /tmp\nloglevel : 0\n\n\
[default]\nallowed : ['ls']\nforbidden : [';']\nwarning_counter : 2\n";
    let include = "[grp:ops]\nallowed : + ['cat']\n\n\
[alice]\nallowed : + ['echo'] - ['cat']\n";
    let raw = parse_sources(&[("<lshell.conf>", main), ("lshell.d/10-groups.conf", include)]).unwrap();
    let ctx = ResolveContext {
        username: "alice",
        groups: &["ops"],
        path_env: Some(""),
    };
    let r = resolve(&raw, &ctx).unwrap();
    // default ['ls'] -> grp:ops +cat -> [ls, cat] -> alice +echo -cat.
    assert_eq!(r.policy.allowed, vec!["ls", "echo"]);
    assert_eq!(r.policy.forbidden, vec![";"]);
}

// ---------------------------------------------------------------------------
// Order-independence property (the round-2 fix T13 owns): where upstream's
// ± merge is order-independent, permuting the edit tokens must not change
// the EFFECTIVE resolved policy.
// ---------------------------------------------------------------------------

/// All permutations of a small slice (n <= 6 here; deterministic order).
fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.is_empty() {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for idx in 0..items.len() {
        let mut rest = items.to_vec();
        let head = rest.remove(idx);
        for mut tail in permutations(&rest) {
            let mut perm = vec![head.clone()];
            perm.append(&mut tail);
            out.push(perm);
        }
    }
    out
}

/// One ± edit token: an operator and its bracketed items.
#[derive(Clone, Debug)]
struct EditToken {
    op: char,
    items: Vec<String>,
}

impl EditToken {
    fn render(&self) -> String {
        let quoted: Vec<String> = self.items.iter().map(|i| format!("'{i}'")).collect();
        format!("{} [{}]", self.op, quoted.join(", "))
    }
}

/// Dedup by first occurrence — the port's documented stand-in for
/// upstream's order-nondeterministic `list(set(...))`.
fn dedup(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

/// Reference simulator of upstream 0.11.1 `minusplus` for a dedup'd
/// list key (`allowed`), straight from the pinned source: every operation
/// first re-parses the stored value through `parse_config_value`
/// (DEDUP_LIST_KEYS -> `list(set(...))`), `+` appends the (deduped)
/// sublist without deduping against the current list, `-` removes the
/// first occurrence or logs "ignored"; the final `get_config_user` parse
/// dedups again. Returns (final list, warnings).
fn upstream_minusplus_semantics(base: &[String], tokens: &[EditToken]) -> (Vec<String>, Vec<String>) {
    let mut current: Vec<String> = base.to_vec();
    let mut warnings: Vec<String> = Vec::new();
    for token in tokens {
        // minusplus start: _parse_config_value(confdict[key]) -> dedup.
        current = dedup(&current);
        let sublist = dedup(&token.items);
        if token.op == '+' {
            for item in sublist {
                current.push(item);
            }
        } else {
            for item in sublist {
                match current.iter().position(|x| x == &item) {
                    Some(pos) => {
                        current.remove(pos);
                    }
                    None => warnings.push(format!("-['{item}'] ignored in 'allowed' list.")),
                }
            }
        }
    }
    // get_config_user final parse: dedup again.
    (dedup(&current), warnings)
}

/// Render one `allowed` config value: base literal followed by the tokens.
fn render_value(base: &[String], tokens: &[EditToken]) -> String {
    let quoted: Vec<String> = base.iter().map(|i| format!("'{i}'")).collect();
    let mut value = format!("[{}]", quoted.join(", "));
    for token in tokens {
        value.push(' ');
        value.push_str(&token.render());
    }
    value
}

fn config_with_allowed(value: &str) -> String {
    format!("[default]\nallowed : {value}\nforbidden : [';']\nwarning_counter : 2\n")
}

#[test]
fn clean_domain_edit_orders_all_agree() {
    // Clean domain: `-` items come from the base list, `+` items are fresh
    // and disjoint from the `-` items — no duplicate interference, so
    // upstream IS order-independent and every permutation must resolve to
    // the same effective policy: (base \ removed) U added, no warnings.
    let base = vec!["a".to_string(), "b".to_string(), "c".to_string()];
    let tokens = vec![
        EditToken { op: '+', items: vec!["x".to_string()] },
        EditToken { op: '+', items: vec!["y".to_string()] },
        EditToken { op: '-', items: vec!["a".to_string()] },
        EditToken { op: '-', items: vec!["b".to_string()] },
    ];
    let expected: BTreeSet<String> = ["c", "x", "y"].iter().map(|s| s.to_string()).collect();
    for perm in permutations(&tokens) {
        let value = render_value(&base, &perm);
        let r = resolve_as_alice(&config_with_allowed(&value));
        assert_eq!(
            membership(&r.policy.allowed),
            expected,
            "permutation {value:?} must resolve to the same effective policy"
        );
        assert_eq!(r.policy.allowed.len(), expected.len(), "no duplicates in {value:?}");
        assert!(r.warnings.is_empty(), "clean domain never warns: {value:?}");
    }
}

fn pool_item() -> impl Strategy<Value = String> {
    prop::sample::select(&['a', 'b', 'c', 'd', 'e']).prop_map(|c| format!("cmd_{c}"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// The full-domain property: for ANY generated base list and ANY
    /// sequence of ± edit tokens (duplicates included), EVERY permutation
    /// of that sequence must resolve to exactly what the pinned upstream
    /// `minusplus` semantics produce — same effective list (membership),
    /// same warnings, in the same order. This subsumes the
    /// order-independence criterion: where upstream is order-independent
    /// the permutations agree with each other; where it is not (the
    /// duplicate-interference cases), the port must still match it
    /// operation-for-operation. Red today via the missing per-operation
    /// dedup in `minusplus` (see the `duplicate_*` tests above).
    #[test]
    fn every_edit_order_matches_upstream_merge_semantics(
        base in prop::collection::vec(pool_item(), 0..=2),
        tokens in prop::collection::vec(
            (prop::sample::select(&['+', '-']), prop::collection::vec(pool_item(), 1..=2)),
            0..=3,
        ),
    ) {
        let tokens: Vec<EditToken> = tokens
            .into_iter()
            .map(|(op, items)| EditToken { op, items })
            .collect();
        for perm in permutations(&tokens) {
            let value = render_value(&base, &perm);
            let text = config_with_allowed(&value);
            let r = resolve_as_alice(&text);
            let (want_list, want_warnings) = upstream_minusplus_semantics(&base, &perm);
            let msg = format!("resolved policy diverges from upstream minusplus for {value:?}");
            prop_assert_eq!(
                membership(&r.policy.allowed),
                membership(&want_list),
                "{}",
                msg
            );
            let msg = format!("warnings diverge for {value:?}");
            prop_assert_eq!(&r.warnings, &want_warnings, "{}", msg);
        }
    }
}