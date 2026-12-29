//! Parsing, output per op, exit codes, error texts and autostart, against a fake agent on a real socket.

#![expect(clippy::unwrap_used, clippy::indexing_slicing, reason = "tests")]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::Duration;

use dybw_proto::{
    AgentError, Candidate, Charset, Entry, HistoryEntry, ItemSummary, Op, Part, PolicyAction, PolicyEntry, PolicyRule,
    ProfileStatus, Reply, Request, Response, Secret, Select, Target, decode_request, encode,
};

use zeroize::Zeroizing;

use super::*;

/// What the fake agent does with one connection.
pub(crate) enum Act {
    Reply(Reply),
    /// Read the request, close without answering.
    Close,
    /// Answer with these bytes.
    Raw(Vec<u8>),
}

/// `base` is the runtime directory, `HOME` and the home of the password database.
pub(crate) fn env_in(base: &Path, profile: Option<&'static str>, exe_dir: Option<PathBuf>) -> Env {
    let base = base.to_owned();
    let base_home = base.clone();
    Env {
        var: Box::new(move |name| match name {
            "XDG_RUNTIME_DIR" => Some(base.clone().into()),
            "HOME" => Some(base.clone().into()),
            "DYBW_PROFILE" => profile.map(Into::into),
            _ => None,
        }),
        uid: euid(),
        home: Some(base_home),
        exe_dir,
        start_wait: Duration::from_secs(3),
        started_log: Default::default(),
        clip: ClipLog::default().clip(None),
        stdin_tty: true,
        stdin: Box::new(|| Ok(Zeroizing::new(String::new()))),
    }
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// True under root, after saying why the test is skipped: root reads and opens what these tests need refused. CI
/// never runs as root; a container run may.
pub(crate) fn as_root(test: &str) -> bool {
    let root = euid() == 0;
    eprint!(
        "{}",
        if root { format!("skipped {test}: root bypasses the file permissions it checks\n") } else { String::new() }
    );
    root
}

/// A short base path: a socket path is limited to about 100 bytes.
pub(crate) fn base() -> tempfile::TempDir {
    let base = tempfile::Builder::new().prefix("d").tempdir_in("/tmp").unwrap();
    std::fs::create_dir(base.path().join("dybw")).unwrap();
    std::fs::set_permissions(base.path().join("dybw"), PermissionsExt::from_mode(0o700)).unwrap();
    base
}

fn read_request(stream: &mut UnixStream) -> Request {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).unwrap();
    let mut frame = head.to_vec();
    frame.resize(4 + u32::from_be_bytes(head) as usize, 0);
    stream.read_exact(&mut frame[4..]).unwrap();
    decode_request(&frame).unwrap().unwrap().0
}

/// Serve one connection per act; the thread returns the requests it saw.
fn serve(listener: UnixListener, acts: Vec<Act>) -> JoinHandle<Vec<Op>> {
    // No acts: close the listener now, not on the thread, or a connect racing it is accepted and then dropped.
    if acts.is_empty() {
        return std::thread::spawn(Vec::new);
    }
    std::thread::spawn(move || {
        let mut seen = vec![];
        for act in acts {
            let (mut stream, _) = listener.accept().unwrap();
            seen.push(read_request(&mut stream).op);
            match act {
                Act::Reply(r) => stream.write_all(&encode(&Response::new(r)).unwrap()).unwrap(),
                Act::Raw(bytes) => stream.write_all(&bytes).unwrap(),
                Act::Close => {}
            }
        }
        seen
    })
}

pub(crate) struct Fake {
    pub(crate) base: tempfile::TempDir,
    agent: JoinHandle<Vec<Op>>,
}

pub(crate) fn fake(acts: Vec<Act>) -> Fake {
    let base = base();
    let listener = UnixListener::bind(base.path().join("dybw/agent.sock")).unwrap();
    Fake { agent: serve(listener, acts), base }
}

impl Fake {
    fn run(&self, args: &[&str]) -> (u8, String, String) {
        run_in(&env_in(self.base.path(), None, None), args)
    }

    pub(crate) fn ops(self) -> Vec<Op> {
        self.agent.join().unwrap()
    }
}

fn run_in(env: &Env, args: &[&str]) -> (u8, String, String) {
    let (mut out, mut err) = (vec![], vec![]);
    let code = run(["dybw"].iter().chain(args), env, &mut out, &mut err);
    (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
}

/// One command against a fake agent that gives one reply; returns the result and the op the agent saw.
fn one(args: &[&str], reply: Reply) -> ((u8, String, String), Op) {
    let f = fake(vec![Act::Reply(reply)]);
    let result = f.run(args);
    (result, f.ops().remove(0))
}

pub(crate) fn secret(v: &str) -> Secret {
    Secret::new(v.into())
}

pub(crate) fn s(v: &str) -> String {
    v.into()
}

fn item(id: &str, name: &str, user: Option<&str>) -> ItemSummary {
    ItemSummary {
        id: s(id),
        name: Some(s(name)),
        user: user.map(s),
        folder: Some(s("work")),
        kind: Some(s("Login")),
        uris: None,
    }
}

pub(crate) fn status(unlocked: bool) -> Reply {
    Reply::Status {
        agent_version: s("0.1.0"),
        profiles: vec![ProfileStatus {
            profile: s("work"),
            logged_in: true,
            unlocked,
            last_sync: Some(1_700_000_000),
            protectors: vec![],
            login_handover: None,
        }],
    }
}

// parsing

#[test]
fn help_and_version_succeed_without_an_agent() {
    // No socket, no exe_dir: a connect attempt or a start would fail.
    let env = env_in(base().path(), None, None);
    let (code, out, _) = run_in(&env, &["--help"]);
    assert_eq!((code, out.contains("Usage")), (0, true));
    assert!(out.contains("unlocked") && out.contains("agent"));
    let (code, out, _) = run_in(&env, &["--version"]);
    assert_eq!((code, out.trim()), (0, format!("dybw {}", env!("CARGO_PKG_VERSION")).as_str()));
}

#[test]
fn gen_completions_prints_the_script_for_dybw_without_an_agent() {
    // No socket, no exe_dir: a connect attempt or a start would fail.
    let env = env_in(base().path(), None, None);
    let marks = [
        ("bash", "complete -F _dybw"),
        ("zsh", "#compdef dybw"),
        ("fish", "complete -c dybw"),
        ("elvish", "edit:completion:arg-completer[dybw]"),
        ("powershell", "-CommandName 'dybw'"),
    ];
    for (shell, mark) in marks {
        let (code, out, err) = run_in(&env, &["gen-completions", shell]);
        assert_eq!((code, err.as_str()), (0, ""), "{shell}");
        assert!(out.contains(mark) && out.contains("unlocked"), "{shell}: {out}");
    }
    assert_eq!(run_in(&env, &["gen-completions", "tcsh"]).0, 1);
}

#[test]
fn usage_errors_exit_1_on_stderr() {
    let env = env_in(base().path(), None, None);
    for args in
        [&["frobnicate"][..], &[], &["get"], &["list", "--fields", "name,bogus"], &["get", "x", "--full", "--raw"]]
    {
        let (code, out, err) = run_in(&env, args);
        assert_eq!((code, out.as_str()), (1, ""), "{args:?}");
        assert!(err.contains("error") || err.contains("Usage"), "{args:?}: {err}");
    }
    assert!(run_in(&env, &["list", "--fields", "bogus"]).2.contains("unknown field"));
}

#[test]
fn every_command_maps_to_its_op() {
    let get = |select| Op::Get {
        profile: Some(s("p")),
        needle: s("n"),
        user: None,
        folder: None,
        ignorecase: false,
        select,
        rbw: false,
    };
    let cases: Vec<(Vec<&str>, Reply, Op)> = vec![
        (vec!["login"], Reply::Done, Op::Login { profile: Some(s("p")) }),
        (vec!["unlock"], Reply::Done, Op::Unlock { profile: Some(s("p")) }),
        (
            vec!["unlock", "add", "pin"],
            Reply::Done,
            Op::UnlockAdd { profile: Some(s("p")), protector: s("pin"), any: false, watch: false },
        ),
        (vec!["unlock", "remove", "pin"], Reply::Done, Op::UnlockRemove { profile: Some(s("p")), protector: s("pin") }),
        (vec!["keychain", "enable"], Reply::Done, Op::KeychainEnable { profile: Some(s("p")) }),
        (vec!["keychain", "disable"], Reply::Done, Op::KeychainDisable { profile: Some(s("p")) }),
        (
            vec!["keychain", "list"],
            Reply::Keychain { enabled: true, copies: vec![], skipped: vec![] },
            Op::KeychainList { profile: Some(s("p")) },
        ),
        (vec!["lock", "--all"], Reply::Done, Op::Lock { target: Target::All }),
        (vec!["lock"], Reply::Done, Op::Lock { target: Target::Profile(s("p")) }),
        (vec!["sync", "--all"], Reply::Done, Op::Sync { target: Target::All }),
        (vec!["sync"], Reply::Done, Op::Sync { target: Target::Profile(s("p")) }),
        (vec!["status"], status(true), Op::Status { profile: Some(s("p")) }),
        (
            vec!["list", "--fields", "id,user,folder,type", "--folder", "f"],
            Reply::Items { items: vec![] },
            Op::List {
                profile: Some(s("p")),
                fields: vec![Field::Id, Field::User, Field::Folder, Field::Type],
                folder: Some(s("f")),
            },
        ),
        (
            vec!["search", "t"],
            Reply::Items { items: vec![] },
            Op::Search { profile: Some(s("p")), term: s("t"), folder: None, fields: vec![Field::Name] },
        ),
        (vec!["get", "n"], Reply::Value { value: secret("v") }, get(Select::Password)),
        (vec!["get", "n", "-f", "totp"], Reply::Value { value: secret("v") }, get(Select::Field(s("totp")))),
        (vec!["get", "n", "--full"], Reply::Full { entries: vec![] }, get(Select::Full)),
        (vec!["get", "n", "--raw"], Reply::Raw { json: secret("{}") }, get(Select::Raw)),
        (vec!["get", "n", "-l"], Reply::FieldNames { names: vec![] }, get(Select::ListFields)),
        (
            vec!["get", "n", "me", "--folder", "f", "-i"],
            Reply::Value { value: secret("v") },
            Op::Get {
                profile: Some(s("p")),
                needle: s("n"),
                user: Some(s("me")),
                folder: Some(s("f")),
                ignorecase: true,
                select: Select::Password,
                rbw: false,
            },
        ),
        (
            vec!["history", "n", "me", "--folder", "f"],
            Reply::History { entries: vec![] },
            Op::History {
                profile: Some(s("p")),
                needle: s("n"),
                user: Some(s("me")),
                folder: Some(s("f")),
                ignorecase: false,
            },
        ),
        (
            vec!["code", "n", "me", "--folder", "f", "-i", "--next"],
            Reply::Code { code: secret("123456"), seconds_left: 9 },
            Op::Code {
                profile: Some(s("p")),
                needle: s("n"),
                user: Some(s("me")),
                folder: Some(s("f")),
                ignorecase: true,
                next: true,
            },
        ),
        (
            vec!["add", "n", "me", "--uri", "https://a", "--uri", "https://b", "--folder", "f"],
            Reply::Done,
            Op::Add {
                profile: Some(s("p")),
                name: s("n"),
                user: Some(s("me")),
                uris: vec![s("https://a"), s("https://b")],
                folder: Some(s("f")),
                ask: vec![Part::Password],
                password: None,
                notes: None,
            },
        ),
        (
            vec!["add", "n", "--notes"],
            Reply::Done,
            Op::Add {
                profile: Some(s("p")),
                name: s("n"),
                user: None,
                uris: vec![],
                folder: None,
                ask: vec![Part::Password, Part::Notes],
                password: None,
                notes: None,
            },
        ),
        (
            vec!["edit", "n", "me", "--folder", "f"],
            Reply::Done,
            Op::Edit {
                profile: Some(s("p")),
                needle: s("n"),
                user: Some(s("me")),
                folder: Some(s("f")),
                ask: vec![Part::Password],
                ignorecase: false,
                password: None,
                notes: None,
                text: None,
            },
        ),
        (
            vec!["edit", "n", "--notes", "--no-password"],
            Reply::Done,
            Op::Edit {
                profile: Some(s("p")),
                needle: s("n"),
                user: None,
                folder: None,
                ask: vec![Part::Notes],
                ignorecase: false,
                password: None,
                notes: None,
                text: None,
            },
        ),
        (
            vec!["remove", "n", "me", "--folder", "f"],
            Reply::Done,
            Op::Remove {
                profile: Some(s("p")),
                needle: s("n"),
                user: Some(s("me")),
                folder: Some(s("f")),
                ignorecase: false,
            },
        ),
        (
            vec!["generate", "20", "n", "me", "--uri", "https://a", "--folder", "f"],
            Reply::Done,
            Op::Generate {
                profile: Some(s("p")),
                name: s("n"),
                user: Some(s("me")),
                uris: vec![s("https://a")],
                folder: Some(s("f")),
                length: 20,
                charset: Charset::All,
            },
        ),
    ];
    for (args, reply, want) in cases {
        // `lock` and `sync` without --all first ask for the status; -p names the profile, so they do not.
        let mut full = vec!["-p", "p"];
        full.extend(&args);
        let (result, op) = one(&full, reply);
        assert_eq!((result.0, op), (0, want), "{args:?}: {}", result.2);
    }
}

#[test]
fn the_profile_flag_beats_the_environment_and_the_agent_picks_otherwise() {
    let f = fake(vec![Act::Reply(Reply::Done), Act::Reply(Reply::Done), Act::Reply(Reply::Done)]);
    let with_env = env_in(f.base.path(), Some("fromenv"), None);
    assert_eq!(run_in(&with_env, &["unlock"]).0, 0);
    assert_eq!(run_in(&with_env, &["-p", "flag", "unlock"]).0, 0);
    let empty = env_in(f.base.path(), Some(""), None);
    assert_eq!(run_in(&empty, &["unlock"]).0, 0);
    assert_eq!(
        f.ops(),
        [
            Op::Unlock { profile: Some(s("fromenv")) },
            Op::Unlock { profile: Some(s("flag")) },
            Op::Unlock { profile: None },
        ]
    );
}

#[test]
fn lock_and_sync_without_a_profile_use_the_agents_default() {
    let f = fake(vec![
        Act::Reply(status(true)),
        Act::Reply(Reply::Done),
        Act::Reply(status(true)),
        Act::Reply(Reply::Done),
    ]);
    assert_eq!(f.run(&["lock"]).0, 0);
    assert_eq!(f.run(&["sync"]).0, 0);
    assert_eq!(
        f.ops(),
        [
            Op::Status { profile: None },
            Op::Lock { target: Target::Profile(s("work")) },
            Op::Status { profile: None },
            Op::Sync { target: Target::Profile(s("work")) },
        ]
    );
}

#[test]
fn a_status_that_names_no_profile_or_the_wrong_reply_is_a_failure() {
    let f = fake(vec![Act::Reply(Reply::Status { agent_version: s("1"), profiles: vec![] }), Act::Reply(Reply::Done)]);
    assert_eq!(f.run(&["lock"]).0, 1);
    let (code, _, err) = f.run(&["lock"]);
    assert_eq!(code, 1);
    assert!(err.contains("does not fit the request"), "{err}");
}

// output

#[test]
fn list_prints_tab_separated_fields_and_empty_cells() {
    let rows = vec![item("1", "mail", Some("me")), ItemSummary { user: None, folder: None, ..item("2", "bank", None) }];
    let (r, _) = one(&["list", "--fields", "id,name,user,folder,type"], Reply::Items { items: rows.clone() });
    assert_eq!(r.1, "1\tmail\tme\twork\tLogin\n2\tbank\t\t\tLogin\n");
    let (r, _) = one(&["list"], Reply::Items { items: rows.clone() });
    assert_eq!(r.1, "mail\nbank\n");
    let (r, _) = one(&["search", "a", "--fields", "name,user"], Reply::Items { items: rows });
    assert_eq!(r.1, "mail\tme\nbank\t\n");
}

#[test]
fn list_raw_is_json_with_the_requested_fields() {
    let rows = vec![item("1", "mail", Some("me")), ItemSummary { user: None, ..item("2", "bank", None) }];
    let (r, _) = one(&["list", "--raw", "--fields", "name,user"], Reply::Items { items: rows });
    let json: Value = serde_json::from_str(&r.1).unwrap();
    assert_eq!(
        json,
        serde_json::json!([{"id": "1", "name": "mail", "user": "me"}, {"id": "2", "name": "bank", "user": null}])
    );
    let (r, _) =
        one(&["list", "--raw", "--fields", "id,folder,type"], Reply::Items { items: vec![item("1", "a", None)] });
    assert_eq!(r.1, "[{\"folder\":\"work\",\"id\":\"1\",\"type\":\"Login\"}]\n");
}

#[test]
fn get_prints_the_value_and_a_newline() {
    let (r, _) = one(&["get", "n"], Reply::Value { value: secret("hunter2") });
    assert_eq!((r.0, r.1.as_str(), r.2.as_str()), (0, "hunter2\n", ""));
    let (r, _) = one(&["get", "n", "--raw"], Reply::Raw { json: secret("{\"a\":1}") });
    assert_eq!(r.1, "{\"a\":1}\n");
    let (r, _) = one(&["get", "n", "-l"], Reply::FieldNames { names: vec![s("pin"), s("api")] });
    assert_eq!(r.1, "pin\napi\n");
}

#[test]
fn get_full_prints_the_main_value_then_fields_and_notes() {
    let entries = vec![
        Entry { name: s("password"), value: secret("pw") },
        Entry { name: s("user"), value: secret("me") },
        Entry { name: s("pin"), value: secret("1234") },
        Entry { name: s("notes"), value: secret("line1\nline2") },
    ];
    let (r, _) = one(&["get", "n", "--full"], Reply::Full { entries });
    assert_eq!(r.1, "pw\nuser: me\npin: 1234\n\nline1\nline2\n");
}

#[test]
fn history_prints_last_used_and_password() {
    let entries = vec![
        HistoryEntry { last_used: s("2026-01-02T03:04:05Z"), password: secret("new") },
        HistoryEntry { last_used: s("2025-01-01T00:00:00Z"), password: secret("old") },
    ];
    let (r, _) = one(&["history", "n"], Reply::History { entries });
    assert_eq!(r.1, "2026-01-02T03:04:05Z: new\n2025-01-01T00:00:00Z: old\n");
}

#[test]
fn status_prints_one_line_per_profile() {
    let two = Reply::Status {
        agent_version: s("1"),
        profiles: vec![
            ProfileStatus {
                profile: s("work"),
                logged_in: true,
                unlocked: true,
                last_sync: Some(7),
                protectors: vec![s("pin")],
                login_handover: None,
            },
            ProfileStatus {
                profile: s("home"),
                logged_in: false,
                unlocked: false,
                last_sync: None,
                protectors: vec![],
                login_handover: None,
            },
        ],
    };
    let (r, _) = one(&["status"], two);
    assert_eq!(r.1, "work\tlogged in\tunlocked\t7\tpin\nhome\tnot logged in\tlocked\t-\t-\n");
}

#[test]
fn a_reply_that_does_not_fit_the_request_is_refused() {
    for args in [&["status"][..], &["list"], &["history", "n"], &["unlock"], &["unlocked"]] {
        let (r, _) = one(args, Reply::Raw { json: secret("x") });
        assert_eq!((r.0, r.1.as_str()), (1, ""), "{args:?}");
        assert!(r.2.contains("does not fit"), "{args:?}: {}", r.2);
    }
    let (r, _) = one(&["get", "n"], Reply::Done);
    assert_eq!(r.0, 1);
}

#[test]
fn a_closed_output_is_a_failure() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let entry = HistoryEntry { last_used: s("2026-01-02T03:04:05Z"), password: secret("new") };
    let f = fake(vec![
        Act::Reply(Reply::Value { value: secret("v") }),
        Act::Reply(Reply::History { entries: vec![entry] }),
    ]);
    let mut err = vec![];
    let env = env_in(f.base.path(), None, None);
    assert_eq!(run(["dybw", "get", "n"], &env, &mut Broken, &mut err), 1);
    assert!(String::from_utf8(err).unwrap().contains("cannot write the output"));
    let mut err = vec![];
    assert_eq!(run(["dybw", "history", "n"], &env, &mut Broken, &mut err), 1);
    assert!(String::from_utf8(err).unwrap().contains("cannot write the output"));
    // The doctor's report is output too.
    let mut err = vec![];
    assert_eq!(run(["dybw", "doctor"], &env, &mut Broken, &mut err), 1);
    assert!(String::from_utf8(err).unwrap().contains("cannot write the output"));
}

#[test]
fn a_pinentry_that_does_not_resolve_says_why() {
    // Whether a real pinentry is installed depends on the machine; a missing program never resolves.
    assert!(!pinentry_text("dybw-no-such-pinentry").unwrap_err().is_empty());
}

// exit codes and error texts

#[test]
fn unlocked_exits_0_when_unlocked_and_1_when_locked_silently() {
    let f = fake(vec![Act::Reply(status(true)), Act::Reply(status(false))]);
    assert_eq!(f.run(&["unlocked"]), (0, s(""), s("")));
    assert_eq!(f.run(&["unlocked"]), (1, s(""), s("")));
    f.ops();
}

#[test]
fn the_first_listed_profile_decides_unlocked_and_an_empty_list_is_locked() {
    let (r, _) = one(&["unlocked"], Reply::Status { agent_version: s("1"), profiles: vec![] });
    assert_eq!(r.0, 1);
}

#[test]
fn error_replies_become_messages_and_exit_1() {
    let cases = [
        (AgentError::Locked, "dybw: the vault is locked (run `dybw unlock`)\n"),
        (AgentError::NotLoggedIn, "dybw: the profile is not logged in (run `dybw login`)\n"),
        (AgentError::NotFound, "dybw: no item matches\n"),
        (AgentError::NoSuchField(s("pin")), "dybw: the item has no field named \"pin\"\n"),
        (AgentError::Denied, "dybw: denied (see the agent log)\n"),
        (AgentError::Prompt, "dybw: the confirmation prompt could not be shown (pinentry)\n"),
        (
            AgentError::Refused(s("kdf-downgrade")),
            "dybw: the kdf-downgrade check refused the unlock; see the agent log\n",
        ),
        (AgentError::Network, "dybw: the server could not be reached\n"),
        (AgentError::Server, "dybw: the server refused the request\n"),
        (AgentError::Config, "dybw: the configuration is invalid (see the agent log)\n"),
        (AgentError::Internal, "dybw: internal agent error\n"),
    ];
    for (error, text) in cases {
        let (r, _) = one(&["get", "n"], Reply::Error { error });
        assert_eq!((r.0, r.1.as_str(), r.2.as_str()), (1, "", text));
    }
}

#[test]
fn an_ambiguous_lookup_lists_its_candidates_on_stderr() {
    let candidates = vec![
        Candidate { id: s("id1"), name: s("mail"), user: Some(s("a")) },
        Candidate { id: s("id2"), name: s("mail"), user: None },
    ];
    let (r, _) = one(&["get", "mail"], Reply::Error { error: AgentError::Ambiguous { candidates } });
    assert_eq!((r.0, r.1.as_str()), (1, ""));
    assert_eq!(r.2, "dybw: several items match\nid1\tmail\ta\nid2\tmail\t\n");
}

#[test]
fn an_agent_that_closes_without_a_reply_is_named() {
    let f = fake(vec![Act::Close]);
    let (code, out, err) = f.run(&["get", "n"]);
    f.ops();
    assert_eq!((code, out.as_str()), (1, ""));
    assert_eq!(err, "dybw: the agent closed the connection (is it a different version? try `dybw agent stop`)\n");
}

#[test]
fn a_reply_cut_short_in_the_body_counts_as_closed() {
    let f = fake(vec![Act::Raw([&100u32.to_be_bytes()[..], b"{}"].concat())]);
    let (code, _, err) = f.run(&["status"]);
    f.ops();
    assert_eq!(code, 1);
    assert!(err.contains("closed the connection"), "{err}");
}

#[test]
fn an_invalid_or_oversize_or_foreign_reply_is_refused_without_its_text() {
    let body = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[..], b].concat();
    let cases = [
        (body(b"{\"version\":1,\"reply\":{\"hunter2\":1}}"), "invalid reply"),
        (body(b"{\"version\":9,\"reply\":\"done\"}"), "not supported"),
        ((dybw_proto::MAX_REPLY as u32 + 1).to_be_bytes().to_vec(), "exceeds"),
    ];
    for (bytes, text) in cases {
        let f = fake(vec![Act::Raw(bytes)]);
        let (code, _, err) = f.run(&["status"]);
        f.ops();
        assert_eq!(code, 1);
        assert!(err.contains(text) && !err.contains("hunter2"), "{err}");
    }
}

#[test]
fn a_reply_over_a_mebibyte_is_read() {
    let rows: Vec<_> =
        (0..10_000).map(|i| item(&format!("{i:036}"), &format!("item {i}"), Some("me@example.org"))).collect();
    let ((code, out, err), _) = one(&["list"], Reply::Items { items: rows });
    assert_eq!((code, err.as_str()), (0, ""));
    assert_eq!(out.lines().count(), 10_000);
}

#[test]
fn a_socket_that_cannot_be_opened_is_not_taken_for_a_missing_agent() {
    let false = as_root("a_socket_that_cannot_be_opened_is_not_taken_for_a_missing_agent") else { return };
    let base = base();
    let path = base.path().join("dybw/agent.sock");
    let _listener = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o000)).unwrap();
    let (code, _, err) = run_in(&env_in(base.path(), None, None), &["unlocked"]);
    assert_eq!(code, 1);
    assert!(err.contains("cannot connect to"), "{err}");
}

// no agent, and autostart

/// A directory holding a `dybw-agent` that records its start, then does `body`.
fn agent_script(body: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("dybw-agent");
    std::fs::write(&bin, format!("#!/bin/sh\ntouch \"$(dirname \"$0\")/started\"\n{body}\n")).unwrap();
    std::fs::set_permissions(&bin, PermissionsExt::from_mode(0o755)).unwrap();
    dir
}

fn started(dir: &tempfile::TempDir) -> bool {
    dir.path().join("started").exists()
}

#[test]
fn commands_that_need_no_agent_do_not_start_one() {
    let bin = agent_script("sleep 1");
    for (args, code) in [(&["unlocked"][..], 1), (&["lock"], 0), (&["lock", "--all"], 0), (&["agent", "stop"], 0)] {
        let env = env_in(base().path(), None, Some(bin.path().into()));
        assert_eq!(run_in(&env, args), (code, s(""), s("")), "{args:?}");
    }
    assert!(!started(&bin));
}

/// The lock a running agent holds.
fn held(base: &Path) -> std::fs::File {
    let lock = std::fs::File::create(base.join("dybw/agent.lock")).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    lock
}

/// Every command that would take a missing agent for "nothing to do", in both command lines, and one that would start
/// an agent.
const REACHING: &[&[&str]] = &[
    &["dybw", "lock"],
    &["dybw", "lock", "--all"],
    &["dybw", "agent", "stop"],
    &["dybw", "unlocked"],
    &["dybw", "unlock", "list"],
    &["dybw", "unlock"],
    &["rbw", "lock"],
    &["rbw", "stop-agent"],
];

fn typed(env: &Env, args: &[&str]) -> (u8, String) {
    let (mut out, mut err) = (vec![], vec![]);
    let code = dispatch(args.iter().map(Into::into).collect(), env, &mut out, &mut err);
    (code, String::from_utf8(err).unwrap())
}

#[test]
fn an_agent_that_runs_but_refuses_connections_is_never_taken_for_a_missing_one() {
    let bin = agent_script("sleep 1");
    for with_socket in [true, false] {
        let base = base();
        let _agent = held(base.path());
        if with_socket {
            // Refuses, as the full queue of a busy agent does on macOS.
            drop(UnixListener::bind(base.path().join("dybw/agent.sock")).unwrap());
        }
        for args in REACHING {
            let mut env = env_in(base.path(), None, Some(bin.path().into()));
            env.start_wait = Duration::from_millis(100);
            let (code, err) = typed(&env, args);
            assert_ne!(code, 0, "{args:?}");
            assert!(err.contains("the agent is running but takes no connection"), "{args:?}: {err}");
        }
    }
    assert!(!started(&bin), "and no second agent is started");
}

#[test]
fn a_stale_socket_without_an_agent_is_still_no_agent() {
    let base = base();
    drop(UnixListener::bind(base.path().join("dybw/agent.sock")).unwrap());
    drop(held(base.path()));
    for args in [&["dybw", "lock"][..], &["dybw", "lock", "--all"], &["dybw", "agent", "stop"], &["rbw", "lock"]] {
        assert_eq!(typed(&env_in(base.path(), None, None), args), (0, s("")), "{args:?}");
    }
}

/// The real thing: 128 connections wait in the queue of an agent that accepts none, then it goes on.
#[cfg(target_os = "macos")]
#[test]
fn a_lock_waits_out_the_full_queue_of_a_busy_agent() {
    let base = base();
    let _agent = held(base.path());
    let sock = base.path().join("dybw/agent.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let queued: Vec<_> = (0..1000).map_while(|_| UnixStream::connect(&sock).ok()).collect();
    assert!(queued.len() < 1000, "the queue is full: a connection is refused");
    let waiting = queued.len();
    let (tx, seen) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(queued);
        (0..waiting).for_each(|_| drop(listener.accept().unwrap()));
        tx.send(serve(listener, vec![Act::Reply(Reply::Done)]).join().unwrap())
    });
    assert_eq!(typed(&env_in(base.path(), None, None), &["dybw", "lock", "--all"]), (0, s("")));
    let seen = seen.recv_timeout(Duration::from_secs(10));
    assert_eq!(seen.unwrap(), [Op::Lock { target: Target::All }]);
}

#[test]
fn agent_stop_asks_a_running_agent_to_stop() {
    let (r, op) = one(&["agent", "stop"], Reply::Done);
    assert_eq!((r.0, op), (0, Op::StopAgent));
}

#[test]
fn a_missing_agent_is_started_from_next_to_the_executable_and_awaited() {
    let bin = agent_script("sleep 2");
    let base = base();
    let sock = base.path().join("dybw/agent.sock");
    let marker = bin.path().join("started");
    // The fake binds only once the script has run, as a real agent would.
    let agent = std::thread::spawn(move || {
        while !marker.exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(150));
        serve(UnixListener::bind(sock).unwrap(), vec![Act::Reply(Reply::Value { value: secret("v") })])
    });
    let env = env_in(base.path(), None, Some(bin.path().into()));
    let (code, out, _) = run_in(&env, &["get", "n"]);
    assert_eq!((code, out.as_str()), (0, "v\n"));
    assert_eq!(agent.join().unwrap().join().unwrap().len(), 1);
    assert!(started(&bin));
}

#[test]
fn a_start_that_fails_is_reported() {
    let base = base();
    let run = |exe_dir: Option<PathBuf>, wait: Duration, expect: &str| {
        let mut env = env_in(base.path(), None, exe_dir);
        env.start_wait = wait;
        let (code, out, err) = run_in(&env, &["unlock"]);
        assert_eq!((code, out.as_str()), (1, ""));
        assert!(err.starts_with("dybw: cannot start the agent: ") && err.contains(expect), "{err}");
        if expect.contains("exited") || expect.contains("no answer") {
            let log = base.path().join("dybw/agent.log");
            assert!(err.trim_end().ends_with(&format!("see {}", log.display())), "{err}");
        }
    };
    run(None, Duration::from_secs(1), "cannot locate the dybw executable");
    let empty = tempfile::tempdir().unwrap();
    // PATH is never searched: a binary missing next to dybw is a hint, not a lookup.
    run(Some(empty.path().into()), Duration::from_secs(1), "install dybw-agent next to dybw");
    run(Some(agent_script("exit 3").path().into()), Duration::from_secs(5), "exited at start");
    run(Some(agent_script("sleep 2").path().into()), Duration::from_millis(200), "no answer");
}

#[test]
fn a_second_agent_that_loses_the_race_still_gets_the_answer() {
    // The started binary exits at once because another agent already answers: that is a success.
    let bin = agent_script("exit 1");
    let base = base();
    let back = base.path().join("dybw/agent.sock");
    let listener = UnixListener::bind(&back).unwrap();
    // Take the path out of sight for the first connect, then restore it while the script runs.
    let hidden = base.path().join("dybw/hidden");
    std::fs::rename(&back, &hidden).unwrap();
    let marker = bin.path().join("started");
    let f = std::thread::spawn(move || {
        while !marker.exists() {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::fs::rename(hidden, back).unwrap();
        serve(listener, vec![Act::Reply(Reply::Done)]).join().unwrap()
    });
    let env = env_in(base.path(), None, Some(bin.path().into()));
    assert_eq!(run_in(&env, &["unlock"]).0, 0);
    assert_eq!(f.join().unwrap(), [Op::Unlock { profile: None }]);
}

#[test]
fn the_real_environment_reads_the_process() {
    let env = Env::real();
    assert!(env.exe_dir.is_some());
    assert_eq!(env.start_wait, START_WAIT);
    assert_eq!((env.var)("PATH"), std::env::var_os("PATH"));
}

#[test]
fn the_executable_directory_is_the_real_one_behind_a_symlink() {
    let real = tempfile::tempdir().unwrap();
    let links = tempfile::tempdir().unwrap();
    std::fs::write(real.path().join("dybw"), "").unwrap();
    let link = links.path().join("rbw");
    std::os::unix::fs::symlink(real.path().join("dybw"), &link).unwrap();
    assert_eq!(client::exe_dir_of(Ok(link)), Some(std::fs::canonicalize(real.path()).unwrap()));
    assert_eq!(client::exe_dir_of(Err(std::io::ErrorKind::NotFound.into())), None);
    assert_eq!(client::exe_dir_of(Ok(real.path().join("missing"))), None);
}

#[test]
fn an_agent_that_exits_but_answers_a_moment_later_is_still_awaited() {
    let bin = agent_script("exit 1");
    let base = base();
    let back = base.path().join("dybw/agent.sock");
    let listener = UnixListener::bind(&back).unwrap();
    let hidden = base.path().join("dybw/hidden");
    std::fs::rename(&back, &hidden).unwrap();
    let marker = bin.path().join("started");
    let f = std::thread::spawn(move || {
        while !marker.exists() {
            std::thread::sleep(Duration::from_millis(1));
        }
        // Well after the script exited, inside the grace.
        std::thread::sleep(Duration::from_millis(500));
        std::fs::rename(hidden, back).unwrap();
        serve(listener, vec![Act::Reply(Reply::Done)]).join().unwrap()
    });
    let env = env_in(base.path(), None, Some(bin.path().into()));
    assert_eq!(run_in(&env, &["unlock"]).0, 0);
    assert_eq!(f.join().unwrap(), [Op::Unlock { profile: None }]);
}

#[test]
fn a_started_agent_logs_to_a_private_file_and_a_refusal_names_it() {
    let bin = agent_script("echo to-stdout; echo to-stderr >&2; sleep 2");
    let base = base();
    let sock = base.path().join("dybw/agent.sock");
    let marker = bin.path().join("started");
    let agent = std::thread::spawn(move || {
        while !marker.exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        serve(
            UnixListener::bind(sock).unwrap(),
            vec![Act::Reply(Reply::Error { error: AgentError::Refused(s("kdf-downgrade")) })],
        )
    });
    let env = env_in(base.path(), None, Some(bin.path().into()));
    let (code, _, err) = run_in(&env, &["unlock"]);
    agent.join().unwrap().join().unwrap();
    let log = base.path().join("dybw/agent.log");
    assert_eq!(code, 1);
    assert_eq!(err, format!("dybw: the kdf-downgrade check refused the unlock; see {}\n", log.display()));
    assert_eq!(std::fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);
    std::thread::sleep(Duration::from_millis(200));
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("to-stdout") && text.contains("to-stderr"), "{text}");
}

#[test]
fn a_symlinked_log_is_refused_and_no_agent_is_started() {
    let bin = agent_script("sleep 1");
    let base = base();
    let target = base.path().join("elsewhere");
    std::fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(&target, base.path().join("dybw/agent.log")).unwrap();
    let env = env_in(base.path(), None, Some(bin.path().into()));
    let (code, _, err) = run_in(&env, &["unlock"]);
    assert_eq!(code, 1);
    assert!(err.contains("cannot open the agent log"), "{err}");
    assert!(!started(&bin));
    assert_eq!(std::fs::read_to_string(target).unwrap(), "");
}

#[test]
fn an_unsafe_socket_directory_is_refused_before_anything_is_sent() {
    let bin = agent_script("sleep 1");
    for autostart in [&["unlock"][..], &["unlocked"]] {
        let base = base();
        let dir = base.path().join("dybw");
        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o755)).unwrap();
        let env = env_in(base.path(), None, Some(bin.path().into()));
        let (code, _, err) = run_in(&env, autostart);
        assert_eq!(code, 1);
        assert!(err.contains("unsafe socket directory") && err.contains("open to other users"), "{err}");

        std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).unwrap();
        let mut other = env_in(base.path(), None, Some(bin.path().into()));
        other.uid = euid() + 1;
        assert!(run_in(&other, autostart).2.contains("not owned by this user"));

        std::fs::remove_dir(&dir).unwrap();
        std::os::unix::fs::symlink(base.path(), &dir).unwrap();
        assert!(run_in(&env, autostart).2.contains("symbolic link"));
    }
    assert!(!started(&bin));
}

#[test]
fn a_missing_socket_directory_means_no_agent_and_is_made_for_a_start() {
    let base = tempfile::Builder::new().prefix("d").tempdir_in("/tmp").unwrap();
    let env = env_in(base.path(), None, None);
    assert_eq!(run_in(&env, &["unlocked"]).0, 1);
    assert!(!base.path().join("dybw").exists());
    // A start makes it 0700 (then fails here for want of an executable).
    assert!(run_in(&env, &["unlock"]).2.contains("cannot locate"));
    assert_eq!(std::fs::metadata(base.path().join("dybw")).unwrap().permissions().mode() & 0o777, 0o700);
}

#[test]
fn text_output_escapes_control_characters_but_get_and_raw_do_not() {
    let nasty = ItemSummary { name: Some(s("a\tb\nc\x1b[31m")), user: Some(s("u\r")), ..item("1", "x", None) };
    let (r, _) = one(&["list", "--fields", "name,user"], Reply::Items { items: vec![nasty.clone()] });
    assert_eq!(r.1, "a\\x09b\\x0ac\\x1b[31m\tu\\x0d\n");
    // Bidi controls are escaped as well; other non-ASCII text is not.
    let bidi = ItemSummary {
        name: Some(s("\u{202E}a\u{2066}b\u{200E}\u{200F}\u{061C}\u{202A}\u{2069}é")),
        ..item("1", "x", None)
    };
    let (r, _) = one(&["list"], Reply::Items { items: vec![bidi] });
    assert_eq!(r.1, "\\x202ea\\x2066b\\x200e\\x200f\\x61c\\x202a\\x2069é\n");
    let (r, _) = one(&["list", "--raw", "--fields", "name"], Reply::Items { items: vec![nasty] });
    assert!(r.1.contains("\\u001b") && r.1.contains("\\n"), "{}", r.1);
    let (r, _) = one(&["get", "n"], Reply::Value { value: secret("p\tw") });
    assert_eq!(r.1, "p\tw\n");
    let c = Candidate { id: s("i\td"), name: s("n\nm"), user: Some(s("\x1bu")) };
    let (r, _) = one(&["get", "n"], Reply::Error { error: AgentError::Ambiguous { candidates: vec![c] } });
    assert_eq!(r.2, "dybw: several items match\ni\\x09d\tn\\x0am\t\\x1bu\n");
}

#[test]
fn a_connection_the_agent_cut_off_reads_as_closed() {
    use std::io::ErrorKind::*;
    for kind in [UnexpectedEof, BrokenPipe, ConnectionReset] {
        assert!(matches!(client::gone(kind.into()), ClientError::Closed), "{kind:?}");
    }
    assert!(matches!(client::gone(PermissionDenied.into()), ClientError::Io(_)));
}

#[test]
fn an_existing_directory_without_a_socket_is_no_agent() {
    let base = base();
    let env = env_in(base.path(), None, None);
    assert_eq!(run_in(&env, &["unlocked"]), (1, s(""), s("")));
    assert_eq!(run_in(&env, &["agent", "stop"]), (0, s(""), s("")));
}

#[test]
fn field_names_are_escaped_but_their_values_are_not() {
    let (r, _) = one(&["get", "n", "-l"], Reply::FieldNames { names: vec![s("a\x1b[2Jb")] });
    assert_eq!(r.1, "a\\x1b[2Jb\n");
    let entries = vec![
        Entry { name: s("password"), value: secret("pw") },
        Entry { name: s("f\nake: x"), value: secret("v\tal") },
    ];
    let (r, _) = one(&["get", "n", "--full"], Reply::Full { entries });
    assert_eq!(r.1, "pw\nf\\x0aake: x: v\tal\n");
}

// policy

#[test]
fn policy_show_prints_one_escaped_row_per_entry() {
    let entries = vec![
        PolicyEntry {
            exe: s("/bin/sh"),
            script: Some(s("/opt/a\nb.sh")),
            hash: s("ab12"),
            rule: PolicyRule::Allow,
            detached: false,
        },
        PolicyEntry { exe: s("/usr/bin/x"), script: None, hash: s(""), rule: PolicyRule::Deny, detached: false },
        PolicyEntry { exe: s("/usr/bin/y"), script: None, hash: s("cd"), rule: PolicyRule::Allow, detached: true },
    ];
    let ((code, out, _), op) = one(&["policy", "show"], Reply::Policy { entries });
    assert_eq!(code, 0);
    let want = "allow\t/bin/sh\t/opt/a\\x0ab.sh\tab12\ndeny\t/usr/bin/x\t\t\nallow-detached\t/usr/bin/y\t\tcd\n";
    assert_eq!(out, want);
    assert_eq!(op, Op::Policy { profile: None, action: PolicyAction::Show });
}

#[test]
fn policy_changes_send_their_action_and_succeed_on_done() {
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    let (sh, script, tool) = (dir.join("sh"), dir.join("a.sh"), dir.join("x"));
    for f in [&sh, &script, &tool] {
        std::fs::write(f, "x").unwrap();
    }
    let p = |f: &Path| f.to_string_lossy().into_owned();
    let cases: [(Vec<String>, PolicyAction); 4] = [
        (
            vec![s("policy"), s("allow"), p(&tool), s("--detached")],
            PolicyAction::Allow { invoker: p(&tool), script: None, detached: true },
        ),
        (
            vec![s("-p"), s("home"), s("policy"), s("deny"), p(&sh), s("--script"), p(&script)],
            PolicyAction::Deny { invoker: p(&sh), script: Some(p(&script)) },
        ),
        (
            vec![s("-p"), s("home"), s("policy"), s("deny"), p(&tool)],
            PolicyAction::Deny { invoker: p(&tool), script: None },
        ),
        (vec![s("policy"), s("forget"), s("/opt/a.sh")], PolicyAction::Forget { invoker: s("/opt/a.sh") }),
    ];
    for (args, action) in cases {
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let ((code, out, _), op) = one(&argv, Reply::Done);
        assert_eq!((code, out.as_str()), (0, ""), "{args:?}");
        let profile = args.contains(&s("home")).then(|| s("home"));
        assert_eq!(op, Op::Policy { profile, action });
    }
}

#[test]
fn policy_allow_sends_canonical_paths_and_a_missing_file_is_a_cli_error() {
    let dir = tempfile::tempdir().unwrap();
    let real = std::fs::canonicalize(dir.path()).unwrap().join("real.sh");
    std::fs::write(&real, "x").unwrap();
    let link = dir.path().join("link.sh");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (link, real) = (link.to_string_lossy().into_owned(), real.to_string_lossy().into_owned());
    let ((code, _, _), op) = one(&["policy", "allow", &link], Reply::Done);
    assert_eq!(code, 0);
    let Op::Policy { action: PolicyAction::Allow { invoker, script, detached }, .. } = op else { panic!("{op:?}") };
    assert_eq!((invoker, script, detached), (real, None, false));
    // A script is never remembered on disk: `allow` has no --script.
    let (code, _, err) = run_in(&env_in(base().path(), None, None), &["policy", "allow", "/bin/sh", "--script", "x"]);
    assert!(code == 1 && err.contains("--script"), "{err}");
    // No agent is running: the command must fail before it looks for one.
    let base = base();
    for args in [["policy", "allow", "no/such/prog"], ["policy", "deny", "no/such/prog"]] {
        let (code, _, err) = run_in(&env_in(base.path(), None, None), &args);
        assert_eq!(code, 1, "{args:?}");
        assert!(err.contains("cannot find no/such/prog"), "{err}");
    }
    let (code, _, err) =
        run_in(&env_in(base.path(), None, None), &["policy", "deny", "/bin/sh", "--script", "gone.sh"]);
    assert!((code, err.contains("cannot find gone.sh")) == (1, true), "{err}");
}

#[test]
fn a_policy_reply_that_does_not_fit_is_unexpected_and_a_refusal_is_denied() {
    let ((code, _, err), _) = one(&["policy", "show"], Reply::Done);
    assert_eq!((code, err.contains("does not fit")), (1, true));
    let ((code, _, err), _) = one(&["policy", "forget", "/x"], Reply::Policy { entries: vec![] });
    assert_eq!((code, err.contains("does not fit")), (1, true));
    let ((code, _, err), _) = one(&["policy", "forget", "/x"], Reply::Error { error: AgentError::Denied });
    assert_eq!((code, err.contains("denied")), (1, true));
}

// audit

fn audit_event(
    caller: dybw_agent::caller::Caller,
    verdict: dybw_agent::policy::Verdict,
) -> dybw_agent::policy::AuditEvent {
    dybw_agent::policy::AuditEvent {
        time: std::time::UNIX_EPOCH + Duration::from_secs(1_794_528_000),
        profile: s("work"),
        caller,
        op: "get",
        kind: Some("password"),
        item: Some(s("id-1")),
        verdict,
        ssh: None,
        channel: None,
        keychain: None,
    }
}

fn audit_log(base: &Path) -> PathBuf {
    // Under HOME whatever XDG_STATE_HOME says (see `audit_log_ignores_xdg_state_home`).
    base.join(".local/state/dybw/audit.log")
}

/// Three lines: an invoker with a script, an AI harness, an unknown caller.
fn write_audit(base: &Path) {
    use dybw_agent::audit::FileAudit;
    use dybw_agent::caller::{Caller, Via};
    use dybw_agent::policy::{Audit, Verdict};
    let log = FileAudit::new(&audit_log(base), euid());
    let tool = Caller::Invoker {
        exe: "/usr/bin/tool".into(),
        script: Some("/opt/a.sh".into()),
        hash: s("h"),
        relative: false,
        at: dybw_agent::caller::At::default(),
    };
    log.record(audit_event(tool, Verdict::Confirmed));
    log.record(audit_event(Caller::Ai { harness: s("claude"), via: Via::Ancestry }, Verdict::Denied));
    log.record(audit_event(Caller::Unknown { why: s("orphan"), peer: None }, Verdict::Declined));
}

#[test]
fn audit_prints_the_log_as_a_table_and_never_asks_the_agent() {
    let base = base();
    write_audit(base.path());
    // No socket exists: the file is read directly.
    let (code, out, err) = run_in(&env_in(base.path(), None, None), &["audit"]);
    assert_eq!((code, err.as_str()), (0, ""));
    let rows: Vec<Vec<&str>> = out.lines().map(|l| l.split('\t').collect()).collect();
    assert_eq!(rows.len(), 3);
    let t = "2026-11-13T00:00:00Z";
    assert_eq!(rows[0], [t, "work", "invoker", "/usr/bin/tool", "/opt/a.sh", "get", "password", "id-1", "confirmed"]);
    assert_eq!(rows[1], [t, "work", "ai", "claude", "-", "get", "password", "id-1", "denied"]);
    assert_eq!(rows[2], [t, "work", "unknown", "-", "-", "get", "password", "id-1", "declined"]);
}

#[test]
fn audit_can_show_only_ai_callers_and_only_the_latest_lines() {
    let base = base();
    write_audit(base.path());
    let env = env_in(base.path(), None, None);
    // AI-class and unknown callers: an unknown one may be an AI agent too.
    let (_, out, _) = run_in(&env, &["audit", "--ai"]);
    assert_eq!(out.lines().count(), 2);
    assert!(out.contains("\tai\tclaude\t") && out.contains("\tunknown\t"));
    let (_, out, _) = run_in(&env, &["audit", "-n", "1"]);
    assert_eq!(out.lines().count(), 1);
    assert!(out.contains("declined"));
    let (_, out, _) = run_in(&env, &["audit", "-n", "0"]);
    assert_eq!(out, "");
}

#[test]
fn audit_without_a_log_is_empty_and_an_untrusted_or_homeless_one_fails() {
    let base = base();
    let env = env_in(base.path(), None, None);
    assert_eq!(run_in(&env, &["audit"]), (0, s(""), s("")));
    write_audit(base.path());
    std::fs::set_permissions(audit_log(base.path()), PermissionsExt::from_mode(0o644)).unwrap();
    let (code, out, err) = run_in(&env, &["audit"]);
    assert_eq!((code, out.as_str()), (1, ""));
    assert!(err.contains("cannot read the audit log") && err.contains("chmod 600"), "{err}");
    let mut homeless = env_in(base.path(), None, None);
    homeless.home = None;
    let (code, _, err) = run_in(&homeless, &["audit"]);
    assert_eq!(code, 1);
    assert!(err.contains("password database"), "{err}");
}

#[test]
fn unlock_list_prints_each_protector_and_needs_no_agent() {
    let protectors = vec![
        dybw_proto::ProtectorInfo { name: s("pin"), attempts_left: Some(3) },
        dybw_proto::ProtectorInfo { name: s("pin"), attempts_left: None },
    ];
    let (r, op) = one(&["unlock", "list"], Reply::Protectors { profile: s("work"), protectors });
    assert_eq!(r, (0, s("work\tpin\t3 tries left\nwork\tpin\t-\n"), s("")));
    assert_eq!(op, Op::UnlockList { profile: None });
    let (r, _) = one(&["unlock", "list"], Reply::Done);
    assert_eq!(r.0, 1);
    // No agent: no PIN anywhere, and none is started to say so.
    let env = env_in(base().path(), None, None);
    assert_eq!(run_in(&env, &["unlock", "list"]), (0, s(""), s("")));
}

#[test]
fn keychain_list_prints_each_copy_and_says_on_stderr_what_was_left_out() {
    use dybw_proto::{KeychainCopy, KeychainSkip};
    let copy = |item: &str, service: &str, account: &str, apps: &[&str]| KeychainCopy {
        item: s(item),
        service: s(service),
        account: s(account),
        apps: apps.iter().map(|a| s(a)).collect(),
        dropped: vec![],
        refused: vec![],
    };
    let mut one_copy = copy("c1", "svc\tone", "me\n", &["/A.app", "/B\x1b.app"]);
    one_copy.dropped = vec![s("rel.app (not an absolute path)")];
    one_copy.refused = vec![s("/C.app")];
    let reply = Reply::Keychain {
        enabled: true,
        copies: vec![one_copy, copy("c2", "svc.two", "", &[])],
        skipped: vec![
            KeychainSkip { item: s("c3"), service: Some(s("svc.\x07three")), reason: s("reprompt\r") },
            KeychainSkip { item: s(""), service: None, reason: s("") },
        ],
    };
    let (r, op) = one(&["keychain", "list"], reply);
    assert_eq!(op, Op::KeychainList { profile: None });
    assert_eq!(r.0, 0);
    assert_eq!(r.1, "svc\\x09one\tme\\x0a\t/A.app,/B\\x1b.app\tc1\nsvc.two\t-\t-\tc2\n");
    assert_eq!(
        r.2,
        "dybw: svc\\x09one: app left out: rel.app (not an absolute path)\n\
         dybw: svc\\x09one: app the Keychain would not trust: /C.app\n\
         dybw: skipped svc.\\x07three (item c3): reprompt\\x0d\n\
         dybw: skipped - (item -): -\n"
    );
    let (r, _) = one(&["keychain", "list"], Reply::Keychain { enabled: false, copies: vec![], skipped: vec![] });
    assert_eq!(r, (0, s(""), s("dybw: the Keychain mirror is off on this device (dybw keychain enable)\n")));
    let (r, _) = one(&["keychain", "list"], Reply::Done);
    assert_eq!(r.0, 1);
}

#[test]
fn the_keychain_commands_say_when_they_are_refused() {
    let (r, _) = one(&["keychain", "enable"], Reply::Error { error: AgentError::Denied });
    assert!(r.0 == 1 && r.2.contains("denied"), "{}", r.2);
    let (r, _) = one(&["keychain", "list"], Reply::Error { error: AgentError::MacOsOnly });
    assert_eq!(r.0, 1);
    assert!(r.2.contains("the Keychain mirror is macOS only"), "{}", r.2);
}

#[test]
fn an_unknown_protector_is_named_in_the_error() {
    let (r, _) = one(&["unlock", "add", "nfc"], Reply::Error { error: AgentError::NoSuchProtector(s("nfc")) });
    assert_eq!(r.0, 1);
    assert!(r.2.contains("no such protector: nfc (dybw offers pin, login on Linux, and biometric on a Mac"), "{}", r.2);
}

#[test]
fn enrolling_the_login_protector_warns_about_a_stolen_disk() {
    let (r, op) = one(&["unlock", "add", "login"], Reply::Done);
    assert_eq!(op, Op::UnlockAdd { profile: None, protector: s("login"), any: false, watch: false });
    assert_eq!((r.0, r.1.as_str()), (0, ""));
    assert!(r.2.contains("Without a TPM2, someone who takes this disk can guess that password offline"), "{}", r.2);
    let (r, _) = one(&["unlock", "add", "pin"], Reply::Done);
    assert_eq!(r, (0, s(""), s("")));
    let (r, _) = one(&["unlock", "add", "login"], Reply::Error { error: AgentError::Denied });
    assert!(r.0 == 1 && !r.2.contains("TPM2"), "{}", r.2);
}

#[test]
fn enrolling_touch_id_takes_its_options_which_no_other_protector_has() {
    let (r, op) = one(&["unlock", "add", "biometric", "--any", "--watch"], Reply::Done);
    assert_eq!(r, (0, s(""), s("")));
    assert_eq!(op, Op::UnlockAdd { profile: None, protector: s("biometric"), any: true, watch: true });
    let (_, op) = one(&["unlock", "add", "biometric"], Reply::Done);
    assert_eq!(op, Op::UnlockAdd { profile: None, protector: s("biometric"), any: false, watch: false });
    for args in [["unlock", "add", "pin", "--any"], ["unlock", "add", "login", "--watch"]] {
        let env = env_in(base().path(), None, None);
        let (code, out, err) = run_in(&env, &args);
        assert!(code == 1 && out.is_empty() && err.contains("options of the biometric protector only"), "{err}");
    }
}

#[test]
fn unlock_list_without_an_agent_shows_the_biometric_protector_on_disk() {
    let base = base();
    write_config(base.path());
    let dir = login_blob(base.path()).parent().unwrap().to_owned();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("biometric"), "{}").unwrap();
    std::fs::write(dir.join("login"), "{}").unwrap();
    let listed = run_in(&env_in(base.path(), None, None), &["unlock", "list"]);
    assert_eq!(listed, (0, s("work\tlogin\t-\nwork\tbiometric\t-\n"), s("")));
}

#[test]
fn doctor_reports_the_secure_enclave_the_biometric_protector_and_touch_id_confirmations() {
    let base = base();
    let file = base.path().join("biometric");
    let doctor = |enclave, touch| {
        let mut out = vec![];
        let mut r = crate::doctor::Report { out: &mut out, failed: false };
        crate::doctor::biometric_unlock(&file, enclave, touch, &mut r).unwrap();
        assert!(!r.failed);
        String::from_utf8(out).unwrap()
    };
    let none = doctor(false, true);
    assert!(none.contains("no Secure Enclave") && !none.contains("confirmations"), "{none}");
    let on = doctor(true, true);
    assert!(on.contains("none; `dybw unlock add biometric`") && on.contains("Touch ID where available"), "{on}");
    std::fs::write(&file, "{}").unwrap();
    let off = doctor(true, false);
    assert!(off.contains("bound to this device and its Secure Enclave"), "{off}");
    assert!(off.contains("confirmations: the pinentry (`[agent] touch_id_confirm = false`)"), "{off}");
}

/// As `dybw keychain list` shows it: only a named invoker sees why an item was skipped.
#[cfg(target_os = "macos")]
#[test]
fn doctor_shows_a_skip_reason_to_a_named_invoker_only() {
    use dybw_agent::caller::{At, Caller, Via};
    let base = base();
    write_config(base.path());
    let config = dybw_agent::config::Config::load(&base.path().join(".config/dybw/config.toml")).unwrap();
    let paths = dybw_agent::paths::ProfilePaths::with(base.path(), &config.profile(None).unwrap());
    std::fs::create_dir_all(&paths.state).unwrap();
    let report = serde_json::json!({ "skipped": [{ "item": "r1", "service": "svc.r", "reason": "reprompt" }] });
    std::fs::write(&paths.keychain_report, report.to_string()).unwrap();
    let env = env_in(base.path(), None, None);
    let invoker =
        Caller::Invoker { exe: "/usr/bin/x".into(), script: None, hash: s("h"), relative: false, at: At::default() };
    let unknown = Caller::Unknown { why: s("orphan"), peer: None };
    let ai = Caller::Ai { harness: s("claude"), via: Via::Ancestry };
    let out = doctor_with(&env, Some(invoker), true).1;
    assert!(out.contains("keychain skipped: svc.r (item r1): reprompt"), "{out}");
    for me in [Some(unknown), Some(ai), None] {
        let out = doctor_with(&env, me, true).1;
        assert!(out.contains("keychain skipped: svc.r (item r1)\n") && !out.contains("reprompt"), "{out}");
    }
}

#[test]
fn doctor_reports_the_keychain_switch_the_copies_and_the_skipped_items() {
    let base = base();
    write_config(base.path());
    let config = dybw_agent::config::Config::load(&base.path().join(".config/dybw/config.toml")).unwrap();
    let paths = dybw_agent::paths::ProfilePaths::with(base.path(), &config.profile(Some("work")).unwrap());
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(base.path()).unwrap());
    let doctor = |names_only| {
        let mut out = vec![];
        let mut r = crate::doctor::Report { out: &mut out, failed: false };
        crate::doctor::keychain_mirror(&paths, uid, names_only, &mut r).unwrap();
        (r.failed, String::from_utf8(out).unwrap())
    };
    let (failed, out) = doctor(false);
    assert!(!failed && out.contains("[ok] keychain mirror: off; `dybw keychain enable`"), "{out}");
    std::fs::create_dir_all(&paths.state).unwrap();
    std::fs::write(&paths.keychain_report, "not a report").unwrap();
    let (failed, out) = doctor(false);
    assert!(failed && out.contains("[problem] keychain mirror:"), "{out}");
    let mark = vec![0; 32];
    let report = serde_json::json!({
        "copies": { "c1": { "service": "svc.one", "account": "me", "apps": [], "mark": mark } },
        "skipped": [
            { "item": "k1", "service": null, "reason": "wrong-type" },
            { "item": "r1", "service": "svc.r", "reason": "reprompt" },
            { "item": "", "service": null, "reason": "the Keychain cannot be read: the Keychain is not available" },
        ],
    });
    std::fs::write(&paths.keychain_report, report.to_string()).unwrap();
    let (failed, out) = doctor(false);
    assert!(!failed && out.contains("[warning] keychain mirror: off, but 1 copies were not removed"), "{out}");
    // A switch others can read is not trusted: off, and a problem.
    std::fs::write(&paths.keychain, "on").unwrap();
    let mode = |m| std::fs::set_permissions(&paths.keychain, std::os::unix::fs::PermissionsExt::from_mode(m)).unwrap();
    mode(0o644);
    let (failed, out) = doctor(false);
    assert!(failed && out.contains("[problem] keychain switch:") && out.contains("keychain mirror: off, but"), "{out}");
    mode(0o600);
    let (_, out) = doctor(false);
    assert!(out.contains("[warning] keychain skipped: the Keychain: the Keychain cannot be read"), "{out}");
    assert!(out.contains("[ok] keychain mirror: on, 1 copies"), "{out}");
    assert!(out.contains("[warning] keychain skipped: no service (item k1): wrong-type"), "{out}");
    assert!(out.contains("[warning] keychain skipped: svc.r (item r1): reprompt"), "{out}");
    let (_, out) = doctor(true);
    assert!(out.contains("keychain skipped: svc.r (item r1)\n") && !out.contains("reprompt"), "names only: {out}");
}

/// The `login` protector's file of profile `work` under `base`.
fn login_blob(base: &Path) -> PathBuf {
    base.join(".local/state/dybw/profiles/work/unlock/login")
}

#[test]
fn unlock_list_without_an_agent_shows_the_login_protector_on_disk() {
    let base = base();
    write_config(base.path());
    std::fs::create_dir_all(login_blob(base.path()).parent().unwrap()).unwrap();
    std::fs::write(login_blob(base.path()), "{}").unwrap();
    assert_eq!(run_in(&env_in(base.path(), None, None), &["unlock", "list"]), (0, s("work\tlogin\t-\n"), s("")));
}

#[test]
fn doctor_reports_the_login_protector_the_keyring_and_the_last_handover() {
    let base = base();
    let file = login_blob(base.path());
    let doctor = |keyring, handover: Option<Option<u64>>| {
        let mut out = vec![];
        let mut r = crate::doctor::Report { out: &mut out, failed: false };
        crate::doctor::login_unlock(&file, keyring, &|| handover, &mut r).unwrap();
        let failed = r.failed;
        (failed, String::from_utf8(out).unwrap())
    };
    let (failed, out) = doctor(Ok(()), None);
    assert!(!failed && out.starts_with("[ok] login unlock: none;"), "{out}");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, "{}").unwrap();
    let (failed, out) = doctor(Ok(()), None);
    assert!(!failed, "{out}");
    for want in ["unlock/login, bound to this device", "[ok] keyring: the user keyring is readable"] {
        assert!(out.contains(want), "{want}: {out}");
    }
    assert!(out.ends_with("[ok] last handover: the agent is not running\n"), "{out}");
    assert!(doctor(Ok(()), Some(None)).1.ends_with("none since the agent started\n"));
    assert!(doctor(Ok(()), Some(Some(5))).1.ends_with("at unix time 5\n"));
    let (failed, out) = doctor(Err(dybw_peer::Error::Os(1)), None);
    assert!(failed && out.contains("[problem] keyring: the user keyring cannot be read"), "{out}");
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_asks_the_agent_when_the_login_password_last_unlocked() {
    let mut handed = status(true);
    if let Reply::Status { profiles, .. } = &mut handed {
        profiles[0].login_handover = Some(7);
    }
    let f = fake(vec![Act::Reply(status(true)), Act::Reply(handed)]);
    write_config(f.base.path());
    std::fs::create_dir_all(login_blob(f.base.path()).parent().unwrap()).unwrap();
    std::fs::write(login_blob(f.base.path()), "{}").unwrap();
    let (_, out) = doctor_with(&env_in(f.base.path(), None, None), None, true);
    assert!(out.contains("[ok] last handover: at unix time 7"), "{out}");
    f.ops();
}

// doctor

const CONFIG: &str =
    "default = \"work\"\n[profiles.work]\nserver_url = \"https://w.example.org\"\nemail = \"w@example.org\"\n";

fn write_config(base: &Path) {
    let file = base.join(".config/dybw/config.toml");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, CONFIG).unwrap();
}

fn doctor_with(env: &Env, me: Option<dybw_agent::caller::Caller>, pinentry_ok: bool) -> (u8, String) {
    let pinentry = |p: &str| if pinentry_ok { Ok(format!("/usr/bin/{p}")) } else { Err(s("not found")) };
    let mut out = vec![];
    let code = crate::doctor::run(env, None, me, &pinentry, &mut out).unwrap();
    (code, String::from_utf8(out).unwrap())
}

#[test]
fn doctor_passes_a_healthy_machine_with_no_agent_running() {
    let base = base();
    write_config(base.path());
    write_audit(base.path());
    let (code, out) = doctor_with(&env_in(base.path(), None, None), None, true);
    assert_eq!(code, 0, "{out}");
    for want in [
        "[ok] socket directory: ",
        "[ok] agent: not running",
        "[ok] config: ",
        "[ok] profile: work",
        "[ok] pinentry: /usr/bin/pinentry",
        "[ok] local unlock: the machine fingerprint is readable",
        "[ok] policy: ",
        ", none yet",
        "[ok] audit log: ",
        ", 3 lines",
    ] {
        assert!(out.contains(want), "{want:?} in {out}");
    }
    assert!(!out.contains("warning"));
}

#[test]
fn doctor_warns_under_an_ai_harness_but_a_healthy_machine_still_passes() {
    let base = base();
    write_config(base.path());
    let me = dybw_agent::caller::Caller::Ai { harness: s("claude"), via: dybw_agent::caller::Via::Ancestry };
    let (code, out) = doctor_with(&env_in(base.path(), None, None), Some(me), true);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("[warning] caller: this runs under the AI harness claude"), "{out}");
    // Any other caller is not remarked on.
    let other = dybw_agent::caller::Caller::Unknown { why: s("x"), peer: None };
    assert!(!doctor_with(&env_in(base.path(), None, None), Some(other), true).1.contains("warning"));
}

#[test]
fn doctor_warns_when_no_pin_can_be_bound_to_this_machine() {
    let mut out = vec![];
    let mut r = crate::doctor::Report { out: &mut out, failed: false };
    crate::doctor::local_unlock(Err(dybw_peer::Error::Malformed), &mut r).unwrap();
    assert!(!r.failed);
    let out = String::from_utf8(out).unwrap();
    assert!(out.starts_with("[warning] local unlock: the machine fingerprint cannot be read"), "{out}");
}

#[test]
fn doctor_reports_the_agent_it_finds() {
    let version = env!("CARGO_PKG_VERSION");
    let status = |v: &str| Reply::Status { agent_version: s(v), profiles: vec![] };
    let cases = [
        (Act::Reply(status(version)), true, "[ok] agent: running, version"),
        (Act::Reply(status("0.0.1")), false, "[problem] agent: version 0.0.1"),
        (
            Act::Reply(Reply::Error { error: AgentError::Config }),
            false,
            "[problem] agent: running, but answers with an error",
        ),
        (Act::Reply(Reply::Done), false, "[problem] agent: running, but the reply does not fit"),
        (Act::Close, false, "[problem] agent: the agent closed the connection"),
    ];
    for (act, healthy, want) in cases {
        let f = fake(vec![act]);
        write_config(f.base.path());
        let (code, out) = doctor_with(&env_in(f.base.path(), None, None), None, true);
        assert_eq!((code == 0, out.contains(want)), (healthy, true), "{want}: {out}");
        f.ops();
    }
}

#[test]
fn doctor_flags_a_socket_directory_others_can_reach() {
    let base = base();
    write_config(base.path());
    std::fs::set_permissions(base.path().join("dybw"), PermissionsExt::from_mode(0o755)).unwrap();
    let (code, out) = doctor_with(&env_in(base.path(), None, None), None, true);
    assert_eq!(code, 1);
    assert!(out.contains("[problem] socket directory: "), "{out}");
    // A directory that is not there yet is fine: the first command makes it.
    let fresh = tempfile::Builder::new().prefix("d").tempdir_in("/tmp").unwrap();
    write_config(fresh.path());
    let (code, out) = doctor_with(&env_in(fresh.path(), None, None), None, true);
    assert!(code == 0 && out.contains("made on first use"), "{out}");
}

#[test]
fn doctor_flags_a_missing_home_a_bad_config_a_bad_profile_and_a_bad_pinentry() {
    let base = base();
    let mut homeless = env_in(base.path(), None, None);
    homeless.home = None;
    let (code, out) = doctor_with(&homeless, None, true);
    assert_eq!(code, 1);
    assert!(out.contains("[problem] home: this user has no home directory in the password database"), "{out}");
    // A HOME that is not the user's home: the agent would refuse to start.
    let elsewhere = tempfile::tempdir().unwrap();
    let mut moved = env_in(base.path(), None, None);
    moved.home = Some(elsewhere.path().to_owned());
    let (code, out) = doctor_with(&moved, None, true);
    assert!(code == 1 && out.contains("[problem] home: HOME ") && out.contains("the agent will not start"), "{out}");

    let env = env_in(base.path(), None, None);
    let file = base.path().join(".config/dybw/config.toml");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, "[profiles.work]\nbogus = 1\n").unwrap();
    let (code, out) = doctor_with(&env, None, true);
    assert!(code == 1 && out.contains("[problem] config: "), "{out}");
    // No profile to use: no default, none named.
    std::fs::write(&file, "[profiles.work]\nserver_url = \"https://w.example.org\"\nemail = \"w@example.org\"\n")
        .unwrap();
    let (code, out) = doctor_with(&env, None, true);
    assert!(code == 1 && out.contains("[problem] profile: "), "{out}");
    write_config(base.path());
    let (code, out) = doctor_with(&env, None, false);
    assert!(code == 1 && out.contains("[problem] pinentry: pinentry: not found"), "{out}");
}

#[test]
fn doctor_flags_a_policy_or_audit_file_that_cannot_be_trusted_and_says_how_to_repair_the_policy() {
    let base = base();
    write_config(base.path());
    let env = env_in(base.path(), None, None);
    let policy = base.path().join(".local/state/dybw/profiles/work/policy.json");
    std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
    std::fs::write(&policy, "{\"version\":1,\"entries\":[]}").unwrap();
    std::fs::set_permissions(&policy, PermissionsExt::from_mode(0o600)).unwrap();
    let (code, out) = doctor_with(&env, None, true);
    assert!(code == 0 && out.contains("0 entries"), "{out}");
    std::fs::set_permissions(&policy, PermissionsExt::from_mode(0o644)).unwrap();
    let (code, out) = doctor_with(&env, None, true);
    assert!(code == 1 && out.contains("[problem] policy: ") && out.contains("or remove it"), "{out}");

    write_audit(base.path());
    let log = audit_log(base.path());
    std::fs::OpenOptions::new().append(true).open(&log).unwrap().write_all(b"not json\n").unwrap();
    let (_, out) = doctor_with(&env, None, true);
    assert!(out.contains("[problem] audit log: ") && out.contains("1 lines are not entries"), "{out}");
    std::fs::set_permissions(&log, PermissionsExt::from_mode(0o644)).unwrap();
    let (_, out) = doctor_with(&env, None, true);
    assert!(out.contains("nothing is recorded until it is fixed"), "{out}");
}

#[test]
fn the_doctor_command_runs_the_real_checks() {
    let base = base();
    write_config(base.path());
    let (code, out, _) = run_in(&env_in(base.path(), None, None), &["doctor"]);
    // The pinentry and the harness depend on the machine; the checks themselves always run.
    assert!(code <= 1 && out.contains("[ok] socket directory") && out.contains("] pinentry: "), "{out}");
}

#[test]
fn the_audit_log_is_under_home_whatever_xdg_state_home_says() {
    let base = base();
    write_audit(base.path());
    let mut env = env_in(base.path(), None, None);
    let elsewhere = tempfile::tempdir().unwrap();
    let (home, xdg) = (base.path().to_owned(), elsewhere.path().to_owned());
    env.var = Box::new(move |name| match name {
        "XDG_RUNTIME_DIR" | "HOME" => Some(home.clone().into()),
        "XDG_STATE_HOME" => Some(xdg.clone().into()),
        _ => None,
    });
    let (code, out, _) = run_in(&env, &["audit"]);
    assert_eq!((code, out.lines().count()), (0, 3));
}

#[test]
fn a_logged_failure_names_the_log_when_there_is_one() {
    let log = Some(std::path::PathBuf::from("/x/agent.log"));
    assert_eq!(Fail::Logged { what: "denied", log }.to_string(), "denied (see /x/agent.log)");
    assert_eq!(Fail::Logged { what: "denied", log: None }.to_string(), "denied (see the agent log)");
}

// clipboard

/// What the fake clipboard and clearer saw, in order, and the fake wall clock (time since the epoch).
#[derive(Default, Clone)]
pub(crate) struct ClipLog {
    events: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    clock: std::rc::Rc<std::cell::Cell<Duration>>,
    /// Added to the clock by the next nap: the machine was suspended during it.
    suspend: std::rc::Rc<std::cell::Cell<Duration>>,
}

impl ClipLog {
    fn push(&self, event: String) {
        self.events.borrow_mut().push(event);
    }

    pub(crate) fn events(&self) -> Vec<String> {
        self.events.borrow().clone()
    }

    /// Copy gives `count:7`; `job` is the clearer's stdin (`None`: unreadable). Failing parts are set after.
    pub(crate) fn clip(&self, job: Option<&'static str>) -> clip::Clip {
        let (a, b, c, d, e) = (self.clone(), self.clone(), self.clone(), self.clone(), self.clone());
        clip::Clip {
            copy: Box::new(move |v| {
                a.push(format!("copy:{}", String::from_utf8_lossy(v)));
                Ok(clip::Copied { token: clip::Token::Count(7), marked: true })
            }),
            clear: Box::new(move |t| {
                b.push(format!("clear:{}", t.encode()));
                Ok(true)
            }),
            spawn: Box::new(move |job| {
                c.push(format!("spawn:{job}"));
                Ok(())
            }),
            sleep: Box::new(move |nap| {
                d.push(format!("sleep:{}", nap.as_secs()));
                d.clock.set(d.clock.get() + nap + d.suspend.take());
            }),
            now: Box::new(move || std::time::UNIX_EPOCH + e.clock.get()),
            job: Box::new(move || {
                job.map(|j| Zeroizing::new(j.to_owned())).ok_or(std::io::ErrorKind::BrokenPipe.into())
            }),
        }
    }
}

/// `args` against a fake agent giving `reply`, with the fake clipboard, and `config` as the config file.
fn clip_run(args: &[&str], reply: Reply, config: Option<&str>) -> ((u8, String, String), Vec<String>) {
    let f = fake(vec![Act::Reply(reply)]);
    if let Some(text) = config {
        std::fs::create_dir_all(f.base.path().join(".config/dybw")).unwrap();
        std::fs::write(f.base.path().join(".config/dybw/config.toml"), text).unwrap();
    }
    let log = ClipLog::default();
    let mut env = env_in(f.base.path(), None, None);
    env.clip = log.clip(None);
    let result = run_in(&env, args);
    drop(env);
    f.ops();
    (result, log.events())
}

#[test]
fn get_c_copies_instead_of_printing_and_the_clearer_gets_no_value() {
    let ((code, out, err), events) = clip_run(&["get", "n", "-c"], Reply::Value { value: secret("hunter2") }, None);
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(events, ["copy:hunter2", "spawn:30 count:7\n"]);
    assert!(events.iter().filter(|e| e.starts_with("spawn:")).all(|e| !e.contains("hunter2")));
    // The whole output of `--full`, without its last newline.
    let entries =
        vec![Entry { name: s("password"), value: secret("pw") }, Entry { name: s("notes"), value: secret("n") }];
    let (_, events) = clip_run(&["get", "n", "--full", "--clipboard"], Reply::Full { entries }, None);
    assert_eq!(events[0], "copy:pw\n\nn");
}

#[test]
fn the_clear_delay_comes_from_the_config_and_a_bad_one_copies_nothing() {
    let reply = || Reply::Value { value: secret("v") };
    let (_, events) = clip_run(&["get", "n", "-c"], reply(), Some("clipboard_clear_seconds = 5\n"));
    assert_eq!(events, ["copy:v", "spawn:5 count:7\n"]);
    let ((code, _, err), events) = clip_run(&["get", "n", "-c"], reply(), Some("clipboard_clear_seconds = -5\n"));
    assert_eq!(code, 1);
    assert!(err.contains("clipboard_clear_seconds"), "{err}");
    assert!(events.is_empty());
}

#[test]
fn clipboard_failures_are_reported() {
    let f =
        fake(vec![Act::Reply(Reply::Value { value: secret("v") }), Act::Reply(Reply::Value { value: secret("v") })]);
    let log = ClipLog::default();
    let mut env = env_in(f.base.path(), None, None);
    env.clip = log.clip(None);
    env.clip.copy = Box::new(|_| Err(clip::Error::Unavailable));
    let (code, _, err) = run_in(&env, &["get", "n", "-c"]);
    assert_eq!(code, 1);
    assert!(err.starts_with("dybw: clipboard: no clipboard here"), "{err}");
    assert!(log.events().is_empty(), "no clearer without a copy");
    env.clip = log.clip(None);
    env.clip.spawn = Box::new(|_| Err(std::io::ErrorKind::NotFound.into()));
    let (code, _, err) = run_in(&env, &["get", "n", "-c"]);
    assert_eq!(code, 1);
    assert!(err.contains("the copy was taken back"), "{err}");
    assert_eq!(log.events(), ["copy:v", "clear:count:7"]);
    drop(env);
    f.ops();
}

/// X11 or an old wl-copy: the copy still happens, with a note that it is not marked.
#[test]
fn an_unmarked_copy_says_so() {
    let f = fake(vec![Act::Reply(Reply::Value { value: secret("v") })]);
    let log = ClipLog::default();
    let mut env = env_in(f.base.path(), None, None);
    env.clip = log.clip(None);
    env.clip.copy = Box::new(|_| Ok(clip::Copied { token: clip::Token::Count(1), marked: false }));
    let (code, out, err) = run_in(&env, &["get", "n", "-c"]);
    assert_eq!((code, out.as_str()), (0, ""));
    assert_eq!(err, "dybw: note: this clipboard cannot mark the copy as secret; a clipboard manager may keep it\n");
    assert_eq!(log.events(), ["spawn:30 count:1\n"]);
    drop(env);
    f.ops();
}

#[test]
fn copy_without_a_home_is_refused_before_copying() {
    let f = fake(vec![Act::Reply(Reply::Value { value: secret("v") })]);
    let log = ClipLog::default();
    let mut env = env_in(f.base.path(), None, None);
    env.home = None;
    env.clip = log.clip(None);
    let (code, _, err) = run_in(&env, &["get", "n", "-c"]);
    assert_eq!(code, 1);
    assert!(err.contains("no home directory"), "{err}");
    assert!(log.events().is_empty());
    f.ops();
}

/// The clearer waits the delay (a fake clock), then clears only through `clear_if_unchanged`.
#[test]
fn the_clearer_sleeps_then_clears_if_unchanged() {
    let env_with = |job| {
        let log = ClipLog::default();
        let mut env = env_in(base().path(), None, None);
        env.clip = log.clip(job);
        (env, log)
    };
    let (env, log) = env_with(Some("3 count:3\n"));
    assert_eq!(run_in(&env, &[clip::CLEAR_COMMAND]), (0, s(""), s("")));
    assert_eq!(log.events(), ["sleep:1", "sleep:1", "sleep:1", "clear:count:3"]);
    // Suspended for an hour during the first nap: the wall clock is past the deadline, so it clears at once.
    let (env, log) = env_with(Some("30 count:3\n"));
    log.suspend.set(Duration::from_secs(3600));
    assert_eq!(run_in(&env, &[clip::CLEAR_COMMAND]).0, 0);
    assert_eq!(log.events(), ["sleep:1", "clear:count:3"]);
    // A zero delay naps not at all.
    let (env, log) = env_with(Some("0 count:3\n"));
    assert_eq!(run_in(&env, &[clip::CLEAR_COMMAND]).0, 0);
    assert_eq!(log.events(), ["clear:count:3"]);
    // Changed meanwhile: nothing to do, and no error.
    let (mut env, _) = env_with(Some("1 count:3"));
    env.clip.clear = Box::new(|_| Ok(false));
    assert_eq!(run_in(&env, &[clip::CLEAR_COMMAND]).0, 0);
    env.clip.clear = Box::new(|_| Err(clip::Error::Refused));
    assert_eq!(run_in(&env, &[clip::CLEAR_COMMAND]).0, 1);
    for job in [Some("7"), Some("x count:3"), Some("7 hunter2"), None] {
        let (env, log) = env_with(job);
        assert_eq!(run_in(&env, &[clip::CLEAR_COMMAND]).0, 1, "{job:?}");
        assert!(log.events().is_empty(), "{job:?}");
    }
    // Hidden from the help.
    assert!(!run_in(&env_in(base().path(), None, None), &["--help"]).1.contains(clip::CLEAR_COMMAND));
}

/// The clearer's argv is the subcommand alone and the job travels on stdin; its environment is this process's.
#[test]
fn the_clearer_gets_its_job_on_stdin_not_in_argv_or_env() {
    let dir = tempfile::tempdir().unwrap();
    let seen = dir.path().join("seen");
    let program = dir.path().join("clearer");
    let script = format!(
        "#!/bin/sh\n{{ printf 'argv:%s\\n' \"$*\"; printf 'cwd:%s\\n' \"$(pwd)\"; env; printf 'stdin:'; cat; }} > '{}.tmp'; mv '{0}.tmp' '{0}'\n",
        seen.display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, PermissionsExt::from_mode(0o700)).unwrap();
    let token = clip::Token::Count(42);
    let job = clip::job(30, &token);
    clip::spawn_clearer(&program, &job).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !seen.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let seen = std::fs::read_to_string(&seen).unwrap();
    let (before, stdin) = seen.split_once("stdin:").unwrap();
    assert_eq!(stdin, job);
    assert!(before.starts_with(&format!("argv:{}\ncwd:/\n", clip::CLEAR_COMMAND)), "{before}");
    assert!(!before.contains(&token.encode()), "{before}");
    assert_eq!(clip::parse_job(stdin), Some((Duration::from_secs(30), token)));
    // The real clearer starts this test binary, which takes the subcommand for a test filter and exits.
    (clip::Clip::real().spawn)("").unwrap();
}

#[test]
fn code_prints_the_code_or_copies_it_and_writes_print_nothing() {
    let ((code, out, err), _) = one(&["code", "n"], Reply::Code { code: secret("123456"), seconds_left: 3 });
    assert_eq!((code, out.as_str(), err.as_str()), (0, "123456\n", ""));
    let ((code, out, _), events) =
        clip_run(&["code", "n", "-c"], Reply::Code { code: secret("654321"), seconds_left: 3 }, None);
    assert_eq!((code, out.as_str()), (0, ""));
    assert_eq!(events, ["copy:654321", "spawn:30 count:7\n"]);
    for args in [&["add", "n"][..], &["edit", "n"], &["remove", "n"], &["generate", "8", "n"]] {
        let ((code, out, err), _) = one(args, Reply::Done);
        assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""), "{args:?}");
    }
    // Any other reply does not fit.
    let ((code, _, err), _) = one(&["code", "n"], Reply::Done);
    assert_eq!((code, err.as_str()), (1, "dybw: the agent sent a reply that does not fit the request\n"));
    let ((code, _, _), _) = one(&["remove", "n"], Reply::Items { items: vec![] });
    assert_eq!(code, 1);
}

#[test]
fn generate_without_a_name_prints_a_password_made_here_without_the_agent() {
    // No socket and no agent to start: nothing is asked.
    let env = env_in(base().path(), None, None);
    type Case<'a> = (&'a [&'a str], fn(char) -> bool);
    let cases: [Case; 4] = [
        (&["generate", "40"], |c| c.is_ascii_graphic()),
        (&["generate", "40", "--no-symbols"], |c| c.is_ascii_alphanumeric()),
        (&["generate", "40", "--only-numbers"], |c| c.is_ascii_digit()),
        (&["generate", "40", "--nonconfusables"], |c| "34678abcdefhjkmnpqrtuwxy".contains(c)),
    ];
    for (args, ok) in cases {
        let (code, out, err) = run_in(&env, args);
        assert_eq!((code, err.as_str()), (0, ""), "{args:?}");
        let pw = out.strip_suffix('\n').unwrap();
        assert!(pw.chars().count() == 40 && pw.chars().all(ok), "{args:?}: {pw}");
    }
    let (code, out, _) = run_in(&env, &["generate", "4", "--diceware"]);
    assert_eq!((code, out.trim_end().split(' ').count()), (0, 4));
    let (code, out, err) = run_in(&env, &["generate", "0"]);
    assert_eq!((code, out.as_str(), err.as_str()), (1, "", "dybw: the length must be 1 to 1024\n"));
    for args in [
        &["generate", "8", "--diceware", "--no-symbols"][..],
        &["generate", "8", "--uri", "https://a"],
        &["generate", "8", "--folder", "f"],
        &["generate", "x"],
    ] {
        let (code, out, _) = run_in(&env, args);
        assert_eq!((code, out.as_str()), (1, ""), "{args:?}");
    }
}

#[test]
fn generate_and_save_sends_the_charset_and_never_a_password() {
    for (flag, charset) in [
        ("--no-symbols", Charset::NoSymbols),
        ("--only-numbers", Charset::Numbers),
        ("--nonconfusables", Charset::Nonconfusables),
        ("--diceware", Charset::Diceware),
    ] {
        let (_, op) = one(&["generate", "6", "n", flag], Reply::Done);
        assert!(matches!(op, Op::Generate { charset: c, length: 6, .. } if c == charset), "{flag}");
    }
}

#[test]
fn the_uri_field_is_no_column_of_a_text_list() {
    assert_eq!(cell(&item("1", "n", None), Field::Uri), None);
}

// ssh

fn ssh_keys(unlocked: &[(&str, bool)]) -> Reply {
    let keys = vec![dybw_proto::SshKey {
        name: s("git\nhub"),
        fingerprint: s("SHA256:abc"),
        kind: s("ssh-ed25519"),
        profile: s("work"),
    }];
    let profiles = unlocked.iter().map(|(n, u)| dybw_proto::SshProfile { name: s(n), unlocked: *u }).collect();
    Reply::SshKeys { keys, profiles, lists: 3 }
}

#[test]
fn ssh_list_prints_the_keys_and_names_the_locked_profiles() {
    let ((code, out, err), op) = one(&["ssh", "list"], ssh_keys(&[("work", true), ("home", false)]));
    assert_eq!(op, Op::SshList);
    assert_eq!((code, out.as_str()), (0, "git\\x0ahub\tSHA256:abc\tssh-ed25519\twork\n"));
    assert_eq!(err, "dybw: profile home is locked: its SSH keys are not offered\n");
    let ((code, _, err), _) = one(&["ssh", "list"], ssh_keys(&[]));
    assert!(code == 0 && err.contains("[ssh_agent] lists no profiles"), "{err}");
    let ((code, _, err), _) = one(&["ssh", "list"], Reply::Done);
    assert_eq!((code, err.contains("does not fit")), (1, true));
}

fn write_ssh_config(base: &Path) {
    let file = base.join(".config/dybw/config.toml");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, format!("{CONFIG}[ssh_agent]\nprofiles = [\"work\"]\n")).unwrap();
}

/// `env_in` with `SSH_AUTH_SOCK` set to `sock`.
fn env_with_sock(base: &Path, sock: Option<PathBuf>) -> Env {
    let mut env = env_in(base, None, None);
    let home = base.to_owned();
    env.var = Box::new(move |name| match name {
        "XDG_RUNTIME_DIR" | "HOME" => Some(home.clone().into()),
        "SSH_AUTH_SOCK" => sock.clone().map(Into::into),
        _ => None,
    });
    env
}

#[test]
fn doctor_reports_the_ssh_agent_when_profiles_are_configured() {
    let version = env!("CARGO_PKG_VERSION");
    let status = Act::Reply(Reply::Status { agent_version: s(version), profiles: vec![] });
    let cases = [
        (
            Act::Reply(ssh_keys(&[("work", true)])),
            true,
            "[ok] ssh agent: profiles work (unlocked); 1 keys offered; 3 key listings",
        ),
        (Act::Reply(Reply::Error { error: AgentError::Internal }), false, "[problem] ssh agent: answers with an error"),
        (Act::Reply(Reply::Done), false, "[problem] ssh agent: the reply does not fit"),
        (Act::Close, false, "[problem] ssh agent: the agent closed the connection"),
    ];
    for (act, healthy, want) in cases {
        let f = fake(vec![
            Act::Reply(match &status {
                Act::Reply(r) => r.clone(),
                _ => unreachable!(),
            }),
            act,
        ]);
        write_ssh_config(f.base.path());
        let sock = f.base.path().join("dybw/ssh-agent.sock");
        let (code, out) = doctor_with(&env_with_sock(f.base.path(), Some(sock)), None, true);
        assert_eq!((code == 0, out.contains(want)), (healthy, true), "{want}: {out}");
        assert!(out.contains("[ok] SSH_AUTH_SOCK: "), "{out}");
        assert_eq!(f.ops()[1], Op::SshList);
    }
    // No agent: said so, and the variable is pointed at the socket.
    let base = base();
    write_ssh_config(base.path());
    let (code, out) = doctor_with(&env_with_sock(base.path(), None), None, true);
    assert_eq!(code, 0, "{out}");
    for want in [
        "[ok] ssh agent socket: ",
        "ssh-agent.sock, made when the agent starts",
        "[ok] ssh agent: profiles work; the agent is not running",
        "[warning] SSH_AUTH_SOCK: is unset; set it to ",
    ] {
        assert!(out.contains(want), "{want:?} in {out}");
    }
    let (_, out) = doctor_with(&env_with_sock(base.path(), Some("/tmp/other".into())), None, true);
    assert!(out.contains("[warning] SSH_AUTH_SOCK: is /tmp/other; set it to "), "{out}");
}

#[test]
fn doctor_checks_the_ssh_socket_itself() {
    let base = base();
    write_config(base.path());
    let env = env_in(base.path(), None, None);
    let sock = base.path().join("dybw/ssh-agent.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    std::fs::set_permissions(&sock, PermissionsExt::from_mode(0o600)).unwrap();
    let (code, out) = doctor_with(&env, None, true);
    assert!(code == 0 && out.contains("ssh-agent.sock, mode 0600, listening"), "{out}");
    assert!(out.contains("[ok] ssh agent: [ssh_agent] lists no profiles"), "{out}");
    drop(listener);
    let (_, out) = doctor_with(&env, None, true);
    assert!(out.contains("mode 0600, not listening (the agent is not running)"), "{out}");
    let agent = held(base.path());
    let mut short = env_in(base.path(), None, None);
    short.start_wait = Duration::from_millis(100);
    let (code, out) = doctor_with(&short, None, true);
    assert!(out.contains("mode 0600, refuses connections though the agent is running (it may be busy)"), "{out}");
    assert!(code == 1 && out.contains("[problem] agent: the agent is running but takes no connection"), "{out}");
    drop(agent);
    std::fs::set_permissions(&sock, PermissionsExt::from_mode(0o644)).unwrap();
    let (code, out) = doctor_with(&env, None, true);
    assert!(code == 1 && out.contains("[problem] ssh agent socket: ") && out.contains("mode 0600"), "{out}");
}
