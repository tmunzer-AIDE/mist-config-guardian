//! `guardian_core::git` against the real `git`: the objects and pack it writes pass `git fsck`, and a push through
//! `git receive-pack` (what a Git server runs for smart HTTP) moves the branch. Skipped where `git` is missing.

use guardian_core::git::{
    Advertisement, Kind, Objects, Signature, ZERO, commit, hex, receive_pack_request,
    receive_pack_result, write_tree,
};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn git(dir: &Path, arguments: &[&str], input: Option<&[u8]>) -> Option<(bool, Vec<u8>)> {
    let mut child = Command::new("git")
        .args(arguments)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    if let Some(input) = input {
        child.stdin.take().unwrap().write_all(input).unwrap();
    } else {
        drop(child.stdin.take());
    }
    let output = child.wait_with_output().ok()?;
    Some((output.status.success(), output.stdout))
}

fn bare(name: &str) -> Option<std::path::PathBuf> {
    let dir = std::env::temp_dir().join(format!("guardian-git-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let Some((true, _)) = git(
        &dir,
        &["init", "--bare", "--quiet", "--initial-branch=main", "."],
        None,
    ) else {
        eprintln!("git is not available; skipping");
        return None;
    };
    Some(dir)
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

#[test]
fn two_pushes_through_git_receive_pack_build_a_history_git_accepts() {
    let Some(repo) = bare("push") else { return };
    let reference = "refs/heads/main";
    let who = Signature {
        name: "Ada Lovelace",
        email: "ada@example.net",
        when: 1_765_000_000,
    };

    // An empty repository advertises no ref.
    let (ok, advertised) = git(
        &repo,
        &["receive-pack", "--stateless-rpc", "--advertise-refs", "."],
        None,
    )
    .unwrap();
    assert!(ok);
    let advertisement = Advertisement::parse(&advertised).unwrap();
    assert!(advertisement.refs.is_empty());
    assert!(
        advertisement
            .capabilities
            .iter()
            .any(|c| c == "report-status")
    );

    // First push: three files in two directories.
    let mut known = BTreeSet::new();
    let mut objects = Objects::default();
    let corp = objects.add(Kind::Blob, b"{\n  \"ssid\": \"Corp\"\n}\n".to_vec());
    let guest = objects.add(Kind::Blob, b"{\n  \"ssid\": \"Guest\"\n}\n".to_vec());
    let site = objects.add(Kind::Blob, vec![b'x'; 70_000]);
    let mut files = vec![
        ("org/wlans/Corp.json".to_string(), corp),
        ("org/wlans/Guest.json".to_string(), guest),
        ("sites/HQ Paris/setting.json".to_string(), site),
    ];
    let tree = write_tree(
        files.iter().map(|(p, o)| (p.as_str(), *o)),
        &mut objects,
        &mut known,
    );
    let first = objects.add(
        Kind::Commit,
        commit(&tree, None, &who, &who, "Full mirror of Lab"),
    );
    let body = receive_pack_request(reference, &ZERO, &first, &objects.pack());
    let (ok, answer) = git(
        &repo,
        &["receive-pack", "--stateless-rpc", "."],
        Some(&body),
    )
    .unwrap();
    assert!(ok);
    assert_eq!(receive_pack_result(&answer, reference), Ok(()));

    // Second push: one file changed, one removed, one added; only the new objects travel.
    let mut objects = Objects::default();
    let changed = objects.add(
        Kind::Blob,
        b"{\n  \"ssid\": \"Corp\",\n  \"enabled\": false\n}\n".to_vec(),
    );
    files[0].1 = changed;
    files.remove(1);
    let iot = objects.add(Kind::Blob, b"{}\n".to_vec());
    files.push(("org/wlans/IoT.json".to_string(), iot));
    let tree = write_tree(
        files.iter().map(|(p, o)| (p.as_str(), *o)),
        &mut objects,
        &mut known,
    );
    let second = objects.add(
        Kind::Commit,
        commit(
            &tree,
            Some(&first),
            &who,
            &who,
            "wlans/Corp changed\n\nBy ada@example.net",
        ),
    );
    assert_eq!(
        objects.len(),
        6,
        "two blobs, the root, org and org/wlans trees, the commit"
    );
    let (_, advertised) = git(
        &repo,
        &["receive-pack", "--stateless-rpc", "--advertise-refs", "."],
        None,
    )
    .unwrap();
    let advertisement = Advertisement::parse(&advertised).unwrap();
    assert_eq!(advertisement.refs[reference], first);
    let body = receive_pack_request(reference, &first, &second, &objects.pack());
    let (_, answer) = git(
        &repo,
        &["receive-pack", "--stateless-rpc", "."],
        Some(&body),
    )
    .unwrap();
    assert_eq!(receive_pack_result(&answer, reference), Ok(()));

    // Git agrees with every object and with the history.
    let (ok, _) = git(&repo, &["fsck", "--strict", "--full"], None).unwrap();
    assert!(ok, "git fsck");
    let (_, head) = git(&repo, &["rev-parse", reference], None).unwrap();
    assert_eq!(text(head).trim(), hex(&second));
    let (_, listing) = git(&repo, &["ls-tree", "-r", "--name-only", reference], None).unwrap();
    assert_eq!(
        text(listing).lines().collect::<Vec<_>>(),
        [
            "org/wlans/Corp.json",
            "org/wlans/IoT.json",
            "sites/HQ Paris/setting.json"
        ]
    );
    let (_, log) = git(&repo, &["log", "--format=%an|%ae|%s|%at", reference], None).unwrap();
    assert_eq!(
        text(log).lines().collect::<Vec<_>>(),
        [
            "Ada Lovelace|ada@example.net|wlans/Corp changed|1765000000",
            "Ada Lovelace|ada@example.net|Full mirror of Lab|1765000000",
        ]
    );
    let (_, shown) = git(
        &repo,
        &["show", &format!("{reference}:org/wlans/Corp.json")],
        None,
    )
    .unwrap();
    assert!(text(shown).contains("\"enabled\": false"));

    // A push from a stale old id is refused, and the refusal is reported.
    let body = receive_pack_request(reference, &first, &first, &Objects::default().pack());
    let (_, answer) = git(
        &repo,
        &["receive-pack", "--stateless-rpc", "."],
        Some(&body),
    )
    .unwrap();
    assert!(receive_pack_result(&answer, reference).is_err());
    let _ = std::fs::remove_dir_all(&repo);
}
