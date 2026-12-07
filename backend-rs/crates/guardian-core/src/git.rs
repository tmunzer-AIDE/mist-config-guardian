//! Just enough of Git to push commits over smart HTTP without a `git` binary or a C library: object ids, trees,
//! commits, an undeltified pack, and the pkt-lines of `git-receive-pack`.
//!
//! A push needs no object the server already has, so the caller only has to know the ids of what it wrote before:
//! a tree is built from `path -> blob id` and only the objects that are new are packed.

use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

/// A SHA-1 object id.
pub type Oid = [u8; 20];

/// The id a ref has when it does not exist.
pub const ZERO: Oid = [0; 20];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Commit,
    Tree,
    Blob,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
        }
    }

    /// The type number a pack entry carries.
    fn pack_type(self) -> u8 {
        match self {
            Self::Commit => 1,
            Self::Tree => 2,
            Self::Blob => 3,
        }
    }
}

/// An object's id: the SHA-1 of its header and content.
pub fn object_id(kind: Kind, content: &[u8]) -> Oid {
    let mut hasher = Sha1::new();
    hasher.update(format!("{} {}\0", kind.name(), content.len()).as_bytes());
    hasher.update(content);
    hasher.finalize().into()
}

pub fn hex(oid: &Oid) -> String {
    hex::encode(oid)
}

pub fn parse_oid(text: &str) -> Option<Oid> {
    let bytes = hex::decode(text).ok()?;
    bytes.try_into().ok()
}

/// Objects to send, in the order they were added, each once.
#[derive(Default)]
pub struct Objects {
    seen: BTreeSet<Oid>,
    entries: Vec<(Kind, Vec<u8>)>,
}

impl Objects {
    /// Add an object and return its id.
    pub fn add(&mut self, kind: Kind, content: Vec<u8>) -> Oid {
        let oid = object_id(kind, &content);
        if self.seen.insert(oid) {
            self.entries.push((kind, content));
        }
        oid
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// A version 2 pack holding every object whole (no deltas), which any server accepts.
    pub fn pack(&self) -> Vec<u8> {
        let mut pack = Vec::new();
        pack.extend_from_slice(b"PACK");
        pack.extend_from_slice(&2u32.to_be_bytes());
        pack.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for (kind, content) in &self.entries {
            let mut size = content.len();
            let mut byte = (kind.pack_type() << 4) | (size & 0x0f) as u8;
            size >>= 4;
            while size > 0 {
                pack.push(byte | 0x80);
                byte = (size & 0x7f) as u8;
                size >>= 7;
            }
            pack.push(byte);
            let mut encoder =
                flate2::write::ZlibEncoder::new(&mut pack, flate2::Compression::default());
            encoder
                .write_all(content)
                .and_then(|()| encoder.finish().map(|_| ()))
                .expect("writing to memory does not fail");
        }
        let checksum: Oid = Sha1::digest(&pack).into();
        pack.extend_from_slice(&checksum);
        pack
    }
}

/// A directory being assembled: its files and its subdirectories by name.
#[derive(Default)]
struct Directory {
    files: BTreeMap<String, Oid>,
    directories: BTreeMap<String, Directory>,
}

impl Directory {
    fn insert(&mut self, path: &str, blob: Oid) {
        match path.split_once('/') {
            Some((first, rest)) => self
                .directories
                .entry(first.to_string())
                .or_default()
                .insert(rest, blob),
            None => {
                self.files.insert(path.to_string(), blob);
            }
        }
    }

    /// Write this directory's tree, its subdirectories' first, and return its id. Trees already in `known` are
    /// not written again.
    fn write(&self, objects: &mut Objects, known: &mut BTreeSet<Oid>) -> Oid {
        // Git orders a tree's entries by name, a directory's as if it ended with a slash.
        let mut entries: Vec<(Vec<u8>, &'static str, &str, Oid)> = Vec::new();
        for (name, blob) in &self.files {
            entries.push((name.as_bytes().to_vec(), "100644", name, *blob));
        }
        for (name, directory) in &self.directories {
            let oid = directory.write(objects, known);
            let mut key = name.as_bytes().to_vec();
            key.push(b'/');
            entries.push((key, "40000", name, oid));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut content = Vec::new();
        for (_, mode, name, oid) in entries {
            content.extend_from_slice(mode.as_bytes());
            content.push(b' ');
            content.extend_from_slice(name.as_bytes());
            content.push(0);
            content.extend_from_slice(&oid);
        }
        let oid = object_id(Kind::Tree, &content);
        if known.insert(oid) {
            objects.add(Kind::Tree, content);
        }
        oid
    }
}

/// The root tree of `path -> blob id`, adding to `objects` every tree not in `known` (which then holds them).
/// Paths use `/` and must not be empty, absolute, or contain `.`/`..`/empty segments.
pub fn write_tree<'a>(
    files: impl IntoIterator<Item = (&'a str, Oid)>,
    objects: &mut Objects,
    known: &mut BTreeSet<Oid>,
) -> Oid {
    let mut root = Directory::default();
    for (path, blob) in files {
        debug_assert!(valid_path(path), "{path}");
        root.insert(path, blob);
    }
    root.write(objects, known)
}

/// Whether a path is one a tree can hold.
pub fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && !segment.eq_ignore_ascii_case(".git")
                && !segment.contains('\0')
        })
}

/// Who a commit is by, and when.
pub struct Signature<'a> {
    pub name: &'a str,
    pub email: &'a str,
    /// Seconds since the epoch, written as UTC.
    pub when: i64,
}

impl Signature<'_> {
    fn line(&self) -> String {
        // Angle brackets and line breaks would end the field early.
        let clean = |text: &str| -> String {
            text.chars()
                .filter(|c| !matches!(c, '<' | '>' | '\n' | '\r' | '\0'))
                .collect::<String>()
                .trim()
                .to_string()
        };
        let name = clean(self.name);
        let name = if name.is_empty() { "unknown" } else { &name };
        format!("{name} <{}> {} +0000", clean(self.email), self.when)
    }
}

/// A commit's content.
pub fn commit(
    tree: &Oid,
    parent: Option<&Oid>,
    author: &Signature<'_>,
    committer: &Signature<'_>,
    message: &str,
) -> Vec<u8> {
    let mut text = format!("tree {}\n", hex(tree));
    if let Some(parent) = parent {
        text.push_str(&format!("parent {}\n", hex(parent)));
    }
    text.push_str(&format!("author {}\n", author.line()));
    text.push_str(&format!("committer {}\n\n", committer.line()));
    text.push_str(message.trim_end());
    text.push('\n');
    text.into_bytes()
}

fn pkt_line(payload: &[u8]) -> Vec<u8> {
    let mut line = format!("{:04x}", payload.len() + 4).into_bytes();
    line.extend_from_slice(payload);
    line
}

/// The pkt-lines of a stream: `None` for a flush packet.
fn pkt_lines(mut bytes: &[u8]) -> Result<Vec<Option<&[u8]>>, String> {
    let mut lines = Vec::new();
    while !bytes.is_empty() {
        let length = bytes
            .get(..4)
            .and_then(|l| std::str::from_utf8(l).ok())
            .and_then(|l| usize::from_str_radix(l, 16).ok())
            .ok_or("the server's answer is not in Git's packet format")?;
        if length == 0 {
            lines.push(None);
            bytes = &bytes[4..];
        } else {
            let line = bytes
                .get(4..length)
                .filter(|_| length >= 4)
                .ok_or("the server's answer is cut short")?;
            lines.push(Some(line));
            bytes = &bytes[length..];
        }
    }
    Ok(lines)
}

/// What `info/refs?service=git-receive-pack` advertises.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Advertisement {
    pub refs: BTreeMap<String, Oid>,
    pub capabilities: Vec<String>,
}

impl Advertisement {
    pub fn parse(body: &[u8]) -> Result<Self, String> {
        let mut found = Self::default();
        let mut first = true;
        for line in pkt_lines(body)?.into_iter().flatten() {
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            if line.starts_with(b"# service=") {
                continue;
            }
            let (reference, capabilities) = match line.iter().position(|b| *b == 0) {
                Some(at) => (&line[..at], Some(&line[at + 1..])),
                None => (line, None),
            };
            if first && let Some(capabilities) = capabilities {
                found.capabilities = String::from_utf8_lossy(capabilities)
                    .split(' ')
                    .filter(|c| !c.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            first = false;
            let text = std::str::from_utf8(reference)
                .map_err(|_| "the server advertised a ref that is not text")?;
            let (oid, name) = text
                .split_once(' ')
                .ok_or("the server advertised a malformed ref")?;
            // An empty repository advertises only its capabilities, on a placeholder.
            if name == "capabilities^{}" {
                continue;
            }
            let oid = parse_oid(oid).ok_or("the server advertised a malformed object id")?;
            found.refs.insert(name.to_string(), oid);
        }
        if found
            .capabilities
            .iter()
            .any(|c| c.starts_with("object-format=") && c != "object-format=sha1")
        {
            return Err("the repository does not use SHA-1 object ids".into());
        }
        Ok(found)
    }
}

/// The body of a `git-receive-pack` request that moves one ref from `old` to `new` and carries `pack`.
pub fn receive_pack_request(reference: &str, old: &Oid, new: &Oid, pack: &[u8]) -> Vec<u8> {
    let command = format!(
        "{} {} {reference}\0 report-status agent=mist-config-guardian\n",
        hex(old),
        hex(new)
    );
    let mut body = pkt_line(command.as_bytes());
    body.extend_from_slice(b"0000");
    body.extend_from_slice(pack);
    body
}

/// Whether the server unpacked the objects and moved the ref; otherwise what it said.
pub fn receive_pack_result(body: &[u8], reference: &str) -> Result<(), String> {
    let mut unpacked = false;
    let mut updated = false;
    for line in pkt_lines(body)?.into_iter().flatten() {
        let line = String::from_utf8_lossy(line);
        let line = line.trim_end();
        if line == "unpack ok" {
            unpacked = true;
        } else if let Some(problem) = line.strip_prefix("unpack ") {
            return Err(format!("the server could not unpack the push: {problem}"));
        } else if line == format!("ok {reference}") {
            updated = true;
        } else if let Some(rest) = line.strip_prefix("ng ") {
            let reason = rest.strip_prefix(reference).unwrap_or(rest).trim();
            return Err(format!("the server refused the push: {reason}"));
        }
    }
    if unpacked && updated {
        Ok(())
    } else {
        Err("the server did not confirm the push".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_ids_are_gits() {
        // `git hash-object -t blob --stdin <<< "hello"` and the well-known empty tree.
        assert_eq!(
            hex(&object_id(Kind::Blob, b"hello\n")),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
        assert_eq!(
            hex(&object_id(Kind::Tree, b"")),
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        );
    }

    #[test]
    fn trees_sort_directories_as_if_they_ended_with_a_slash() {
        let blob = object_id(Kind::Blob, b"x");
        let mut objects = Objects::default();
        let mut known = BTreeSet::new();
        // `a.b` sorts before the directory `a` (`a/`), which sorts before `a0`.
        write_tree(
            [("a/x", blob), ("a.b", blob), ("a0", blob)],
            &mut objects,
            &mut known,
        );
        let (_, root) = objects.entries.last().unwrap();
        let names: Vec<String> = root
            .split(|b| *b == 0)
            .filter_map(|chunk| {
                let text = String::from_utf8_lossy(chunk);
                text.rsplit_once(' ').map(|(_, name)| name.to_string())
            })
            .collect();
        assert_eq!(names, ["a.b", "a", "a0"]);
    }

    #[test]
    fn known_trees_are_not_packed_again() {
        let blob = object_id(Kind::Blob, b"x");
        let other = object_id(Kind::Blob, b"y");
        let mut known = BTreeSet::new();
        let mut first = Objects::default();
        write_tree(
            [("org/wlans/a.json", blob), ("sites/hq/b.json", blob)],
            &mut first,
            &mut known,
        );
        assert_eq!(first.len(), 5, "root, org, org/wlans, sites, sites/hq");
        let mut second = Objects::default();
        write_tree(
            [("org/wlans/a.json", blob), ("sites/hq/b.json", other)],
            &mut second,
            &mut known,
        );
        assert_eq!(second.len(), 3, "root, sites, sites/hq; org is unchanged");
    }

    #[test]
    fn paths_that_could_leave_the_tree_are_refused() {
        for bad in ["", "/a", "a//b", "a/../b", "./a", "a/.git/config", "a/"] {
            assert!(!valid_path(bad), "{bad}");
        }
        assert!(valid_path("org/wlans/Corp.6f3a.json"));
    }

    #[test]
    fn a_commit_names_its_tree_parent_and_people() {
        let tree = object_id(Kind::Tree, b"");
        let who = Signature {
            name: "Ada <admin>\n",
            email: "ada@example.net",
            when: 1_700_000_000,
        };
        let text = String::from_utf8(commit(&tree, Some(&ZERO), &who, &who, "Change\n\n")).unwrap();
        assert_eq!(
            text,
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             parent 0000000000000000000000000000000000000000\n\
             author Ada admin <ada@example.net> 1700000000 +0000\n\
             committer Ada admin <ada@example.net> 1700000000 +0000\n\nChange\n"
        );
    }

    #[test]
    fn an_advertisement_lists_refs_and_capabilities() {
        let sha = "ce013625030ba8dba906f756967f9e9ca394464a";
        let mut body = pkt_line(b"# service=git-receive-pack\n");
        body.extend_from_slice(b"0000");
        body.extend(pkt_line(
            format!("{sha} refs/heads/main\0report-status delete-refs object-format=sha1\n")
                .as_bytes(),
        ));
        body.extend(pkt_line(format!("{sha} refs/heads/other\n").as_bytes()));
        body.extend_from_slice(b"0000");
        let found = Advertisement::parse(&body).unwrap();
        assert_eq!(found.refs.len(), 2);
        assert_eq!(hex(&found.refs["refs/heads/main"]), sha);
        assert!(found.capabilities.contains(&"report-status".to_string()));

        let mut empty = pkt_line(b"# service=git-receive-pack\n");
        empty.extend_from_slice(b"0000");
        empty.extend(pkt_line(
            format!("{} capabilities^{{}}\0report-status\n", hex(&ZERO)).as_bytes(),
        ));
        empty.extend_from_slice(b"0000");
        assert!(Advertisement::parse(&empty).unwrap().refs.is_empty());

        let mut sha256 =
            pkt_line(format!("{sha} refs/heads/main\0object-format=sha256\n").as_bytes());
        sha256.extend_from_slice(b"0000");
        assert!(Advertisement::parse(&sha256).is_err());
        assert!(Advertisement::parse(b"<html>Sign in</html>").is_err());
    }

    #[test]
    fn a_push_result_is_ok_only_when_unpacked_and_updated() {
        let reference = "refs/heads/main";
        let answer = |lines: &[&str]| {
            let mut body: Vec<u8> = lines.iter().flat_map(|l| pkt_line(l.as_bytes())).collect();
            body.extend_from_slice(b"0000");
            body
        };
        assert_eq!(
            receive_pack_result(&answer(&["unpack ok\n", "ok refs/heads/main\n"]), reference),
            Ok(())
        );
        assert_eq!(
            receive_pack_result(
                &answer(&[
                    "unpack ok\n",
                    "ng refs/heads/main protected branch hook declined\n"
                ]),
                reference
            ),
            Err("the server refused the push: protected branch hook declined".into())
        );
        assert!(
            receive_pack_result(&answer(&["unpack index-pack abnormal exit\n"]), reference)
                .unwrap_err()
                .contains("could not unpack")
        );
        assert!(receive_pack_result(&answer(&["unpack ok\n"]), reference).is_err());
    }
}
