//! What this node serves: the config version it last applied and a hash of
//! its files, kept in the state directory. The config directory is written
//! only after a version applied, so it always holds that version — the last
//! one that worked here — and a restart compares the files against the hash
//! to see whether someone edited them while the node was stopped.

use std::io::ErrorKind;
use std::path::Path;

use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::FileSet;

const APPLIED_FILE: &str = "applied_config.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Applied {
    pub version: u64,
    pub hash: String,
}

/// SHA-256 over every path and content, in path order.
pub fn hash(files: &FileSet) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    for (path, text) in files {
        for part in [path.as_bytes(), text.as_bytes()] {
            ctx.update(&(part.len() as u64).to_be_bytes());
            ctx.update(part);
        }
    }
    hex::encode(ctx.finish().as_ref())
}

pub fn read(state_dir: &Path) -> Result<Option<Applied>> {
    let path = state_dir.join(APPLIED_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            serde_json::from_str(&text).map(Some).with_context(|| format!("{} is not readable", path.display()))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// The files of a version that needs new workers, for the master to read.
const REPLACE_FILE: &str = "replace_files.json";

/// Hand the master a version to start new workers with. It reads the file
/// itself, after the nudge on the link: the master takes no data over it.
pub fn save_for_master(state_dir: &Path, files: &FileSet) -> Result<()> {
    write_atomic(state_dir, REPLACE_FILE, &serde_json::to_string(files)?, 0o600)
}

/// The master: the version the control worker asked new workers for.
pub fn read_for_master(state_dir: &Path) -> Result<FileSet> {
    let path = state_dir.join(REPLACE_FILE);
    let text = std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not readable", path.display()))
}

pub fn save(state_dir: &Path, version: u64, files: &FileSet) -> Result<()> {
    let text = serde_json::to_string(&Applied { version, hash: hash(files) })?;
    write_atomic(state_dir, APPLIED_FILE, &text, 0o644)
}

/// Make `dir` hold exactly `files`: write what is new or changed (each file
/// replaced whole, via a temporary file), delete what the set no longer has.
/// A file holding a private key is written `0600`; directories Keel creates
/// are `0700`, since a version can carry keys.
pub fn write_config_dir(dir: &Path, files: &FileSet) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    // Checked when the version was pushed; a name that leaves `dir` must not
    // be written whatever route it took here.
    files.keys().try_for_each(|rel| keel_control::check_file_name(rel))?;
    let current = keel_control::read_file_set(dir)?;
    for (rel, text) in files {
        if current.get(rel) == Some(text) {
            continue;
        }
        let path = dir.join(rel);
        let parent = path.parent().unwrap_or(dir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
        let name = path.file_name().and_then(|n| n.to_str()).context("config file without a name")?;
        let mode = if text.contains("PRIVATE KEY-----") { 0o600 } else { 0o644 };
        write_atomic(parent, name, text, mode)?;
    }
    for rel in current.keys().filter(|rel| !files.contains_key(*rel)) {
        let path = dir.join(rel);
        std::fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?;
    }
    Ok(())
}

fn write_atomic(dir: &Path, name: &str, text: &str, mode: u32) -> Result<()> {
    use std::io::Write;
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    f.write_all(text.as_bytes()).with_context(|| format!("cannot write {}", tmp.display()))?;
    // OpenOptions::mode applies only when the file is created.
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, dir.join(name)).with_context(|| format!("cannot write {}", dir.join(name).display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_outside_the_directory_is_not_written() {
        let base = std::env::temp_dir().join(format!("keel-applied-escape-{}", std::process::id()));
        let dir = base.join("config");
        let abs = base.join("absolute.txt");
        for name in ["../escaped.txt", "a/../../escaped.txt", abs.to_str().unwrap(), ".hidden", "a//b", ""] {
            let files = FileSet::from([("keel.hcl".to_owned(), "v1".to_owned()), (name.to_owned(), "x".to_owned())]);
            assert!(write_config_dir(&dir, &files).is_err(), "{name:?}");
        }
        assert!(!base.join("escaped.txt").exists());
        assert!(!abs.exists());
        assert!(!dir.join("keel.hcl").exists(), "nothing of a refused set is written");
        let _ = std::fs::remove_dir_all(&base);
    }

    fn set(entries: &[(&str, &str)]) -> FileSet {
        entries.iter().map(|(p, t)| (p.to_string(), t.to_string())).collect()
    }

    #[test]
    fn the_hash_depends_on_paths_and_contents() {
        let a = set(&[("keel.hcl", "x"), ("pools/a.hcl", "y")]);
        assert_eq!(hash(&a), hash(&a.clone()));
        assert_ne!(hash(&a), hash(&set(&[("keel.hcl", "x"), ("pools/b.hcl", "y")])));
        assert_ne!(hash(&a), hash(&set(&[("keel.hcl", "xy"), ("pools/a.hcl", "")])));
    }

    #[test]
    fn the_config_directory_ends_up_holding_exactly_the_set() {
        let dir = std::env::temp_dir().join(format!("keel-applied-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        write_config_dir(&dir, &set(&[("keel.hcl", "v1"), ("pools/a.hcl", "a"), ("old.hcl", "gone soon")])).unwrap();
        let next = set(&[("keel.hcl", "v2"), ("pools/a.hcl", "a"), ("certs/b.crt", "pem")]);
        write_config_dir(&dir, &next).unwrap();
        assert_eq!(keel_control::read_file_set(&dir).unwrap(), next);

        let mode = |p: &str| std::fs::metadata(dir.join(p)).unwrap().permissions().mode() & 0o777;
        write_config_dir(&dir, &set(&[("keel.hcl", "v2"), ("certs/b.key", "-----BEGIN PRIVATE KEY-----\nx\n")]))
            .unwrap();
        assert_eq!(mode("certs/b.key"), 0o600, "a private key is private");
        assert_eq!(mode("keel.hcl"), 0o644);
        assert_eq!(mode("certs"), 0o700, "directories Keel creates hold keys");
        write_config_dir(&dir, &next).unwrap();

        save(&dir, 7, &next).unwrap();
        assert_eq!(read(&dir).unwrap(), Some(Applied { version: 7, hash: hash(&next) }));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
