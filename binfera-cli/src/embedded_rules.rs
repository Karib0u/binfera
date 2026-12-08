//! The capability rules built into the binary (see `build.rs`), parsed directly from memory.
//!
//! Parsing straight out of the embedded byte slice avoids unpacking ~1,000 individual `.yml`
//! files to disk, eliminates the directory-rename race with Windows Defender/Search Indexer,
//! avoids `MAX_PATH` issues on deep user profiles, and saves ~1,000 NTFS file opens per run.

static PACK: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rules.pack"));

/// Whether the binary embeds a non-empty rule pack.
pub fn is_available() -> bool {
    !PACK.is_empty()
}

/// Label recorded in `meta.analysis.rules` when rules come from the embedded pack.
pub fn label() -> &'static str {
    "embedded"
}

/// Decode the embedded pack into `(relative_path, yaml_bytes)` slices without allocating copies.
pub fn entries() -> Option<Vec<(&'static str, &'static [u8])>> {
    decode(PACK)
}

fn decode(pack: &[u8]) -> Option<Vec<(&str, &[u8])>> {
    if pack.is_empty() {
        return None;
    }
    // `[u32 length][bytes]` at `at`, advancing past it.
    fn chunk<'a>(pack: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
        let len = u32::from_le_bytes(pack.get(*at..*at + 4)?.try_into().ok()?) as usize;
        let data = pack.get(*at + 4..*at + 4 + len)?;
        *at += 4 + len;
        Some(data)
    }
    let mut at = 0;
    let mut out = Vec::new();
    while at < pack.len() {
        let name = std::str::from_utf8(chunk(pack, &mut at)?).ok()?;
        let data = chunk(pack, &mut at)?;
        // Match `collect_rule_file_paths`: only `.yml` rule files.
        if name.ends_with(".yml") {
            out.push((name, data));
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_packed_entries_in_memory() {
        let mut pack = Vec::new();
        for (name, data) in [
            ("b/second.yml", b"rule: second\n".as_slice()),
            ("a/first.yml", b"rule: first\n".as_slice()),
            ("skip/note.yaml", b"ignored\n".as_slice()),
        ] {
            pack.extend((name.len() as u32).to_le_bytes());
            pack.extend(name.as_bytes());
            pack.extend((data.len() as u32).to_le_bytes());
            pack.extend(data);
        }
        let parsed = decode(&pack).unwrap();
        assert_eq!(
            parsed,
            vec![
                ("b/second.yml", b"rule: second\n".as_slice()),
                ("a/first.yml", b"rule: first\n".as_slice()),
            ]
        );
        assert!(decode(b"").is_none());
    }
}
