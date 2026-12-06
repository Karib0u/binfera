#![cfg(feature = "decompiler")]

use binfera::api_hash::Database;
use binfera::decompiler::{decompile_all, BatchEvent, BatchOptions};

const IMAGE: &[u8] = include_bytes!("fixtures/api_hash/ror13.exe");
const ENTRY: u64 = 0x140001000;
const SLOT: u64 = 0x140003000;

fn with_pack() -> anyhow::Result<BatchOptions> {
    Ok(BatchOptions {
        api_hash_pack: Some(Database::from_bytes(
            include_bytes!("../data/api-hash.pack").to_vec(),
        )?),
        ..Default::default()
    })
}

#[test]
fn shared_resolver_types_slots_and_annotates_code_and_referenced_table() -> anyhow::Result<()> {
    let (mut session, _) = with_pack()?.open(IMAGE)?;
    let f = session.decompile_function(ENTRY)?;
    assert_eq!(
        f.resolved_api_hashes.len(),
        6,
        "{:?}",
        f.resolved_api_hashes
    );
    assert_eq!(
        session.resolved_imports().get(&SLOT).map(String::as_str),
        Some("VirtualAlloc")
    );
    assert!(
        f.text.contains("VirtualAlloc(") && f.text.contains("0x2000"),
        "{}",
        f.text
    );
    assert!(
        f.text.contains("/* kernel32.dll!VirtualAlloc (ror13/exact"),
        "{}",
        f.text
    );
    assert!(f.text.contains("also kernelbase.dll"), "{}", f.text);
    assert!(f.resolved_api_hashes.iter().any(|hit| {
        hit.name == "VirtualAlloc"
            && hit.indirect_call_target == Some(SLOT)
            && hit.indirect_call_site.is_some()
            && hit.site_rva == hit.address - 0x140000000
    }));
    assert_eq!(
        f.resolved_api_hashes
            .iter()
            .filter(|hit| hit.reference_address.is_some())
            .count(),
        3
    );
    assert_eq!(f.text.split('\n').count(), f.line_addresses.len());
    let mut start = false;
    let mut record = false;
    decompile_all(IMAGE, &with_pack()?, |event| {
        match event {
            BatchEvent::Start {
                resolved_api_hashes,
                ..
            } => start = resolved_api_hashes == f.resolved_api_hashes,
            BatchEvent::Function(result) if result.address == ENTRY => {
                record = result.resolved_api_hashes == f.resolved_api_hashes;
            }
            _ => {}
        }
        Ok(())
    })?;
    assert!(start && record);
    Ok(())
}

#[test]
fn isolated_hashes_never_name_a_slot() -> anyhow::Result<()> {
    let mut image = IMAGE.to_vec();
    for (before, after) in [(0x7946c61b_u32, 0x0102_0304_u32), (0x7c0dfcaa, 0x0102_0305)] {
        let pattern = before.to_le_bytes();
        let mut start = 0;
        while let Some(at) = image[start..].windows(4).position(|bytes| bytes == pattern) {
            start += at;
            image[start..start + 4].copy_from_slice(&after.to_le_bytes());
            start += 4;
        }
    }
    let (mut session, _) = with_pack()?.open(&image)?;
    assert!(session.resolved_api_hashes().is_empty());
    assert!(session.resolved_imports().is_empty());
    assert!(!session
        .decompile_function(ENTRY)?
        .text
        .contains("kernel32.dll!"));
    Ok(())
}

#[test]
fn absent_pack_leaves_decompilation_unannotated() -> anyhow::Result<()> {
    let (mut session, _) = BatchOptions::default().open(IMAGE)?;
    let f = session.decompile_function(ENTRY)?;
    assert!(f.resolved_api_hashes.is_empty());
    assert!(session.resolved_api_hashes().is_empty());
    assert!(session.resolved_imports().is_empty());
    assert!(!f.text.contains("VirtualAlloc"));
    assert!(serde_json::to_value(f)?
        .get("resolved_api_hashes")
        .is_none());
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn worker_snapshot_carries_the_gated_result_without_the_pack() -> anyhow::Result<()> {
    use binfera::decompiler::{decompile_all_cached, prepare_decompile_all};
    let temp = tempfile::tempdir()?;
    let snapshot = temp.path().join("recovery");
    assert!(prepare_decompile_all(IMAGE, &with_pack()?, &snapshot)?);
    let mut typed = false;
    decompile_all_cached(IMAGE, &BatchOptions::default(), &snapshot, |event| {
        if let BatchEvent::Function(result) = event {
            if result.address == ENTRY {
                assert_eq!(result.resolved_api_hashes.len(), 6);
                typed = result
                    .text
                    .as_deref()
                    .is_some_and(|text| text.contains("VirtualAlloc("));
            }
        }
        Ok(())
    })?;
    assert!(typed);
    Ok(())
}

#[test]
fn validated_bytes_constructor_matches_and_rejects_corrupt_header() -> anyhow::Result<()> {
    let raw = include_bytes!("../data/api-hash.pack").to_vec();
    let db = Database::from_validated_bytes(raw)?;
    let filter_bytes = db.build_core_filter_bytes()?;
    let db_cached =
        Database::from_validated_bytes(include_bytes!("../data/api-hash.pack").to_vec())?;
    db_cached.load_core_filter_bytes(&filter_bytes);
    let opts = BatchOptions {
        api_hash_pack: Some(db_cached),
        ..Default::default()
    };
    let (mut session, _) = opts.open(IMAGE)?;
    let f = session.decompile_function(ENTRY)?;
    assert_eq!(f.resolved_api_hashes.len(), 6);
    assert!(Database::from_validated_bytes(b"not-a-pack".to_vec()).is_err());
    Ok(())
}
