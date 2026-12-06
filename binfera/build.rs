//! Stamps the source commit and compresses the COM databases for embedding.
//! The databases are about 2 MB of text, which counts against
//! the size limit on the browser's WebAssembly module (see web/scripts/build-wasm.sh).
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg("..")
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn source_commit() -> Option<String> {
    let git_entry = Path::new("../.git");
    // Source archives can be unpacked inside an unrelated checkout.
    if !git_entry.exists() {
        return None;
    }
    if git_entry.is_file() {
        println!("cargo:rerun-if-changed={}", git_entry.display());
    }

    // Git resolves paths for ordinary checkouts and linked worktrees. Track the
    // branch ref even when packed, since advancing it can create a loose ref.
    let mut paths = vec!["HEAD", "packed-refs", "reftable/tables.list"];
    let branch = git(&["symbolic-ref", "--quiet", "HEAD"]);
    if let Some(branch) = &branch {
        paths.push(branch);
    }
    let mut args = vec!["rev-parse", "--path-format=absolute"];
    for path in &paths {
        args.extend(["--git-path", path]);
    }
    if let Some(resolved) = git(&args) {
        for (name, path) in paths.into_iter().zip(resolved.lines()) {
            if Path::new(path).is_file() || Some(name) == branch.as_deref() {
                println!("cargo:rerun-if-changed={path}");
            }
        }
    }
    git(&["rev-parse", "--verify", "HEAD"])
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let commit = source_commit().unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=BINFERA_BUILD_COMMIT={commit}");
    let out = env::var("OUT_DIR")?;
    for name in ["com_classes.json", "com_interfaces.json"] {
        let source = format!("data/{name}");
        println!("cargo:rerun-if-changed={source}");
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(&fs::read(&source)?)?;
        fs::write(Path::new(&out).join(format!("{name}.z")), encoder.finish()?)?;
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("emscripten") {
        for (sig, pack) in [
            ("1_flare_msvc_rtf_32_64.sig", "1_flare_msvc_rtf_32_64.flrt"),
            (
                "2_flare_msvc_atlmfc_32_64.sig",
                "2_flare_msvc_atlmfc_32_64.flrt",
            ),
            ("3_flare_common_libs.sig", "3_flare_common_libs.flrt"),
        ] {
            let source = format!("sigs/{sig}");
            println!("cargo:rerun-if-changed={source}");
            let raw = fs::read(&source)?;
            let packed = compile_flirt_pack(&raw)?;
            fs::write(Path::new(&out).join(pack), packed)?;
        }
    }
    println!("cargo:rerun-if-changed=build.rs");
    Ok(())
}

fn write_varuint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn write_varint_i64(out: &mut Vec<u8>, value: i64) {
    let zigzag = ((value << 1) ^ (value >> 63)) as u64;
    write_varuint(out, zigzag);
}

/// Build a zero-copy `CXFLRT02` index over a bundled `.sig` database so native
/// startup loads it in microseconds and queries search only per-shape bucket slices.
fn compile_flirt_pack(sig_bytes: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use lancelot_flirt::{SigElement, Symbol};
    use std::collections::{BTreeMap, HashMap};

    let signatures = lancelot_flirt::sig::parse(sig_bytes).map_err(|e| e.to_string())?;
    let mut buckets_by_shape = BTreeMap::<(u8, u8), BTreeMap<u64, (Vec<u32>, bool)>>::new();
    let mut string_pool = Vec::<u8>::new();
    let mut string_map = HashMap::<String, u32>::new();
    let mut sig_offsets = Vec::<u32>::with_capacity(signatures.len() + 1);
    let mut sig_blob = Vec::<u8>::new();

    for (index, sig) in signatures.iter().enumerate() {
        let sig_idx = u32::try_from(index)?;
        let head = &sig.byte_sig.0;
        let head_len_u8 = u8::try_from(head.len())?;
        let prefix_len = head.len().min(8);
        let mut pmask = 0u8;
        let mut pvalue = 0u64;
        for (i, el) in head.iter().take(prefix_len).enumerate() {
            if let SigElement::Byte(b) = el {
                pmask |= 1 << i;
                pvalue |= u64::from(*b) << (i * 8);
            }
        }
        let has_local = sig
            .names
            .iter()
            .any(|s| matches!(s, Symbol::Local(n) if n.offset != 0));
        let entry = buckets_by_shape
            .entry((prefix_len as u8, pmask))
            .or_default()
            .entry(pvalue)
            .or_insert_with(|| (Vec::new(), false));
        entry.0.push(sig_idx);
        entry.1 |= has_local;

        // Parse tail bytes `(XXXX: YY)` from `render_pat()` (lancelot's `tail_bytes` field is private).
        let rendered = sig.render_pat();
        let tail_bytes = parse_tail_bytes_from_rendered_pat(&rendered)?;

        sig_offsets.push(u32::try_from(sig_blob.len())?);
        sig_blob.extend_from_slice(&sig.byte_sig_size.to_le_bytes());
        sig_blob.push(sig.size_of_bytes_crc16);
        if sig.size_of_bytes_crc16 > 0 {
            sig_blob.extend_from_slice(&sig.crc16.to_le_bytes());
        }
        sig_blob.push(head_len_u8);
        let mask_bytes = head.len().div_ceil(8);
        let mask_start = sig_blob.len();
        sig_blob.resize(mask_start + mask_bytes, 0);
        for (i, el) in head.iter().enumerate() {
            if let SigElement::Byte(b) = el {
                sig_blob[mask_start + i / 8] |= 1 << (i % 8);
                sig_blob.push(*b);
            }
        }
        sig_blob.push(u8::try_from(tail_bytes.len())?);
        for (off, val) in tail_bytes {
            write_varuint(&mut sig_blob, u64::from(off));
            sig_blob.push(val);
        }
        write_varuint(&mut sig_blob, u64::try_from(sig.names.len())?);
        for sym in &sig.names {
            let (kind, name) = match sym {
                Symbol::Public(n) => (0u8, n),
                Symbol::Local(n) => (1u8, n),
                Symbol::Reference(n) => (2u8, n),
            };
            if name.name.as_bytes().contains(&0) {
                return Err(format!("FLIRT symbol name contains NUL byte: {:?}", name.name).into());
            }
            let str_off = match string_map.get(&name.name) {
                Some(&off) => off,
                None => {
                    let off = u32::try_from(string_pool.len())?;
                    string_pool.extend_from_slice(name.name.as_bytes());
                    string_pool.push(0);
                    string_map.insert(name.name.clone(), off);
                    off
                }
            };
            let has_offset = name.offset != 0;
            sig_blob.push(kind | (u8::from(has_offset) << 2));
            if has_offset {
                write_varint_i64(&mut sig_blob, name.offset);
            }
            write_varuint(&mut sig_blob, u64::from(str_off));
        }
    }
    sig_offsets.push(u32::try_from(sig_blob.len())?);

    let mut shape_rows = Vec::<u8>::with_capacity(buckets_by_shape.len() * 12);
    let mut bucket_rows = Vec::<u8>::new();
    let mut entries = Vec::<u32>::new();
    let mut total_buckets = 0u32;
    for ((length, mask), shape_buckets) in buckets_by_shape {
        let bucket_start = total_buckets;
        let mut shape_has_local = false;
        for (value, (mut idxs, has_local)) in shape_buckets {
            idxs.sort_unstable();
            idxs.dedup();
            let count = u32::try_from(idxs.len())?;
            if count >= (1 << 31) {
                return Err("FLIRT bucket exceeds 2^31 entries".into());
            }
            let start_or_sig = if count == 1 {
                idxs[0]
            } else {
                let start = u32::try_from(entries.len())?;
                entries.extend_from_slice(&idxs);
                start
            };
            let count_and_local = count | (u32::from(has_local) << 31);
            bucket_rows.extend_from_slice(&value.to_le_bytes());
            bucket_rows.extend_from_slice(&start_or_sig.to_le_bytes());
            bucket_rows.extend_from_slice(&count_and_local.to_le_bytes());
            total_buckets = total_buckets
                .checked_add(1)
                .ok_or("FLIRT bucket count overflow")?;
            shape_has_local |= has_local;
        }
        let bucket_end = total_buckets;
        shape_rows.push(length);
        shape_rows.push(mask);
        shape_rows.push(u8::from(shape_has_local));
        shape_rows.push(0);
        shape_rows.extend_from_slice(&bucket_start.to_le_bytes());
        shape_rows.extend_from_slice(&bucket_end.to_le_bytes());
    }

    let header_len = 40usize;
    let shapes_count = shape_rows.len() / 12;
    let buckets_off = header_len + shape_rows.len();
    let entries_off = buckets_off + bucket_rows.len();
    let sig_offsets_off = entries_off + entries.len() * 4;
    let sig_blob_off = sig_offsets_off + sig_offsets.len() * 4;
    let strings_off = sig_blob_off + sig_blob.len();

    let mut out = Vec::with_capacity(strings_off + string_pool.len());
    out.extend_from_slice(b"CXFLRT02");
    out.extend_from_slice(&u32::try_from(shapes_count)?.to_le_bytes());
    out.extend_from_slice(&total_buckets.to_le_bytes());
    out.extend_from_slice(&u32::try_from(entries.len())?.to_le_bytes());
    out.extend_from_slice(&u32::try_from(signatures.len())?.to_le_bytes());
    out.extend_from_slice(&u32::try_from(buckets_off)?.to_le_bytes());
    out.extend_from_slice(&u32::try_from(entries_off)?.to_le_bytes());
    out.extend_from_slice(&u32::try_from(sig_offsets_off)?.to_le_bytes());
    out.extend_from_slice(&u32::try_from(strings_off)?.to_le_bytes());
    out.extend_from_slice(&shape_rows);
    out.extend_from_slice(&bucket_rows);
    for idx in entries {
        out.extend_from_slice(&idx.to_le_bytes());
    }
    for off in sig_offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&sig_blob);
    out.extend_from_slice(&string_pool);
    Ok(out)
}

fn parse_tail_bytes_from_rendered_pat(
    rendered: &str,
) -> Result<Vec<(u32, u8)>, Box<dyn std::error::Error>> {
    // `FlirtSignature::render_pat` appends ` ({:04X}: {:02X})` for each tail byte after names.
    // `.sig` files never emit a PAT footer.
    let mut tail = Vec::new();
    let mut rest = rendered;
    while let Some(pos) = rest.rfind(" (") {
        let candidate = &rest[pos + 2..];
        let Some(inner) = candidate.strip_suffix(')') else {
            break;
        };
        let Some((off_hex, val_hex)) = inner.split_once(": ") else {
            break;
        };
        let (Ok(off), Ok(val)) = (
            u32::from_str_radix(off_hex, 16),
            u8::from_str_radix(val_hex, 16),
        ) else {
            break;
        };
        tail.push((off, val));
        rest = &rest[..pos];
    }
    tail.reverse();
    Ok(tail)
}
