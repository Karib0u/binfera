//! Zero-copy reader for build-time pre-compiled `CXFLRT01` FLIRT packs.
//!
//! Built from the bundled `.sig` files in `build.rs` so native startups skip
//! re-parsing IDA `.sig` trees and building prefix hash maps.
use lancelot_flirt::{Name, SigElement, Symbol};

const MAGIC: &[u8; 8] = b"CXFLRT01";
const HEADER_LEN: usize = 40;
const BUCKET_STRIDE: usize = 20;

/// Minimal signature view needed by `flirt.rs`'s matcher and tie-breaker.
#[derive(Clone)]
pub(super) struct MatchedSignature {
    pub(super) byte_sig: Vec<SigElement>,
    pub(super) names: Vec<Symbol>,
}

impl MatchedSignature {
    #[cfg(test)]
    pub(super) fn get_name(&self) -> Option<&str> {
        self.names.iter().find_map(|symbol| match symbol {
            Symbol::Public(name) if name.offset == 0 => Some(name.name.as_str()),
            _ => None,
        })
    }
}

pub(super) struct FlirtPack {
    data: &'static [u8],
    shapes_count: usize,
    buckets_count: usize,
    entries_count: usize,
    sigs_count: usize,
    buckets_off: usize,
    entries_off: usize,
    sig_offsets_off: usize,
    sig_blob_off: usize,
    strings_off: usize,
}

fn read_u16(data: &[u8], at: usize) -> Option<u16> {
    let arr: [u8; 2] = data.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    let arr: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_i32(data: &[u8], at: usize) -> Option<i32> {
    let arr: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_le_bytes(arr))
}

fn read_u64(data: &[u8], at: usize) -> Option<u64> {
    let arr: [u8; 8] = data.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

/// IDA FLIRT CRC16 (CCITT polynomial 0x8408, byte-swapped), matching `lancelot_flirt`.
fn flirt_crc16(buf: &[u8]) -> u16 {
    const POLY: u32 = 0x8408;
    if buf.is_empty() {
        return 0;
    }
    let mut crc: u32 = 0xFFFF;
    for &byte in buf {
        let mut b = u32::from(byte);
        for _ in 0..8 {
            if ((crc ^ b) & 1) != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
            b >>= 1;
        }
    }
    crc = !crc;
    let h1 = (crc & 0xFF) as u16;
    let h2 = ((crc >> 8) & 0xFF) as u16;
    (h1 << 8) | h2
}

fn masked_prefix_value(bytes: &[u8], mask: u8) -> u64 {
    bytes
        .iter()
        .enumerate()
        .filter(|(index, _)| mask & (1 << index) != 0)
        .fold(0u64, |value, (index, byte)| {
            value | (u64::from(*byte) << (index * 8))
        })
}

impl FlirtPack {
    pub(super) fn open(data: &'static [u8]) -> Option<Self> {
        if data.get(..8) != Some(&MAGIC[..]) || data.len() < HEADER_LEN {
            return None;
        }
        let shapes_count = read_u32(data, 8)? as usize;
        let buckets_count = read_u32(data, 12)? as usize;
        let entries_count = read_u32(data, 16)? as usize;
        let sigs_count = read_u32(data, 20)? as usize;
        let buckets_off = read_u32(data, 24)? as usize;
        let entries_off = read_u32(data, 28)? as usize;
        let sig_offsets_off = read_u32(data, 32)? as usize;
        let strings_off = read_u32(data, 36)? as usize;

        if buckets_off != HEADER_LEN.checked_add(shapes_count.checked_mul(2)?)?
            || entries_off != buckets_off.checked_add(buckets_count.checked_mul(BUCKET_STRIDE)?)?
            || sig_offsets_off != entries_off.checked_add(entries_count.checked_mul(4)?)?
        {
            return None;
        }
        let sig_blob_off =
            sig_offsets_off.checked_add(sigs_count.checked_add(1)?.checked_mul(4)?)?;
        if sig_blob_off > strings_off || strings_off > data.len() {
            return None;
        }
        Some(Self {
            data,
            shapes_count,
            buckets_count,
            entries_count,
            sigs_count,
            buckets_off,
            entries_off,
            sig_offsets_off,
            sig_blob_off,
            strings_off,
        })
    }

    fn shape(&self, i: usize) -> (u8, u8) {
        let at = HEADER_LEN + i * 2;
        (self.data[at], self.data[at + 1])
    }

    fn bucket_key(&self, i: usize) -> (u8, u8, u64) {
        let at = self.buckets_off + i * BUCKET_STRIDE;
        let length = self.data[at];
        let mask = self.data[at + 1];
        let value = read_u64(self.data, at + 4).unwrap_or(0);
        (length, mask, value)
    }

    fn find_bucket(&self, key: (u8, u8, u64)) -> Option<(u32, u32, bool)> {
        let (mut lo, mut hi) = (0usize, self.buckets_count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.bucket_key(mid).cmp(&key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let at = self.buckets_off + mid * BUCKET_STRIDE;
                    let has_local = self.data[at + 2] != 0;
                    let start = read_u32(self.data, at + 12)?;
                    let len = read_u32(self.data, at + 16)?;
                    return Some((start, len, has_local));
                }
            }
        }
        None
    }

    pub(super) fn has_local_candidate(&self, bytes: &[u8]) -> bool {
        for i in 0..self.shapes_count {
            let (length, mask) = self.shape(i);
            let Some(prefix) = bytes.get(..usize::from(length)) else {
                continue;
            };
            let value = masked_prefix_value(prefix, mask);
            if self
                .find_bucket((length, mask, value))
                .is_some_and(|(_, _, has_local)| has_local)
            {
                return true;
            }
        }
        false
    }

    pub(super) fn r#match(&self, bytes: &[u8]) -> Vec<MatchedSignature> {
        let mut candidate_indices = Vec::new();
        for i in 0..self.shapes_count {
            let (length, mask) = self.shape(i);
            let len_usize = usize::from(length);
            if bytes.len() < len_usize {
                continue;
            }
            let value = masked_prefix_value(&bytes[..len_usize], mask);
            let Some((start, count, _)) = self.find_bucket((length, mask, value)) else {
                continue;
            };
            let start = start as usize;
            let end = start.saturating_add(count as usize).min(self.entries_count);
            for slot in start..end {
                if let Some(sig_idx) = read_u32(self.data, self.entries_off + slot * 4) {
                    candidate_indices.push(sig_idx);
                }
            }
        }
        candidate_indices.sort_unstable();
        candidate_indices.dedup();
        let mut matched = Vec::new();
        for sig_idx in candidate_indices {
            if let Some(sig) = self.match_and_decode(sig_idx as usize, bytes) {
                matched.push(sig);
            }
        }
        matched
    }

    fn match_and_decode(&self, sig_idx: usize, bytes: &[u8]) -> Option<MatchedSignature> {
        if sig_idx >= self.sigs_count {
            return None;
        }
        let rel_start = read_u32(self.data, self.sig_offsets_off + sig_idx * 4)? as usize;
        let rel_end = read_u32(self.data, self.sig_offsets_off + (sig_idx + 1) * 4)? as usize;
        let rec = self.data.get(
            self.sig_blob_off.checked_add(rel_start)?..self.sig_blob_off.checked_add(rel_end)?,
        )?;

        let byte_sig_size = usize::from(read_u16(rec, 0)?);
        let crc_len = usize::from(*rec.get(6)?);
        let expected_crc = read_u16(rec, 7)?;
        let head_len = usize::from(*rec.get(9)?);
        if bytes.len() < head_len {
            return None;
        }
        let mask_bytes = head_len.div_ceil(8);
        let mask_start = 10;
        let vals_start = mask_start + mask_bytes;
        let vals = rec.get(vals_start..vals_start + head_len)?;
        let mask = rec.get(mask_start..vals_start)?;
        for (i, (&expected, &actual)) in vals.iter().zip(bytes.iter()).enumerate() {
            if mask[i / 8] & (1 << (i % 8)) != 0 && expected != actual {
                return None;
            }
        }
        if crc_len > 0 {
            let crc_end = byte_sig_size.checked_add(crc_len)?;
            let slice = bytes.get(byte_sig_size..crc_end)?;
            if flirt_crc16(slice) != expected_crc {
                return None;
            }
        }
        let mut pos = vals_start + head_len;
        let tail_count = usize::from(*rec.get(pos)?);
        pos += 1;
        let tail_base = byte_sig_size.checked_add(crc_len)?;
        for _ in 0..tail_count {
            let off = read_u32(rec, pos)? as usize;
            let expected = *rec.get(pos + 4)?;
            pos += 5;
            if bytes.get(tail_base.checked_add(off)?) != Some(&expected) {
                return None;
            }
        }
        // Full match! Decode byte_sig and symbol names.
        let mut byte_sig = Vec::with_capacity(head_len);
        for (i, &val) in vals.iter().enumerate() {
            if mask[i / 8] & (1 << (i % 8)) != 0 {
                byte_sig.push(SigElement::Byte(val));
            } else {
                byte_sig.push(SigElement::Wildcard);
            }
        }
        let name_count = usize::from(read_u16(rec, pos)?);
        pos += 2;
        let strings = self.data.get(self.strings_off..)?;
        let mut names = Vec::with_capacity(name_count);
        for _ in 0..name_count {
            let kind = *rec.get(pos)?;
            let offset = i64::from(read_i32(rec, pos + 1)?);
            let str_off = read_u32(rec, pos + 5)? as usize;
            let str_len = usize::from(read_u16(rec, pos + 9)?);
            pos += 11;
            let name_bytes = strings.get(str_off..str_off.checked_add(str_len)?)?;
            let name_str = std::str::from_utf8(name_bytes).ok()?.to_owned();
            let sym = match kind {
                0 => Symbol::Public(Name {
                    offset,
                    name: name_str,
                }),
                1 => Symbol::Local(Name {
                    offset,
                    name: name_str,
                }),
                _ => Symbol::Reference(Name {
                    offset,
                    name: name_str,
                }),
            };
            names.push(sym);
        }
        Some(MatchedSignature { byte_sig, names })
    }
}
