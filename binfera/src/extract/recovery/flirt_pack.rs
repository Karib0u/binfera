//! Zero-copy reader for build-time pre-compiled `CXFLRT02` FLIRT packs.
//!
//! Built from the bundled `.sig` files in `build.rs` so native startups skip
//! re-parsing IDA `.sig` trees and queries binary-search only per-shape bucket slices.
use lancelot_flirt::{Name, SigElement, Symbol};

const MAGIC: &[u8; 8] = b"CXFLRT02";
const HEADER_LEN: usize = 40;
const SHAPE_STRIDE: usize = 12;
const BUCKET_STRIDE: usize = 16;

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

#[inline]
fn read_u16(data: &[u8], at: usize) -> Option<u16> {
    let arr: [u8; 2] = data.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

#[inline]
fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    let arr: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

#[inline]
fn read_u64(data: &[u8], at: usize) -> Option<u64> {
    let arr: [u8; 8] = data.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

#[inline]
fn read_varuint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*pos)?;
        *pos += 1;
        value |= u64::from(byte & 0x7F).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

#[inline]
fn read_varint_i64(data: &[u8], pos: &mut usize) -> Option<i64> {
    let zigzag = read_varuint(data, pos)?;
    Some(((zigzag >> 1) as i64) ^ -((zigzag & 1) as i64))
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

#[inline]
fn masked_prefix_value(bytes: &[u8], mask: u8) -> u64 {
    let mut value = 0u64;
    for (index, &byte) in bytes.iter().enumerate() {
        if mask & (1 << index) != 0 {
            value |= u64::from(byte) << (index * 8);
        }
    }
    value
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

        if buckets_off != HEADER_LEN.checked_add(shapes_count.checked_mul(SHAPE_STRIDE)?)?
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

    #[inline]
    fn shape(&self, i: usize) -> Option<(u8, u8, bool, usize, usize)> {
        let at = HEADER_LEN + i * SHAPE_STRIDE;
        let length = *self.data.get(at)?;
        let mask = *self.data.get(at + 1)?;
        let has_local = *self.data.get(at + 2)? != 0;
        let start = read_u32(self.data, at + 4)? as usize;
        let end = read_u32(self.data, at + 8)? as usize;
        (start <= end && end <= self.buckets_count).then_some((length, mask, has_local, start, end))
    }

    #[inline]
    fn find_bucket_in_range(
        &self,
        mut lo: usize,
        mut hi: usize,
        target: u64,
    ) -> Option<(u32, u32, bool)> {
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = self.buckets_off + mid * BUCKET_STRIDE;
            let value = read_u64(self.data, at)?;
            match value.cmp(&target) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let start_or_sig = read_u32(self.data, at + 8)?;
                    let count_and_local = read_u32(self.data, at + 12)?;
                    let has_local = (count_and_local >> 31) != 0;
                    let count = count_and_local & 0x7FFF_FFFF;
                    return Some((start_or_sig, count, has_local));
                }
            }
        }
        None
    }

    pub(super) fn has_local_candidate(&self, bytes: &[u8]) -> bool {
        for i in 0..self.shapes_count {
            let Some((length, mask, shape_has_local, lo, hi)) = self.shape(i) else {
                continue;
            };
            if !shape_has_local {
                continue;
            }
            let Some(prefix) = bytes.get(..usize::from(length)) else {
                continue;
            };
            let value = masked_prefix_value(prefix, mask);
            if self
                .find_bucket_in_range(lo, hi, value)
                .is_some_and(|(_, _, has_local)| has_local)
            {
                return true;
            }
        }
        false
    }

    pub(super) fn r#match(&self, bytes: &[u8]) -> Vec<MatchedSignature> {
        let mut matched: Vec<(u32, MatchedSignature)> = Vec::new();
        for i in 0..self.shapes_count {
            let Some((length, mask, _, lo, hi)) = self.shape(i) else {
                continue;
            };
            let len_usize = usize::from(length);
            let Some(prefix) = bytes.get(..len_usize) else {
                continue;
            };
            let value = masked_prefix_value(prefix, mask);
            let Some((start_or_sig, count, _)) = self.find_bucket_in_range(lo, hi, value) else {
                continue;
            };
            if count == 1 {
                if let Some(sig) = self.match_and_decode(start_or_sig as usize, bytes) {
                    matched.push((start_or_sig, sig));
                }
            } else {
                let start = start_or_sig as usize;
                let end = start.saturating_add(count as usize).min(self.entries_count);
                for slot in start..end {
                    if let Some(sig_idx) = read_u32(self.data, self.entries_off + slot * 4) {
                        if let Some(sig) = self.match_and_decode(sig_idx as usize, bytes) {
                            matched.push((sig_idx, sig));
                        }
                    }
                }
            }
        }
        if matched.len() > 1 {
            matched.sort_unstable_by_key(|(idx, _)| *idx);
        }
        matched.into_iter().map(|(_, sig)| sig).collect()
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
        let crc_len = usize::from(*rec.get(2)?);
        let mut pos = 3usize;
        let expected_crc = if crc_len > 0 {
            let crc = read_u16(rec, pos)?;
            pos += 2;
            crc
        } else {
            0
        };
        let head_len = usize::from(*rec.get(pos)?);
        pos += 1;
        let head_bytes = bytes.get(..head_len)?;
        let mask_bytes = head_len.div_ceil(8);
        let mask = rec.get(pos..pos.checked_add(mask_bytes)?)?;
        pos += mask_bytes;
        let mut non_wildcard_count = 0usize;
        for &m in mask {
            non_wildcard_count += m.count_ones() as usize;
        }
        let vals = rec.get(pos..pos.checked_add(non_wildcard_count)?)?;
        pos += non_wildcard_count;

        let mut val_idx = 0usize;
        for (i, &actual) in head_bytes.iter().enumerate() {
            if mask[i / 8] & (1 << (i % 8)) != 0 {
                if *vals.get(val_idx)? != actual {
                    return None;
                }
                val_idx += 1;
            }
        }
        if crc_len > 0 {
            let crc_end = byte_sig_size.checked_add(crc_len)?;
            let slice = bytes.get(byte_sig_size..crc_end)?;
            if flirt_crc16(slice) != expected_crc {
                return None;
            }
        }
        let tail_count = usize::from(*rec.get(pos)?);
        pos += 1;
        let tail_base = byte_sig_size.checked_add(crc_len)?;
        for _ in 0..tail_count {
            let off = read_varuint(rec, &mut pos)? as usize;
            let expected = *rec.get(pos)?;
            pos += 1;
            if bytes.get(tail_base.checked_add(off)?) != Some(&expected) {
                return None;
            }
        }

        // Full match! Decode byte_sig and symbol names.
        let mut byte_sig = Vec::with_capacity(head_len);
        let mut val_idx = 0usize;
        for i in 0..head_len {
            if mask[i / 8] & (1 << (i % 8)) != 0 {
                byte_sig.push(SigElement::Byte(*vals.get(val_idx)?));
                val_idx += 1;
            } else {
                byte_sig.push(SigElement::Wildcard);
            }
        }
        let name_count = read_varuint(rec, &mut pos)? as usize;
        let strings = self.data.get(self.strings_off..)?;
        let mut names = Vec::with_capacity(name_count);
        for _ in 0..name_count {
            let tag = *rec.get(pos)?;
            pos += 1;
            let kind = tag & 0x03;
            let has_offset = (tag & 0x04) != 0;
            let offset = if has_offset {
                read_varint_i64(rec, &mut pos)?
            } else {
                0
            };
            let str_off = read_varuint(rec, &mut pos)? as usize;
            let rest = strings.get(str_off..)?;
            let str_len = rest.iter().position(|&b| b == 0)?;
            let name_str = std::str::from_utf8(&rest[..str_len]).ok()?.to_owned();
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
