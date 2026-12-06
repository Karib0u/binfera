//! Offline API-hash candidates and coherence-gated annotations.

use std::collections::{BTreeMap, BTreeSet};

pub mod format {
    pub const MAGIC: &[u8; 8] = b"APIHDB01";
    pub const HEADER: usize = 32;
    pub const VARIANT: usize = 16;
    pub const API: usize = 12;
    pub const WEAK: u8 = 1;
    pub const MODULE_BOUND: u8 = 2;
    pub const EXPLICIT_ONLY: u8 = 4;
    pub const SUPPORTS_XOR: u8 = 8;
}

use format::*;

pub const WINDOWS: u8 = 1;
pub const POSIX: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidPack;

impl std::fmt::Display for InvalidPack {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("invalid API hash pack")
    }
}

impl std::error::Error for InvalidPack {}

#[derive(Clone, Copy)]
pub struct Pack<'a> {
    data: &'a [u8],
    variants: u32,
    apis: u32,
    api_at: usize,
    strings: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Api<'a> {
    pub module: &'a str,
    pub name: &'a str,
    pub tier: u8,
    pub priority: u8,
    pub platforms: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Width {
    Bits32,
    Bits64,
}

impl Width {
    pub fn from_bytes(bytes: u8) -> Option<Self> {
        match bytes {
            4 => Some(Self::Bits32),
            8 => Some(Self::Bits64),
            _ => None,
        }
    }

    pub const fn bytes(self) -> usize {
        match self {
            Self::Bits32 => 4,
            Self::Bits64 => 8,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Variant<'a> {
    pub id: u32,
    pub name: &'a str,
    pub width: Width,
    pub flags: u8,
    bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    pub value: u64,
    pub first_api: u32,
}

fn number(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn extent(start: usize, count: u32, stride: usize) -> Option<usize> {
    start.checked_add((count as usize).checked_mul(stride)?)
}

impl<'a> Pack<'a> {
    /// Check offsets and bounds in O(variant count). Use validate for untrusted packs.
    pub fn open(data: &'a [u8]) -> Result<Self, InvalidPack> {
        fn read(data: &[u8]) -> Option<Pack<'_>> {
            if data.get(..8)? != MAGIC {
                return None;
            }
            let variants = number(data, 8)?;
            let apis = number(data, 12)?;
            let api_at = number(data, 16)? as usize;
            let strings_at = number(data, 20)? as usize;
            let strings_len = number(data, 24)?;
            let records_at = number(data, 28)? as usize;
            if api_at != extent(HEADER, variants, VARIANT)?
                || strings_at != extent(api_at, apis, API)?
                || records_at != extent(strings_at, strings_len, 1)?
                || apis >= 1 << 24
            {
                return None;
            }
            let strings = data.get(strings_at..records_at)?;
            if strings.first() != Some(&0) || strings.last() != Some(&0) {
                return None;
            }
            let pack = Pack {
                data,
                variants,
                apis,
                api_at,
                strings,
            };
            let mut cursor = records_at;
            for id in 0..variants {
                let at = HEADER + id as usize * VARIANT;
                let variant = pack.variant(id)?;
                let flags = variant.flags;
                if number(data, at + 8)? as usize != cursor
                    || flags & !(WEAK | MODULE_BOUND | EXPLICIT_ONLY | SUPPORTS_XOR) != 0
                    || data.get(at + 14..at + 16)? != [0, 0]
                    || flags & SUPPORTS_XOR != 0 && variant.width != Width::Bits32
                {
                    return None;
                }
                cursor = cursor.checked_add(variant.bytes.len())?;
            }
            (cursor == data.len()).then_some(pack)
        }
        read(data).ok_or(InvalidPack)
    }

    fn string(self, offset: u32) -> Option<&'a str> {
        let start = offset as usize;
        if start != 0 && self.strings.get(start - 1) != Some(&0) {
            return None;
        }
        let bytes = self.strings.get(start..)?;
        let end = bytes.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&bytes[..end]).ok()
    }

    fn name_offset(self, id: u32) -> Option<u32> {
        (id < self.apis).then_some(())?;
        number(self.data, self.api_at + id as usize * API + 4)
    }

    #[cfg(feature = "decompiler")]
    pub(crate) fn is_core(self, id: u32) -> bool {
        id < self.apis && self.data[self.api_at + id as usize * API + 8] == 0
    }

    #[cfg(feature = "decompiler")]
    pub(crate) fn core_filter_word_count(self) -> usize {
        if self.api_count() > 100_000 {
            1 << 19
        } else {
            1 << 16
        }
    }

    #[cfg(feature = "decompiler")]
    pub(crate) fn core_filter_position(len: usize, value: u64, width: Width) -> (usize, u64) {
        let x = value ^ ((width.bytes() as u64) << 56);
        let x = (x ^ (x >> 33)).wrapping_mul(0xff51afd7ed558ccd);
        let bit = (x ^ (x >> 33)) as usize;
        ((bit >> 6) & (len - 1), 1 << (bit & 63))
    }

    #[cfg(feature = "decompiler")]
    pub(crate) fn build_core_filter(self) -> Vec<u64> {
        let mut bits = vec![0u64; self.core_filter_word_count()];
        for variant in self
            .variants()
            .filter(|v| v.flags & format::EXPLICIT_ONLY == 0)
        {
            for rec in variant.records().filter(|r| self.is_core(r.first_api)) {
                let (word, bit) = Self::core_filter_position(bits.len(), rec.value, variant.width);
                bits[word] |= bit;
            }
        }
        bits
    }

    pub fn api_count(self) -> u32 {
        self.apis
    }

    pub fn api(self, id: u32) -> Option<Api<'a>> {
        let name = self.string(self.name_offset(id)?)?;
        let at = self.api_at + id as usize * API;
        Some(Api {
            module: self.string(number(self.data, at)?)?,
            name,
            tier: self.data[at + 8],
            priority: self.data[at + 9],
            platforms: self.data[at + 10],
        })
    }

    pub fn variant(self, id: u32) -> Option<Variant<'a>> {
        (id < self.variants).then_some(())?;
        let at = HEADER + id as usize * VARIANT;
        let name = self.string(number(self.data, at)?)?;
        let count = number(self.data, at + 4)?;
        let offset = number(self.data, at + 8)? as usize;
        let width = Width::from_bytes(*self.data.get(at + 12)?)?;
        let flags = *self.data.get(at + 13)?;
        let bytes = self
            .data
            .get(offset..extent(offset, count, width.bytes() + 3)?)?;
        (!name.is_empty()).then_some(Variant {
            id,
            name,
            width,
            flags,
            bytes,
        })
    }

    pub fn variants(self) -> impl Iterator<Item = Variant<'a>> {
        (0..self.variants).filter_map(move |id| self.variant(id))
    }

    pub fn variant_named(self, name: &str) -> Option<Variant<'a>> {
        self.variants().find(|variant| variant.name == name)
    }

    pub fn candidates(self, variant: Variant<'a>, value: u64) -> impl Iterator<Item = Api<'a>> {
        variant
            .equal_records(value)
            .flat_map(move |record| self.record_apis(variant, record))
    }

    pub fn record_apis(
        self,
        variant: Variant<'a>,
        record: Record,
    ) -> impl Iterator<Item = Api<'a>> {
        let first = record.first_api;
        let group = self.name_offset(first);
        let end = if variant.flags & MODULE_BOUND != 0 {
            first.saturating_add(1).min(self.apis)
        } else {
            self.apis
        };
        (first..end)
            .take_while(move |&id| self.name_offset(id) == group)
            .filter_map(move |id| self.api(id))
    }

    /// Check every index record and referenced identity before using an untrusted file.
    pub fn validate(self) -> Result<(), InvalidPack> {
        let mut previous = None;
        for id in 0..self.apis {
            let api = self.api(id).ok_or(InvalidPack)?;
            let reserved = self.data[self.api_at + id as usize * API + 11];
            if api.name.is_empty()
                || api.tier > 4
                || !(1..=3).contains(&api.platforms)
                || reserved != 0
            {
                return Err(InvalidPack);
            }
            let key = (api.name, api.tier, api.priority, api.module);
            if previous.is_some_and(|last| last >= key) {
                return Err(InvalidPack);
            }
            previous = Some(key);
        }
        let mut names = BTreeSet::new();
        for variant in self.variants() {
            if !names.insert(variant.name) {
                return Err(InvalidPack);
            }
            let mut previous = None;
            for record in variant.records() {
                let first = record.first_api;
                let group = self.name_offset(first).ok_or(InvalidPack)?;
                let key = (record.value, first);
                if previous.is_some_and(|last| last >= key)
                    || variant.flags & MODULE_BOUND == 0
                        && first > 0
                        && self.name_offset(first - 1) == Some(group)
                    || variant.flags & MODULE_BOUND != 0
                        && self.api(first).ok_or(InvalidPack)?.module.is_empty()
                {
                    return Err(InvalidPack);
                }
                previous = Some(key);
            }
        }
        Ok(())
    }
}

impl<'a> Variant<'a> {
    /// A fixed XOR key can be part of a named, precomputed variant.
    pub fn fixed_xor(self) -> Option<u32> {
        let (_, suffix) = self.name.rsplit_once("-xor-")?;
        if suffix.len() == 8 {
            u32::from_str_radix(suffix, 16).ok()
        } else {
            None
        }
    }

    pub fn len(self) -> usize {
        self.bytes.len() / (self.width.bytes() + 3)
    }

    pub fn is_empty(self) -> bool {
        self.bytes.is_empty()
    }

    fn read_record(self, bytes: &[u8]) -> Record {
        let width = self.width.bytes();
        let mut hash = [0; 8];
        hash[..width].copy_from_slice(&bytes[..width]);
        let first_api = u32::from_le_bytes([bytes[width], bytes[width + 1], bytes[width + 2], 0]);
        Record {
            value: u64::from_le_bytes(hash),
            first_api,
        }
    }

    fn record(self, i: usize) -> Record {
        let stride = self.width.bytes() + 3;
        self.read_record(&self.bytes[i * stride..(i + 1) * stride])
    }

    pub fn records(self) -> impl Iterator<Item = Record> + Clone + 'a {
        self.bytes
            .chunks_exact(self.width.bytes() + 3)
            .map(move |row| self.read_record(row))
    }

    #[cfg(feature = "decompiler")]
    pub(crate) fn has_core_record(self, pack: Pack<'_>, value: u64) -> bool {
        self.equal_records(value)
            .any(|record| pack.is_core(record.first_api))
    }

    fn equal_records(self, value: u64) -> impl Iterator<Item = Record> + 'a {
        let (mut front, mut back) = (0, self.len());
        while front < back {
            let middle = front + (back - front) / 2;
            if self.record(middle).value < value {
                front = middle + 1;
            } else {
                back = middle;
            }
        }
        (front..self.len())
            .map(move |i| self.record(i))
            .take_while(move |r| r.value == value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Profile {
    pub variant: u32,
    pub xor: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Constant {
    pub address: u64,
    pub value: u64,
    pub width: Width,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Context {
    Function,
    Table,
    ExportParser,
    IndirectCall,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Annotation<'a> {
    pub constant: Constant,
    pub api: Api<'a>,
    /// Additional modules in the winning tier exporting the same name.
    pub module_alternatives: Vec<&'a str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Resolution<'a> {
    pub profile: Profile,
    pub variant: &'a str,
    pub core_support: usize,
    pub equivalent_variants: Vec<&'a str>,
    pub annotations: Vec<Annotation<'a>>,
}

impl<'a> Pack<'a> {
    /// Inspect raw pack candidates for one exact algorithm. These are hypotheses only.
    pub fn candidate(
        self,
        profile: Profile,
        constant: Constant,
        platform: u8,
        module: Option<&str>,
    ) -> Option<Annotation<'a>> {
        let variant = self.variant(profile.variant)?;
        if variant.width != constant.width || profile.xor != 0 && variant.flags & SUPPORTS_XOR == 0
        {
            return None;
        }
        let value = constant.value ^ u64::from(profile.xor);
        let mut best = None::<Api<'a>>;
        let mut conflict = false;
        let mut alternatives = Vec::new();
        for api in self.candidates(variant, value).filter(|api| {
            api.platforms & platform != 0
                && module.is_none_or(|m| m.eq_ignore_ascii_case(api.module))
        }) {
            match best {
                Some(first) if api.tier > first.tier => {}
                Some(first) if api.tier == first.tier => {
                    if api.name != first.name {
                        conflict = true;
                    } else if (api.priority, api.module) < (first.priority, first.module) {
                        alternatives.push(first.module);
                        best = Some(api);
                    } else if api.module != first.module {
                        alternatives.push(api.module);
                    }
                }
                _ => {
                    best = Some(api);
                    conflict = false;
                    alternatives.clear();
                }
            }
        }
        let api = best?;
        if conflict {
            return None;
        }
        alternatives.sort_unstable();
        alternatives.dedup();
        Some(Annotation {
            constant,
            api,
            module_alternatives: alternatives,
        })
    }

    /// Evaluate only constants sharing a function, related resolver call sites, or a table.
    /// Use a context with a threshold of two only when the caller has verified that evidence.
    pub fn resolve(
        self,
        constants: &[Constant],
        platform: u8,
        module: Option<&str>,
        context: Context,
    ) -> Option<Resolution<'a>> {
        self.resolve_profiles(
            constants,
            platform,
            module,
            context,
            self.variants()
                .filter(|v| v.flags & EXPLICIT_ONLY == 0)
                .map(|v| Profile {
                    variant: v.id,
                    xor: 0,
                }),
        )
    }

    /// Evaluate an analyst or extractor supplied set of hypotheses for one coherent scope.
    pub fn resolve_profiles(
        self,
        constants: &[Constant],
        platform: u8,
        module: Option<&str>,
        context: Context,
        profiles: impl IntoIterator<Item = Profile>,
    ) -> Option<Resolution<'a>> {
        if constants.len() < 2 {
            return None;
        }
        let profiles: BTreeSet<_> = profiles.into_iter().collect();
        let mut best = None::<Resolution<'a>>;
        let mut conflict = false;
        for profile in profiles {
            let Some(variant) = self.variant(profile.variant) else {
                continue;
            };
            let threshold = match context {
                Context::ExportParser | Context::IndirectCall => 2,
                Context::Function | Context::Table => 3,
            };
            let threshold = if variant.flags & EXPLICIT_ONLY != 0 {
                if module.is_none() || context != Context::ExportParser {
                    continue;
                }
                5
            } else if variant.flags & WEAK != 0 || profile.xor != 0 || variant.fixed_xor().is_some()
            {
                threshold.max(4)
            } else {
                threshold
            };
            let mut support = BTreeSet::new();
            let mut values = BTreeSet::new();
            let mut addresses = BTreeMap::new();
            for &constant in constants {
                let Some(annotation) = self.candidate(profile, constant, platform, module) else {
                    continue;
                };
                if annotation.api.tier == 0 {
                    support.insert(annotation.api.name);
                    values.insert(constant.value);
                }
                if let Some(previous) = addresses.insert(constant.address, annotation.clone()) {
                    if previous != annotation {
                        // One location cannot be used to support two different readings.
                        addresses.clear();
                        break;
                    }
                }
            }
            let core_support = support.len().min(values.len());
            if core_support < threshold || addresses.is_empty() {
                continue;
            }
            let annotations: Vec<_> = addresses.into_values().collect();
            let score = (core_support, annotations.len());
            match &mut best {
                Some(previous) if score < (previous.core_support, previous.annotations.len()) => {}
                Some(previous) if score == (previous.core_support, previous.annotations.len()) => {
                    if previous.annotations == annotations {
                        previous.equivalent_variants.push(variant.name);
                    } else {
                        conflict = true;
                    }
                }
                _ => {
                    conflict = false;
                    best = Some(Resolution {
                        profile,
                        variant: variant.name,
                        core_support,
                        equivalent_variants: Vec::new(),
                        annotations,
                    });
                }
            }
        }
        if conflict {
            None
        } else {
            best
        }
    }
}
