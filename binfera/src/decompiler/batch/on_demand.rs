use super::*;

mod queries;
pub use queries::{
    FoundString, FunctionSummary, NamedAddress, ReferenceSite, References, QUERY_SCHEMA,
};

/// A recovered native image and its reusable single-function session.
#[doc(hidden)]
pub struct OnDemandDecompiler {
    session: DecompilerSession,
    analysis: Analysis,
    functions: BTreeSet<u64>,
    references: BTreeMap<u64, Vec<u64>>,
    triage: Profiles,
    /// Lookups for the query operations, built on the first query that needs them.
    index: std::sync::OnceLock<queries::QueryIndex>,
}

impl OnDemandDecompiler {
    pub fn open(
        bytes: &[u8],
        options: &BatchOptions,
        snapshot: Option<&Path>,
    ) -> Result<Self, DecompileError> {
        let repaired = crate::extract::elf::without_corrupt_section_headers(bytes);
        let bytes = repaired.as_deref().unwrap_or(bytes);
        if options.format == Format::Dotnet
            || (options.format == Format::Auto
                && crate::extract::dotnet::looks_like_dotnet_pe(bytes))
        {
            return Err(DecompileError::Request(
                "on-demand decompilation requires a native image".into(),
            ));
        }
        let cached = snapshot.and_then(|path| cache::open(bytes, options, path).ok());
        let (mut session, analysis, rejected, triage) = match cached {
            Some(cached) => (
                cached.session,
                cached.analysis,
                cached.rejected,
                cached.triage,
            ),
            None => {
                // Leave the additional compatibility pass to the background batch.
                let started = std::time::Instant::now();
                let (facts, native) = options.prepare(bytes, Jobs::SERIAL)?;
                let mut triage = options.collect_triage(&native);
                facts.mark_triage_libraries(&mut triage);
                let session = facts.open_timed(&native, started)?;
                (session, native, BTreeSet::new(), triage)
            }
        };
        session.set_limits(options.limits)?;
        let functions = selection::listed_functions(&analysis, &rejected, &session);
        let references = graph::reference_index(&analysis);
        Ok(Self {
            session,
            analysis,
            functions,
            references,
            triage,
            index: std::sync::OnceLock::new(),
        })
    }

    pub fn functions(&self) -> &BTreeSet<u64> {
        &self.functions
    }

    pub fn names(&self) -> BTreeMap<u64, String> {
        self.functions
            .iter()
            .filter_map(|&address| {
                self.session
                    .function_name(address)
                    .map(|name| (address, name))
            })
            .collect()
    }

    pub fn triage(&self) -> &Profiles {
        &self.triage
    }

    pub fn resolved_api_hashes(&self) -> &[crate::decompiler::ResolvedApiHash] {
        self.session.resolved_api_hashes()
    }

    pub fn arch(&self) -> &str {
        self.analysis.image.architecture.name()
    }

    pub fn decompile(&mut self, address: u64) -> Result<BatchFunction, DecompileError> {
        // Native faults can leave a session poisoned. End this process so the next request
        // gets a fresh session. Budget errors clean up the native state and can be reported.
        let result = match self.session.decompile_function(address) {
            Err(error @ DecompileError::Native { .. }) if !is_resource_limit(&error) => {
                return Err(error);
            }
            result => result,
        };
        Ok(self.record(address, result, true))
    }

    /// Give the recovered image to another decompiler, before [`Self::decompile_external`].
    pub fn open_external(
        &self,
        engine: &mut dyn ExternalDecompiler,
        bytes: &[u8],
        arch: Option<&str>,
    ) -> Result<(), DecompileError> {
        let repaired = crate::extract::elf::without_corrupt_section_headers(bytes);
        let bytes = repaired.as_deref().unwrap_or(bytes);
        external::open(engine, bytes, arch, &self.analysis.image)
    }

    /// [`Self::decompile`] with the text from another decompiler. A failure is a record with an
    /// `error`: it leaves this session usable.
    pub fn decompile_external(
        &self,
        engine: &mut dyn ExternalDecompiler,
        address: u64,
    ) -> BatchFunction {
        self.record(address, self.external_text(engine, address), false)
    }

    pub fn external_text(
        &self,
        engine: &mut dyn ExternalDecompiler,
        address: u64,
    ) -> Result<Decompilation, DecompileError> {
        self.session
            .decompile_external(engine, &self.analysis, address)
    }

    /// Image-wide diagnostics.
    pub fn warnings(&self) -> &[String] {
        self.session.warnings()
    }

    fn record(
        &self,
        address: u64,
        result: Result<Decompilation, DecompileError>,
        every_instruction_mapped: bool,
    ) -> BatchFunction {
        function_record(
            &self.session,
            &self.analysis,
            &self.references,
            BatchFunction {
                address,
                extra: Some(!self.functions.contains(&address)),
                resource_retry: Some(false),
                ..Default::default()
            },
            result,
            every_instruction_mapped,
        )
    }
}
