//! Rule parsing: YAML capa rules -> typed model. Ported from
//! `capa/rules/__init__.py` (v9.4.0, see PINNED.md). No matching or
//! evaluation here -- that lives in `capabilities` and `engine`.

mod error;
mod grammar;
mod graph;
mod meta;
mod scope;

pub use error::RuleError;
pub use scope::{
    is_subscope_compatible, Scope, Scopes, DYNAMIC_SCOPES, DYNAMIC_SCOPE_ORDER, STATIC_SCOPES,
    STATIC_SCOPE_ORDER,
};

use crate::features::Feature;

/// A single node in a rule's logic tree: a structural statement or a feature
/// leaf, plus its optional human-readable description.
///
/// Ported from `capa.engine.Statement` + its subclasses, and the
/// `description=` kwarg every one of them accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub stmt: Statement,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    /// `N or more:` / `optional:` (== `Some{count: 0, ..}`)
    Some {
        count: u32,
        children: Vec<Node>,
    },
    /// `count(<feature>): N` / `N or more` / `N or fewer` / `(min, max)`.
    /// `min` defaults to 0 (capa/engine.py: `Range.__init__` normalizes
    /// `min=None` to 0); `max: None` means unbounded.
    Range {
        feature: Feature,
        min: u32,
        max: Option<u32>,
    },
    /// `function:` / `basic block:` / `instruction:` / `process:` / `thread:`
    /// / `span of calls:` / `call:` -- a placeholder the matching engine must
    /// preprocess away (extract into its own rule) before evaluation, exactly
    /// as upstream's `Rule.extract_subscope_rules` does.
    Subscope {
        scope: Scope,
        body: Box<Node>,
    },
    Leaf(Feature),
}

/// Ported from `capa/render/result_document.py::RuleMetadata` (the subset of
/// meta fields rule parsing cares about) plus a verbatim copy of the whole `meta:`
/// mapping, so no custom or future meta key is ever lost even though this
/// struct doesn't model it individually.
#[derive(Debug, Clone)]
pub struct RuleMeta {
    pub name: String,
    pub namespace: Option<String>,
    pub authors: Vec<String>,
    pub description: String,
    pub lib: bool,
    /// kept as opaque strings; parsing into tactic/technique/subtechnique/id
    /// (`AttackSpec`/`MBCSpec`) is a rendering concern.
    pub attack: Vec<String>,
    pub mbc: Vec<String>,
    pub references: Vec<String>,
    pub examples: Vec<String>,
    /// the complete, original `meta:` mapping, verbatim.
    pub raw: serde_norway::Mapping,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    pub namespace: Option<String>,
    pub meta: RuleMeta,
    pub scopes: Scopes,
    pub body: Node,
    pub is_lib: bool,
    /// the raw rule YAML text, preserved for the result document.
    pub source: String,
}

impl Rule {
    pub fn from_yaml(s: &str) -> Result<Rule, RuleError> {
        meta::rule_from_yaml(s)
    }

    pub fn from_yaml_file(path: &std::path::Path) -> Result<Rule, RuleError> {
        let bytes = std::fs::read(path)
            .map_err(|e| RuleError::invalid(format!("could not read {}: {e}", path.display())))?;
        let text = String::from_utf8(bytes)
            .map_err(|e| RuleError::invalid(format!("{}: not valid utf-8: {e}", path.display())))?;
        Rule::from_yaml(&text).map_err(|e| e.with_path(path.display().to_string()))
    }

    /// port of `Rule.get_dependencies`
    pub fn dependencies(
        &self,
        namespaces: &std::collections::HashMap<String, Vec<String>>,
    ) -> std::collections::HashSet<String> {
        graph::get_dependencies(&self.body, namespaces)
    }

    pub fn is_subscope_rule(&self) -> bool {
        self.meta
            .raw
            .get(serde_norway::Value::String(
                "capa/subscope-rule".to_string(),
            ))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }
}

pub use graph::{index_rules_by_namespace, RuleSet};

/// mirrors `capa.rules.collect_rule_file_paths`'s directory walk: every
/// `.yml` file under `dir`, recursively, skipping `.git` / `.github` entries
/// inside the rules tree (checking the entry's own name rather than ancestor
/// directories, so a checkout under e.g. `.github-runner/` is not skipped).
pub fn collect_rule_file_paths(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().contains(".git") {
            continue;
        }
        let path = entry.path();
        // Use the directory entry's cached file type to avoid an extra stat/GetFileAttributesW
        // per file on Windows and Linux; only fall back to stat for symlinks or unknown types.
        let is_dir = match entry.file_type() {
            Ok(ft) if ft.is_dir() => true,
            Ok(ft) if ft.is_file() => false,
            _ => path.is_dir(),
        };
        if is_dir {
            collect_rule_file_paths(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("yml") {
            out.push(path);
        }
    }
}

/// Parse in-memory `(label, yaml_bytes)` rule sources in sorted label order.
///
/// Mirrors [`load_rule_directory`]: `options.jobs` parallelises the per-rule
/// parse while keeping the output order and lowest-indexed error deterministic.
pub fn load_rule_sources(
    sources: &[(&str, &[u8])],
    options: &crate::parallel::AnalysisOptions,
) -> Result<Vec<Rule>, RuleError> {
    let mut ordered: Vec<(&str, &[u8])> = sources.to_vec();
    ordered.sort_by_key(|(name, _)| *name);

    crate::parallel::try_map(options.jobs, &ordered, |(name, bytes)| {
        let text = std::str::from_utf8(bytes)
            .map_err(|e| RuleError::invalid(format!("{name}: not valid utf-8: {e}")))?;
        Rule::from_yaml(text).map_err(|e| e.with_path((*name).to_owned()))
    })
}

/// parse every rule under `dir` (see `collect_rule_file_paths`). Returns the
/// first parse error encountered (in sorted path order), if any -- matching
/// this project's "never silently skip" rule: an unparseable rule fails the
/// whole load rather than vanishing from the set.
///
/// `options.jobs` parallelises the *per-file* parse, and nothing else. Each
/// file is read and parsed into an owned [`Rule`] independently; the returned
/// vector stays in sorted-path order, so `MatchingRuleSet::new`'s validation,
/// subscope extraction and topological ordering see exactly the input they saw
/// serially. Those steps remain serial, as does everything downstream of them
/// (the same parallel rule-loading seam used by the CLI).
///
/// This seam is not in A.2's list, which names per-function extraction and
/// matching. It is here because the measurement said so: on the benchmark
/// corpus, parsing 1,042 rule files is a fixed ~0.2 s that dominates the
/// runtime of every small and medium sample, so leaving it serial would have
/// capped the end-to-end speedup below A.4's gate no matter how well the
/// per-function seams scaled. The same "lowest-indexed error wins" rule keeps
/// the reported parse error identical to the serial one.
pub fn load_rule_directory(
    dir: &std::path::Path,
    options: &crate::parallel::AnalysisOptions,
) -> Result<Vec<Rule>, RuleError> {
    let mut paths = Vec::new();
    collect_rule_file_paths(dir, &mut paths);
    paths.sort();

    crate::parallel::try_map(options.jobs, &paths, |path| Rule::from_yaml_file(path))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn collect_rule_file_paths_ignores_dot_git_inside_tree_but_not_ancestors() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("my.github-checkout").join("rules");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join(".github")).unwrap();
        let kept = root.join("sub").join("a.yml");
        std::fs::write(&kept, "rule: {}\n").unwrap();
        std::fs::write(root.join(".git").join("ignored.yml"), "rule: {}\n").unwrap();
        std::fs::write(root.join(".github").join("ci.yml"), "rule: {}\n").unwrap();

        let mut paths = Vec::new();
        collect_rule_file_paths(&root, &mut paths);
        assert_eq!(paths, vec![kept]);
    }

    #[test]
    fn load_rule_sources_matches_load_rule_directory_order() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules/anti-analysis");
        if !dir.is_dir() {
            return;
        }
        let mut paths = Vec::new();
        collect_rule_file_paths(&dir, &mut paths);
        paths.sort();
        let sample: Vec<(String, Vec<u8>)> = paths
            .iter()
            .take(8)
            .map(|p| {
                let rel = p.strip_prefix(&dir).unwrap().to_string_lossy().into_owned();
                (rel, std::fs::read(p).unwrap())
            })
            .collect();
        // Reverse input order to verify `load_rule_sources` sorts deterministically.
        let reversed: Vec<(&str, &[u8])> = sample
            .iter()
            .rev()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let loaded = load_rule_sources(&reversed, &crate::parallel::AnalysisOptions::SERIAL)
            .expect("in-memory rules parse");
        let names: Vec<&str> = loaded.iter().map(|r| r.name.as_str()).collect();
        let from_files: Vec<String> = paths
            .iter()
            .take(8)
            .map(|p| Rule::from_yaml_file(p).unwrap().name)
            .collect();
        assert_eq!(names, from_files);
    }
}
