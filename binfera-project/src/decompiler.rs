//! Which decompiler writes the pseudocode, and where the optional one is installed.
//!
//! The built-in decompiler is the default. `zword` (<https://github.com/sai2fast/zword>) is a
//! separate program that Binfera neither bundles nor downloads. The desktop app saves its choice
//! in the data directory and `binfera mcp` follows it, so both show the same text. The plain
//! command line only uses its flag and environment.
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PREFERENCE: &str = "decompiler";
const EXECUTABLE: &str = if cfg!(windows) { "zword.exe" } else { "zword" };

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Decompiler {
    #[default]
    Ghidra,
    Zword,
}

impl Decompiler {
    pub fn name(self) -> &'static str {
        match self {
            Decompiler::Ghidra => "ghidra",
            Decompiler::Zword => "zword",
        }
    }

    pub fn parse(name: &str) -> Option<Decompiler> {
        [Decompiler::Ghidra, Decompiler::Zword]
            .into_iter()
            .find(|choice| choice.name() == name)
    }

    /// The desktop app's saved choice; the default when there is none or it is unreadable.
    pub fn saved(data_dir: &Path) -> Decompiler {
        std::fs::read_to_string(data_dir.join(PREFERENCE))
            .ok()
            .and_then(|name| Decompiler::parse(name.trim()))
            .unwrap_or_default()
    }

    pub fn save(self, data_dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(data_dir)?;
        std::fs::write(data_dir.join(PREFERENCE), self.name())
    }
}

/// `explicit`, `BINFERA_ZWORD`, beside `executable`, `PATH`, then where cargo and user installs
/// go: an app started from a desktop does not see the shell's `PATH`.
pub fn find_zword(explicit: Option<&Path>, executable: Option<&Path>) -> Option<PathBuf> {
    let named = explicit.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("BINFERA_ZWORD")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    });
    let path = match named {
        // A path someone chose is used or reported, never replaced by another copy.
        Some(path) => path.is_file().then_some(path),
        None => {
            let home = std::env::home_dir();
            let search = std::env::var_os("PATH").unwrap_or_default();
            let directories = executable
                .and_then(Path::parent)
                .map(Path::to_path_buf)
                .into_iter()
                .chain(std::env::split_paths(&search).filter(|directory| directory.is_absolute()))
                .chain(
                    [".cargo/bin", ".local/bin"]
                        .iter()
                        .filter_map(|suffix| home.as_ref().map(|home| home.join(suffix))),
                )
                .chain(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
            directories
                .map(|directory| directory.join(EXECUTABLE))
                .find(|path| path.is_file())
        }
    }?;
    Some(std::path::absolute(&path).unwrap_or(path))
}

/// `zword --version`, such as `zword 0.2.1 (commit f1623bdaf8a3, aarch64-apple-darwin)`.
pub fn zword_version(path: &Path) -> io::Result<String> {
    let mut command = Command::new(path);
    command.arg("--version").stdin(Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    let output = command.output()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !output.status.success() || !text.starts_with("zword ") {
        return Err(io::Error::other(format!(
            "{} did not answer --version like zword",
            path.display()
        )));
    }
    Ok(text)
}

/// The decompiler a server or app passes to every `binfera` it starts.
#[derive(Clone, Debug, Default)]
pub struct DecompilerChoice {
    pub decompiler: Decompiler,
    zword: Option<PathBuf>,
    version: Option<String>,
}

impl DecompilerChoice {
    pub fn new(decompiler: Decompiler, zword: Option<&Path>, executable: Option<&Path>) -> Self {
        if decompiler == Decompiler::Ghidra {
            return Self::default();
        }
        let path = find_zword(zword, executable);
        Self {
            decompiler,
            version: path.as_deref().and_then(|path| zword_version(path).ok()),
            // Kept when it is missing, so the engine's own error names it.
            zword: path.or_else(|| zword.map(Path::to_path_buf)),
        }
    }

    /// Always explicit, so an inherited `BINFERA_DECOMPILER` cannot contradict the cache key.
    pub fn configure(&self, command: &mut Command) {
        command.arg("--decompiler").arg(self.decompiler.name());
        if let Some(path) = &self.zword {
            command.arg("--zword").arg(path);
        }
    }

    /// What tells this choice's cached decompilations from others'. `None` for the built-in
    /// decompiler, whose file names predate the choice.
    pub fn cache_key(&self) -> Option<String> {
        (self.decompiler != Decompiler::Ghidra).then(|| {
            self.version
                .as_deref()
                .unwrap_or("zword unavailable")
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '.' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect()
        })
    }

    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_saved_choice_round_trips_and_defaults_to_the_built_in() -> io::Result<()> {
        let data = tempfile::tempdir()?;
        assert_eq!(Decompiler::saved(data.path()), Decompiler::Ghidra);
        Decompiler::Zword.save(data.path())?;
        assert_eq!(Decompiler::saved(data.path()), Decompiler::Zword);
        std::fs::write(data.path().join(PREFERENCE), "../other")?;
        assert_eq!(Decompiler::saved(data.path()), Decompiler::Ghidra);
        Ok(())
    }

    #[test]
    fn a_named_zword_is_never_replaced_by_another_copy() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let beside = directory.path().join(EXECUTABLE);
        std::fs::write(&beside, "")?;
        let exe = directory.path().join("binfera");
        assert_eq!(find_zword(None, Some(&exe)), Some(beside.clone()));
        assert_eq!(find_zword(Some(&beside), None), Some(beside));
        let missing = directory.path().join("missing");
        assert_eq!(find_zword(Some(&missing), Some(&exe)), None);
        Ok(())
    }

    #[test]
    fn only_another_decompiler_changes_the_cache_key() {
        assert_eq!(DecompilerChoice::default().cache_key(), None);
        let choice = DecompilerChoice {
            decompiler: Decompiler::Zword,
            zword: None,
            version: Some("zword 0.2.1 (commit f16, a-b)".into()),
        };
        assert_eq!(
            choice.cache_key().as_deref(),
            Some("zword_0.2.1__commit_f16__a_b_")
        );
        let missing = Path::new("/nonexistent/zword");
        let choice = DecompilerChoice::new(Decompiler::Zword, Some(missing), None);
        assert_eq!(choice.cache_key().as_deref(), Some("zword_unavailable"));
        let mut command = Command::new("binfera");
        choice.configure(&mut command);
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(
            args,
            ["--decompiler", "zword", "--zword", "/nonexistent/zword"]
        );
    }
}
