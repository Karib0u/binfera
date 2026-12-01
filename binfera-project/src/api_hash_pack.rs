use std::path::{Path, PathBuf};

/// Explicit path, environment override, then the standard data and executable directories.
pub fn resolve_api_hash_pack(explicit: Option<&Path>) -> Option<PathBuf> {
    let executable = std::env::current_exe().ok();
    find_api_hash_pack(explicit, &crate::data_dir(), executable.as_deref())
}

/// Resolve an API-hash pack for a caller launching a sidecar from another directory.
pub fn find_api_hash_pack(
    explicit: Option<&Path>,
    data_dir: &Path,
    executable: Option<&Path>,
) -> Option<PathBuf> {
    resolve(
        explicit,
        std::env::var_os("BINFERA_API_HASH_PACK").map(PathBuf::from),
        data_dir,
        executable,
    )
}

fn resolve(
    explicit: Option<&Path>,
    environment: Option<PathBuf>,
    data_dir: &Path,
    executable: Option<&Path>,
) -> Option<PathBuf> {
    explicit
        .map(Path::to_path_buf)
        .or(environment.filter(|p| !p.as_os_str().is_empty()))
        .or_else(|| {
            std::iter::once(data_dir.join("api-hash.pack"))
                .chain(
                    executable
                        .and_then(Path::parent)
                        .map(|p| p.join("api-hash.pack")),
                )
                .find(|p| p.is_file())
        })
        .map(|path| std::path::absolute(&path).unwrap_or(path))
}

/// Isolate decompilation caches by pack. The bundled revision changes with the core asset.
pub fn api_hash_cache_key(pack: Option<&Path>) -> Result<String, crate::Error> {
    match pack {
        Some(path) => crate::hash_file(path).map(|(sha, _)| format!("apihash1.{sha}")),
        None => Ok("apihash1.core".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let data = root.path().join("data");
        let exe = root.path().join("binfera");
        let adjacent = root.path().join("api-hash.pack");
        std::fs::create_dir(&data)?;
        assert_eq!(resolve(None, None, &data, Some(&exe)), None);
        std::fs::write(&adjacent, b"adjacent")?;
        assert_eq!(resolve(None, None, &data, Some(&exe)), Some(adjacent));
        let local = data.join("api-hash.pack");
        std::fs::write(&local, b"local")?;
        assert_eq!(resolve(None, None, &data, Some(&exe)), Some(local));
        let env = root.path().join("custom");
        assert_eq!(
            resolve(None, Some(env.clone()), &data, Some(&exe)),
            Some(env.clone())
        );
        let flag = root.path().join("flag");
        assert_eq!(
            resolve(Some(&flag), Some(env), &data, Some(&exe)),
            Some(flag)
        );
        Ok(())
    }
}
