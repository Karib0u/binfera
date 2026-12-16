declare const __BINFERA_BUILD__: { version: string; commit: string | null };

/** `short` shows the commit as its first 7 characters, as the landing footer does; the full hash stays in the tooltip. */
export default function BuildVersion({ short = false }: { short?: boolean }) {
  const { version, commit } = __BINFERA_BUILD__;
  return (
    <span className="build-version">
      v{version} · {commit
        ? <a href={`https://github.com/Karib0u/binfera/commit/${commit}`} title={short ? `Source commit ${commit}` : "Source commit"} target="_blank" rel="noreferrer"><code>{short ? commit.slice(0, 7) : commit}</code></a>
        : "commit unknown"}
    </span>
  );
}
