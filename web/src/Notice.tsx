import Icon from "./Icon";

/**
 * A message in the page about this file: a one-line title in plain words, an optional sentence, and the engine's
 * own text folded away. Use it for every failure and caveat instead of styling a paragraph.
 */
export default function Notice({ tone = "info", title, children, detail }: { tone?: "info" | "error"; title: string; children?: React.ReactNode; detail?: string }) {
  return (
    <div className={"notice" + (tone === "error" ? " error" : "")} role={tone === "error" ? "alert" : "status"}>
      <Icon name={tone === "error" ? "alert" : "info"} />
      <div className="notice-body">
        <span className="notice-title">{title}</span>
        {children && <span>{children}</span>}
        {detail && <details><summary>Engine message</summary><pre>{detail}</pre></details>}
      </div>
    </div>
  );
}
