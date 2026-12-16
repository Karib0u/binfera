import { Component, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "@fontsource-variable/inter";
import "@fontsource-variable/jetbrains-mono";
import "./styles.css";
import { applyTheme, storedTheme } from "./theme";
import { installNativeDrop, installZoom } from "./project/client";
import "./mobile.css";
import "./ui.css";

applyTheme(storedTheme());
installNativeDrop();
installZoom();

/** A render error shows its message on screen instead of leaving a blank page. */
class Crash extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    return (
      <div className="crash" role="alert">
        <b>Something went wrong.</b>
        <pre>{String(error.stack ?? error.message ?? error).slice(0, 1500)}</pre>
        <button onClick={() => location.reload()}>Reload</button>
      </div>
    );
  }
}

createRoot(document.getElementById("root")!).render(<Crash><App /></Crash>);
