# Connect an AI agent (MCP)

`binfera mcp` is a local [Model Context Protocol](https://modelcontextprotocol.io) server. It lets an agent such as Claude Code, Codex, OpenCode or Pi open binaries, read decompiled code, and save names, comments and reports. It runs over stdio: no port, no daemon, no account.

## Connect

=== "Claude Code"

    ```sh
    claude mcp add --scope user binfera -- binfera mcp
    ```

=== "Codex"

    ```sh
    codex mcp add binfera -- binfera mcp
    ```

=== "OpenCode"

    ```sh
    opencode mcp add binfera --global -- binfera mcp
    ```

=== "Pi"

    ```sh
    pi mcp add binfera -- binfera mcp
    ```

    Built-in MCP support needs Pi 0.99 or newer. Check the connection with `pi mcp list`.

=== "Other clients"

    Any MCP client that runs local stdio servers works. Most take this JSON:

    ```json
    {
      "mcpServers": {
        "binfera": { "command": "binfera", "args": ["mcp"] }
      }
    }
    ```

If `binfera` is not on the agent's `PATH`, use the full path, such as `~/.binfera/bin/binfera mcp`. The desktop app's **Agent → Artifacts → Use another agent** shows these commands with the path filled in.

### Mistral Vibe CLI

Install the Vibe CLI and run `vibe --setup` to sign in. [Vibe CLI installation guide](https://docs.mistral.ai/vibe/code/cli/install-setup)

```sh
vibe mcp add binfera --transport stdio --command binfera --arg mcp
```

Use the full path to `binfera` if it is outside your PATH. If your version of the CLI lacks `vibe mcp add` for stdio servers, add this block to `~/.vibe/config.toml`.

```toml
[[mcp_servers]]
name = "binfera"
transport = "stdio"
command = "binfera"
args = ["mcp"]
```

## Ask

There are no workflows to learn. Ask in plain words:

- "Open sample.exe with Binfera and document the most important functions."
- "Analyze sample.exe with Binfera and write a report backed by evidence."
- "What does sample.exe do with the network? Name the functions behind its URLs."

## Tools

| Tool | What it does |
|---|---|
| `open_binary` | Open a file, or reuse its project. Analysis runs in the background. |
| `get_project` | Status, revision, run history and coverage. |
| `get_overview`, `get_capabilities` | File structure, packing diagnosis under `image.packed`, capability matches and a Code Origin summary when a pack is available. |
| `get_code_origin` | Pack info, the four-way code breakdown, top families and trusted sources. Set `include_functions` to include up to 20 malware-attributed functions. |
| `list_functions` | Filter by documentation or code origin (`malware`, `shared`, `unique`, `trusted`), sort by `importance` or `bottom_up`, search. |
| `get_function`, `get_references` | Pseudocode with annotations, strings, stack strings, callers and callees. |
| `search_symbols` | Search names, imports, exports and strings, including stack strings. |
| `emulate_function`, `emulate_call_sites` | Run a function in the [emulator](emulation.md). |
| `apply_annotations` | Rename functions and variables, add comments, star functions. |
| `undo_ai_run` | Revert one agent run. |
| `save_report`, `get_report` | Versioned reports in Markdown and JSON. |

For native binaries, `list_functions` and `get_function` work while the background decompilation runs. The initial function list uses native recovery and is sorted by address. Graph and size metrics, additional recovery results, and graph-based sorting become available with the full index. Check `get_project.analysis_status` for readiness before using whole-binary search or cross-references.

The server uses the [default Code Origin packs](cli.md#code-origin), including layered packs from `BINFERA_FAMILY_PACKS`, and caches matches per binary and pack set. With a pack installed, `list_functions` and `get_function` include attribution for fingerprinted functions. The `undocumented` filter excludes trusted code from the pack along with library and symbol-named functions.

With compatible packs, `get_code_origin` and the Code Origin section of `get_overview` include the calibrated `verdict`. A match reports its family, confidence, evidence basis and reasons. An abstention reports its reason. The family code matches and string origin fields describe the underlying attribution.

Strings that the code builds on the stack are recovered statically, without emulation: immediate and register stores to `[rsp/rbp/esp/ebp + disp]`, SSE loads from data XORed with a mask and stored to the stack (x86, x64), and `MOVZ`/`MOVK` values stored with `STR`/`STUR`/`STP` (AArch64). `search_symbols` lists them as strings tagged `stack` or `stack_xmm_xor`, with the function that builds them under `referenced_by` and each piece's `code_span`, `rdata_span` and `xor_key`. `get_function` lists the ones a function builds under `stack_strings`.

With a `BXFAM003` pack, an unnamed Trusted function shows the pack's trusted symbol as its name, marked `name_source: "pack_trusted"`. `get_code_origin` adds a `string_origin` summary, and `search_symbols` accepts `string_origin` and `hide_trusted` to filter strings. String Reuse never changes the code families or their confidence.

## Your edits come first

- Your own renames and comments are never overwritten by an agent.
- A weaker agent edit never replaces a stronger one (`certain` > `likely` > `guess`).
- Every agent run can be undone. Undo skips anything edited since.
- A report is saved only if every evidence address points into the binary.

Library functions recognised by signature (CRT helpers, for example) are named automatically as the run `auto-library`, so the agent can focus on application code.

## Another decompiler

`binfera mcp --decompiler zword` serves pseudocode from [zword](decompiler.md#another-decompiler-zword), a separate program. Without the flag or `BINFERA_DECOMPILER`, the server uses the decompiler chosen in the desktop app, read when the server starts. Each decompiler's results are cached separately. Variable names differ between decompilers, so a renamed variable applies only to the text it was named in; function names, comments and stars apply to both.

## In the desktop app

The desktop app opens the same projects. **Agent** (top right, or Cmd/Ctrl+J) opens a panel with two tabs:

- **Chat** runs your selected agent on the open file. Sign in with your provider before sending a message.
- **Artifacts** lists agent runs with **Undo**, recent changes and saved reports. **Use another agent** shows the commands above with the path filled in.

For **Mistral Vibe**, Binfera detects `vibe-app-server` from the CLI installation or from `Vibe.app` on macOS. For hosted models, install the CLI if needed and sign in with `vibe --setup`, or provide `MISTRAL_API_KEY` in Binfera's launch environment. Binfera attaches its MCP server automatically for each session.

Changes from the agent appear in the code views within about two seconds.

<video src="../images/agent.mp4" poster="../images/ai.webp" autoplay loop muted playsinline controls style="width:100%"></video>

![The report Claude Code saved for WannaCry, open in Artifacts](images/report.webp)

## What is stored

Everything stays in a local SQLite database: projects (keyed by file SHA-256), annotations, the change history and reports.

| OS | Location |
|---|---|
| macOS | `~/Library/Application Support/binfera` |
| Linux | `$XDG_DATA_HOME/binfera` |
| Windows | `%APPDATA%\binfera` |

| Variable | Effect |
|---|---|
| `BINFERA_DATA_DIR` | Use another data directory |
| `BINFERA_CACHE_MAX_MB` | Analysis cache size (default 2 GiB) |
| `BINFERA_RULES_DIR` | Use your own capa rules (or put them in `<data dir>/rules`) |

The original file is never modified. The desktop app keeps a copy of each opened file under `samples/<sha256>` so agents can read it. Forgetting a project removes that copy.

## Limits

- Variable renames apply to the pseudocode the server returns. Prototype changes are not supported yet.
- Tools cannot be cancelled. Analysis runs in a separate process with a one-hour limit.
- `open_binary` reads any path the agent gives it. Use your agent's tool permissions to restrict it.
