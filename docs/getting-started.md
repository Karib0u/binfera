---
description: "Your first binary analysis with Binfera in a browser, the desktop app, the command line and an AI agent, plus how to handle malware samples safely."
---

# Quickstart

A first analysis in each interface. They share one engine, so results agree; the desktop app and an AI agent also share the same saved notes.

## In a browser

1. Open [binfera.io](https://binfera.io).
2. Pick one of the samples, or drop a file on the page. The file is read by the page and is never uploaded.
3. The overview shows any offline code-origin match (malware family and libraries), a first look at packing and signatures, and capabilities grouped by ATT&CK tactic. Select a capability or origin verdict to jump straight to the functions behind it.
4. In a function, switch between typed C, assembly, the IDA-style listing, and the control-flow graph, or sort the function list by importance to triage from the top.

![The overview of the WannaCry demo: first look, file map and capabilities](images/overview.webp)

To compare two builds, choose **Compare two files** on the landing page and drop both.

## Desktop app

1. [Install the desktop app](installation.md#desktop-app) and open it.
2. Choose **Choose a file** or drop one on the window.
3. Rename functions and add comments as you read. They are saved and come back when you reopen the file.
4. To bring in an AI agent, click **Agent** (top right, or Cmd/Ctrl+J). Select an installed agent in the composer, then choose **Triage this binary** or type your own question. [Agent setup](mcp.md#in-the-desktop-app) Its names, comments and reports show up in the views as it works.

![Claude Code's triage of WannaCry in the Agent panel, with the functions it named in the list](images/ai.webp)

## Command line

After [installing `binfera`](installation.md#command-line-tool):

```sh
binfera sample.exe                                   # capabilities, as a readable report
binfera sample.exe -j -q | jq -r '.rules | keys[]'   # capabilities, one per line
binfera sample.exe --decompile-all                   # every function as C, one JSON object per line
binfera family match sample.exe                      # offline code origin (family and libraries)
binfera diff old.exe new.exe                         # exits 1 when the builds differ
```

![binfera in a terminal: the capability report for WannaCry, one function decompiled to C, then all 134 functions decompiled](images/cli.gif)

JSON output, exit statuses and baselines are covered in the [command-line guide](cli.md).

## AI agent

Register the MCP server with your agent, using the full path to the binary:

```sh
claude mcp add --scope user binfera -- ~/.binfera/bin/binfera mcp
codex mcp add binfera -- ~/.binfera/bin/binfera mcp
```

Then ask in plain words:

> Open `sample.exe` with Binfera and write a full analysis report.

Everything the agent saves goes to a local project database that the desktop app also opens, so you can review its work there. Every agent run can be undone. See the [MCP server guide](mcp.md) for the tools and limits.

## Handling malware safely

Binfera only reads the file: static analysis never runs it. The risk is in how you store and move samples. Keep them in a dedicated folder or virtual machine, keep the customary password-protected archives until you need the file, and do not double-click them.
