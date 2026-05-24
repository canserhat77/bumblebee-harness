# bumblebee-harness — `bb`

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A human-readable terminal wrapper for the
[bumblebee](https://github.com/perplexityai/bumblebee) supply-chain scanner.

Bumblebee emits raw NDJSON to stdout and diagnostic NDJSON to stderr.
`bb` captures both streams, parses every record, and renders them as a
structured, colour-coded report in your terminal.

---

## Prerequisites

Install bumblebee (requires Go 1.25+):

```sh
go install github.com/perplexityai/bumblebee/cmd/bumblebee@latest
```

`bb` itself only needs **Python 3.6+** — no extra packages required.

---

## Install

```sh
# Option A: copy to somewhere on your PATH
cp bb ~/.local/bin/bb
chmod +x ~/.local/bin/bb

# Option B: symlink from the repo
ln -sf "$(pwd)/bb" ~/.local/bin/bb

# Option C: run directly from the project directory
./bb scan --profile baseline
```

---

## Usage

`bb` is a drop-in replacement for the `bumblebee` command.
**Every flag is forwarded unchanged.**

```sh
# Lightweight recurring scan (global packages, extensions, MCP configs)
bb scan --profile baseline

# Project-directory scan
bb scan --profile project --root ~/code --root ~/Developer

# Deep on-demand scan against a threat-intel catalog
bb scan --profile deep \
       --root "$HOME" \
       --exposure-catalog ./sample-catalog.json \
       --max-duration 10m

# Show only findings (no package records)
bb scan --profile deep \
       --root "$HOME" \
       --exposure-catalog ./sample-catalog.json \
       --findings-only

# Preview which roots will be scanned
bb roots --profile baseline

# Self-test with embedded fixtures
bb selftest

# Show bumblebee version
bb version
```

### Harness-specific flags

| Flag | Effect |
|------|--------|
| `--bb-raw` | Skip all formatting; stream raw bumblebee NDJSON |
| `--bb-help` | Show this tool's help text |

---

## Output Sections

### 🔎 Diagnostics
Rendered from bumblebee's **stderr** NDJSON stream.
- Errors and warnings are colour-coded and grouped by severity.
- Includes the file path that triggered the diagnostic when available.

### ⚠ Findings
Rendered only when an `--exposure-catalog` is provided.
- Each finding shows: severity, package, version, ecosystem, advisory name/ID,
  evidence string, confidence level, and the source file that matched.
- Sorted critical → high → medium → low.
- A green "no exposures" banner is shown when the catalog matched nothing.

### 🔐 Packages with Lifecycle Scripts
Packages that carry `install`, `postinstall`, or other lifecycle scripts are
flagged separately — these can execute arbitrary code at install time.

### 📦 Inventory Summary
- Total packages scanned, broken down by ecosystem.
- Inline bar chart for quick visual comparison.

### 📊 Scan Summary
- Scan status (`COMPLETE` / `PARTIAL` / `ERROR` / `TIMEOUT`).
- Run ID, timing, duration.
- Record counts: emitted, suppressed, findings, duplicates, files considered.
- Scanned roots list.
- HTTP delivery stats (when `--output-url` is used).

---

## Sample Catalog

`sample-catalog.json` contains a minimal exposure catalog for testing the
`--exposure-catalog` flag. Edit it to add your own advisories:

```json
{
  "schema_version": "0.1.0",
  "entries": [
    {
      "id": "advisory-example-001",
      "name": "example-pkg 1.2.3 (compromised release)",
      "ecosystem": "npm",
      "package": "example-pkg",
      "versions": ["1.2.3"],
      "severity": "critical"
    }
  ]
}
```

The `threat_intel/` directory in the bumblebee repository contains
maintained catalogs built from public threat-intelligence:

```sh
git clone https://github.com/perplexityai/bumblebee /tmp/bumblebee
bb scan --profile deep \
       --root "$HOME" \
       --exposure-catalog /tmp/bumblebee/threat_intel/
```

---

## Raw output

To get bumblebee's original NDJSON (e.g. to pipe into `jq`):

```sh
bb --bb-raw scan --profile baseline | jq .
bumblebee scan --profile baseline | jq .   # or just call bumblebee directly
```

---

## Disable colour

```sh
NO_COLOR=1 bb scan --profile baseline
bb scan --profile baseline | cat        # pipe auto-disables colour
```

---

## How the harness works (data flow)

```
┌─────────────────────────────────────────────────────────────────┐
│  you type:  bb scan --profile baseline --exposure-catalog ...   │
└───────────────────────────┬─────────────────────────────────────┘
                            │  bb forwards ALL flags unchanged
                            ▼
                    ┌───────────────┐
                    │  bumblebee    │  (the real scanner binary)
                    └───┬───────┬───┘
               stdout   │       │  stderr
            (NDJSON)    │       │  (NDJSON diagnostics)
                        │       │
          ┌─────────────┘       └──────────────┐
          ▼                                     ▼
  ┌───────────────┐                   ┌─────────────────┐
  │ record stream │                   │ diagnostic stream│
  │  · package    │                   │  · level        │
  │  · finding    │                   │  · message      │
  │  · scan_summary│                  │  · path         │
  └───────┬───────┘                   └────────┬────────┘
          │                                    │
          └──────────────┬─────────────────────┘
                         ▼
                  ┌──────────────┐
                  │  bb harness  │  buffers + parses all records
                  └──────┬───────┘
                         │  renders five sections in order:
                         ▼
          1. DIAGNOSTICS       ← stderr warnings / errors
          2. FINDINGS          ← exposure matches (if catalog used)
          3. LIFECYCLE SCRIPTS ← packages that run code at install
          4. INVENTORY SUMMARY ← package counts by ecosystem + bar chart
          5. SCAN SUMMARY      ← status, duration, file count, roots
```

**Key points:**
- bumblebee's **stdout** is pure NDJSON — one JSON object per line.
  Each line has a `record_type` field (`"package"`, `"finding"`, or
  `"scan_summary"`) that tells the harness how to handle it.
- bumblebee's **stderr** is also NDJSON — one diagnostic object per line,
  with `"level"`, `"message"`, and optional `"path"` fields.
- The harness buffers all records while the scan runs (showing only a
  live spinner on stderr), then prints the full formatted report once
  bumblebee exits.
- The **exit code** from bumblebee is passed through unchanged, so the
  harness is safe to use in scripts and CI pipelines.

---

## Modifying the harness

> **`bb` is a plain Python script — there is no compilation step.**
> Open it in any editor, save, and the change takes effect immediately.

```
bb                  ← this IS the source file (Python with a shebang line)
sample-catalog.json ← example exposure catalog
README.md           ← this file
```

The file starts with `#!/usr/bin/env python3` which tells the OS to run
it with Python directly, exactly like a shell script. No build tool,
no virtual environment, no dependencies beyond the Python 3 standard
library.

### Quick orientation inside `bb`

| Class / section | What it does |
|-----------------|--------------|
| `C` + colour helpers (`col`, `bold`, `dim`, …) | ANSI escape codes; all colour is disabled automatically when stdout is not a TTY or `NO_COLOR` is set |
| `SEVERITY_*`, `ECOSYSTEM_ICON`, `STATUS_STYLE` | Lookup tables — change icons or add ecosystems here |
| `Harness.ingest_stdout()` | Called for every stdout line from bumblebee; routes records by `record_type` |
| `Harness.ingest_stderr()` | Called for every stderr line; parses diagnostic NDJSON |
| `Harness._render_diagnostics()` | Prints the Diagnostics section |
| `Harness._render_findings()` | Prints the Findings section |
| `Harness._render_lifecycle_warning()` | Prints the Lifecycle Scripts section |
| `Harness._render_inventory()` | Prints the Inventory Summary section |
| `Harness._render_summary()` | Prints the Scan Summary section |
| `Harness._render_roots()` | Handles `bb roots` output |
| `Harness._render_selftest()` | Handles `bb selftest` output |
| `Harness.run()` | Launches bumblebee, wires threads, calls renderers |
| `main()` | Entry point; handles `--bb-raw` / `--bb-help` before delegating |

### Common customisations

**Add a new ecosystem icon:**
```python
# near the top of bb, in the ECOSYSTEM_ICON dict:
ECOSYSTEM_ICON = {
    ...
    "cargo": "🦀",   # add Rust/Cargo support when bumblebee adds it
}
```

**Change how findings are displayed** — edit `_render_findings()`.

**Add a new output section** — write a `_render_*()` method and call it
from `Harness.run()` in the `if subcmd == "scan":` block.

**Test your changes without a real scan:**
```sh
# The test/ directory contains a mock bumblebee you can use:
PATH="./test:$PATH" NO_COLOR=1 ./bb scan --profile baseline
```

---

## License

MIT © 2026 Serhat Can — see [LICENSE](LICENSE).

This project is an independent tool that calls bumblebee as an external
process. It contains no code from bumblebee.
[Bumblebee](https://github.com/perplexityai/bumblebee) itself is licensed
under the Apache License 2.0 by Perplexity AI.
