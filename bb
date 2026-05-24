#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Serhat Can
"""
bb — Human-readable harness for the bumblebee supply-chain scanner.

Passes all arguments through to bumblebee unchanged, captures its NDJSON
output, and renders it in a structured, colour-coded terminal display.

Usage:
  bb scan --profile baseline
  bb scan --profile deep --root $HOME --exposure-catalog ./catalog.json
  bb roots --profile baseline
  bb selftest
  bb version
  bb --bb-raw scan --profile baseline   # pass raw NDJSON straight through
  bb --bb-help                           # show this message

Install bumblebee first:
  go install github.com/perplexityai/bumblebee/cmd/bumblebee@latest
"""

import sys
import json
import subprocess
import threading
import time
import os
import shutil
from collections import defaultdict

# ---------------------------------------------------------------------------
# Colour helpers
# ---------------------------------------------------------------------------

class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[31m"
    GREEN   = "\033[32m"
    YELLOW  = "\033[33m"
    BLUE    = "\033[34m"
    CYAN    = "\033[36m"
    WHITE   = "\033[37m"
    BRED    = "\033[91m"
    BGREEN  = "\033[92m"
    BYELLOW = "\033[93m"
    BBLUE   = "\033[94m"
    BCYAN   = "\033[96m"
    BWHITE  = "\033[97m"

# Disable colour when not a TTY or when NO_COLOR is set
USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ

def col(code, text):
    return f"{code}{text}{C.RESET}" if USE_COLOR else text

def bold(text):      return col(C.BOLD,    text)
def dim(text):       return col(C.DIM,     text)
def red(text):       return col(C.BRED,    text)
def green(text):     return col(C.BGREEN,  text)
def yellow(text):    return col(C.BYELLOW, text)
def cyan(text):      return col(C.BCYAN,   text)
def white(text):     return col(C.BWHITE,  text)

SEVERITY_STYLE = {
    "critical": lambda t: col(C.BOLD + C.BRED,    t),
    "high":     lambda t: col(C.BRED,              t),
    "medium":   lambda t: col(C.BYELLOW,           t),
    "low":      lambda t: col(C.BCYAN,             t),
}

SEVERITY_ICON = {
    "critical": "🚨",
    "high":     "🔴",
    "medium":   "🟡",
    "low":      "🔵",
}

LEVEL_STYLE = {
    "error": lambda t: col(C.BRED,    t),
    "fatal": lambda t: col(C.BRED,    t),
    "warn":  lambda t: col(C.BYELLOW, t),
    "info":  lambda t: col(C.BCYAN,   t),
    "debug": lambda t: col(C.DIM,     t),
}

ECOSYSTEM_ICON = {
    "npm":               "📦",
    "pypi":              "🐍",
    "go":                "🐹",
    "rubygems":          "💎",
    "packagist":         "🎼",
    "mcp":               "🔌",
    "editor-extension":  "🧩",
    "browser-extension": "🌐",
}

STATUS_STYLE = {
    "complete": (C.BGREEN,  "✓ COMPLETE"),
    "partial":  (C.BYELLOW, "⚠ PARTIAL"),
    "error":    (C.BRED,    "✗ ERROR"),
    "timeout":  (C.BYELLOW, "⏱ TIMEOUT"),
}

def twidth():
    return min(shutil.get_terminal_size((80, 24)).columns, 100)

def divider(char="─"):
    return dim(char * twidth())

def section(title):
    print()
    print(bold(f"━━  {title}"))
    print()

# ---------------------------------------------------------------------------
# Harness state
# ---------------------------------------------------------------------------

class Harness:
    def __init__(self, args):
        self.args = args
        self.packages  = []          # Record structs
        self.findings  = []          # Finding structs
        self.summary   = None        # ScanSummary struct
        self.diags     = []          # Diagnostic structs (from stderr)
        self.unknown   = []          # unrecognised record types

        self.eco_counts      = defaultdict(int)
        self.lifecycle_pkgs  = []    # packages with has_lifecycle_scripts=true

        self._lock         = threading.Lock()
        self._pkg_count    = 0
        self._find_count   = 0
        self._diag_count   = 0
        self._done         = False
        self._spin_idx     = 0
        self._spin_chars   = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    # -----------------------------------------------------------------------
    # Record ingestion
    # -----------------------------------------------------------------------

    def ingest_stdout(self, line):
        line = line.strip()
        if not line:
            return
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            with self._lock:
                self.unknown.append({"_raw": line})
            return

        rt = rec.get("record_type", "")
        with self._lock:
            if rt == "package":
                self.packages.append(rec)
                eco = rec.get("ecosystem", "unknown")
                self.eco_counts[eco] += 1
                self._pkg_count += 1
                if rec.get("has_lifecycle_scripts"):
                    self.lifecycle_pkgs.append(rec)
            elif rt == "finding":
                self.findings.append(rec)
                self._find_count += 1
            elif rt == "scan_summary":
                self.summary = rec
            else:
                self.unknown.append(rec)
                self._pkg_count += 1

    def ingest_stderr(self, line):
        line = line.strip()
        if not line:
            return
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            rec = {"record_type": "diagnostic", "level": "warn",
                   "message": line, "_raw_text": True}
        with self._lock:
            self.diags.append(rec)
            self._diag_count += 1

    # -----------------------------------------------------------------------
    # Spinner
    # -----------------------------------------------------------------------

    def _spinner_loop(self):
        while not self._done:
            with self._lock:
                ch  = self._spin_chars[self._spin_idx % len(self._spin_chars)]
                self._spin_idx += 1
                p   = self._pkg_count
                f   = self._find_count
                d   = self._diag_count
            line = f"  {ch}  scanning…  packages: {p:,}  findings: {f}  diagnostics: {d}"
            if USE_COLOR:
                sys.stderr.write(f"\r\033[36m{line}\033[0m")
                sys.stderr.flush()
            time.sleep(0.1)
        if USE_COLOR:
            sys.stderr.write(f"\r{' ' * 72}\r")
            sys.stderr.flush()

    # -----------------------------------------------------------------------
    # Rendering helpers
    # -----------------------------------------------------------------------

    def _render_diagnostics(self):
        if not self.diags:
            return

        section("DIAGNOSTICS")

        errors = [d for d in self.diags
                  if (d.get("level") or "").lower() in ("error", "fatal")]
        warns  = [d for d in self.diags
                  if (d.get("level") or "").lower() in ("warn", "warning")]
        others = [d for d in self.diags
                  if (d.get("level") or "").lower() not in
                     ("error", "fatal", "warn", "warning")]

        def fmt_diag(d, prefix):
            msg  = d.get("message") or d.get("msg") or str(d)
            path = d.get("path") or ""
            ts   = d.get("time") or ""
            parts = [f"  {prefix}  {msg}"]
            if path:
                parts.append(dim(f"    @ {path}"))
            if ts and not d.get("_raw_text"):
                parts.append(dim(f"    {ts}"))
            return "\n".join(parts)

        for d in errors:
            print(fmt_diag(d, red("✗ ERROR")))
        for d in warns:
            print(fmt_diag(d, yellow("⚠ WARN ")))
        for d in others:
            lv = (d.get("level") or "info").upper()
            style = LEVEL_STYLE.get(lv.lower(), lambda t: t)
            print(fmt_diag(d, style(f"ℹ {lv:<5}")))

        print()
        print(divider())

    def _render_findings(self):
        section("FINDINGS")
        w = twidth()

        if not self.findings:
            print(green("  ✓  No supply-chain exposures detected."))
            print()
            print(divider())
            return

        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        sorted_findings = sorted(
            self.findings,
            key=lambda f: sev_order.get((f.get("severity") or "").lower(), 99)
        )

        alert = f"  ⚠  {len(self.findings)} EXPOSURE(S) DETECTED"
        print(col(C.BOLD + C.BRED, alert))
        print()

        for f in sorted_findings:
            sev      = (f.get("severity") or "unknown").lower()
            sev_up   = sev.upper()
            sev_fmt  = SEVERITY_STYLE.get(sev, lambda t: t)
            icon     = SEVERITY_ICON.get(sev, "⚠")
            eco      = f.get("ecosystem", "")
            pkg      = f.get("package_name", "")
            ver      = f.get("version", "")
            cat_name = f.get("catalog_name", "")
            cat_id   = f.get("catalog_id", "")
            evidence = f.get("evidence", "")
            conf     = f.get("confidence", "")
            src_file = f.get("source_file", "")
            proj     = f.get("project_path", "")
            eco_icon = ECOSYSTEM_ICON.get(eco, "📦")
            box_w    = w - 4

            print(dim(f"  ┌{'─' * box_w}"))
            print(f"  {dim('│')}  {sev_fmt(f'{icon} {sev_up}'):}  "
                  f"{bold(f'{pkg}@{ver}')}  {dim(f'({eco_icon} {eco})')}")

            if cat_name:
                id_suffix = dim(f"  [{cat_id}]") if cat_id else ""
                print(f"  {dim('│')}  {dim('Advisory  :')}  {cat_name}{id_suffix}")
            if evidence:
                print(f"  {dim('│')}  {dim('Evidence  :')}  {evidence}")
            if conf:
                conf_col = {"high": green, "medium": yellow, "low": cyan}.get(conf.lower(), dim)
                print(f"  {dim('│')}  {dim('Confidence:')}  {conf_col(conf)}")
            if src_file:
                print(f"  {dim('│')}  {dim('Source    :')}  {src_file}")
            elif proj:
                print(f"  {dim('│')}  {dim('Project   :')}  {proj}")

            print(dim(f"  └{'─' * box_w}"))
            print()

        print(divider())

    def _render_lifecycle_warning(self):
        if not self.lifecycle_pkgs:
            return
        section("PACKAGES WITH LIFECYCLE SCRIPTS")

        print(yellow(f"  ⚠  {len(self.lifecycle_pkgs)} package(s) have install/post-install scripts."))
        print(dim("     These run code at install time and are a common supply-chain vector."))
        print()

        for p in self.lifecycle_pkgs[:20]:   # cap at 20
            eco      = p.get("ecosystem", "")
            pkg      = p.get("package_name", "")
            ver      = p.get("version", "")
            scripts  = p.get("lifecycle_scripts") or []
            src      = p.get("source_file", "")
            eco_icon = ECOSYSTEM_ICON.get(eco, "📦")
            script_str = ", ".join(scripts) if scripts else ""
            script_part = dim(f"  [{script_str}]") if script_str else ""
            print(f"  {eco_icon} {yellow(f'{pkg}@{ver}')}{script_part}")
            if src:
                print(f"     {dim(src)}")

        if len(self.lifecycle_pkgs) > 20:
            print(dim(f"  … and {len(self.lifecycle_pkgs) - 20} more"))

        print()
        print(divider())

    def _render_inventory(self):
        section("INVENTORY SUMMARY")

        total = len(self.packages)
        if total == 0:
            print(dim("  No packages found."))
            print()
            print(divider())
            return

        print(f"  {bold('Total packages scanned:')}  {white(f'{total:,}')}")
        if self.lifecycle_pkgs:
            print(f"  {bold('With lifecycle scripts:')}"
                  f"  {yellow(str(len(self.lifecycle_pkgs)))}")
        print()

        # Bar chart by ecosystem
        sorted_ecos = sorted(self.eco_counts.items(), key=lambda x: -x[1])
        max_count   = max(c for _, c in sorted_ecos) if sorted_ecos else 1
        bar_width   = 24
        eco_col_w   = 22

        print(dim(f"  {'Ecosystem':<{eco_col_w}}  {'Count':>7}  Distribution"))
        print(dim(f"  {'─' * eco_col_w}  {'─' * 7}  {'─' * bar_width}"))

        for eco, count in sorted_ecos:
            icon     = ECOSYSTEM_ICON.get(eco, "📦")
            label    = f"{icon} {eco}"
            filled   = round((count / max_count) * bar_width)
            bar      = cyan("█" * filled) + dim("░" * (bar_width - filled))
            pct      = 100 * count // total
            print(f"  {label:<{eco_col_w}}  {white(f'{count:>7,}')}  {bar}  {dim(f'{pct}%')}")

        print()
        print(divider())

    def _render_summary(self):
        section("SCAN SUMMARY")

        s = self.summary
        if s is None:
            print(yellow("  ⚠  No scan_summary record received — run may be incomplete."))
            print()
            return

        status   = (s.get("status") or "unknown").lower()
        run_id   = s.get("run_id", "")
        profile  = s.get("profile", "")
        scan_t   = s.get("scan_time", "")
        end_t    = s.get("end_time", "")
        dur_ms   = s.get("duration_ms")
        emitted  = s.get("package_records_emitted", 0)
        suppress = s.get("package_records_suppressed", 0)
        findings = s.get("findings_emitted", 0)
        dupes    = s.get("duplicates", 0)
        diag_ct  = s.get("diagnostics_count", 0)
        files    = s.get("files_considered", 0)
        timed_out= s.get("timed_out", False)
        err      = s.get("error", "")
        roots    = s.get("roots") or []
        counts   = s.get("counts") or {}

        st_col, st_label = STATUS_STYLE.get(status, (C.BWHITE, status.upper()))
        if timed_out and status not in ("timeout",):
            st_label += " (timed out)"

        def row(label, value, val_fn=None):
            v = val_fn(str(value)) if val_fn else str(value)
            print(f"  {dim(f'{label:<26}')}  {v}")

        row("Status",          col(st_col + C.BOLD, st_label))
        if profile:
            row("Profile",     profile)
        if run_id:
            row("Run ID",      dim(run_id))
        if scan_t:
            row("Started",     scan_t)
        if end_t:
            row("Finished",    end_t)
        if dur_ms is not None:
            secs = dur_ms / 1000
            row("Duration",    f"{secs:.2f}s  ({dur_ms:,} ms)")

        print()
        row("Packages emitted",   f"{emitted:,}")
        if suppress:
            row("Packages suppressed", f"{suppress:,}", dim)
        row("Findings emitted",   findings, yellow if findings else None)
        if dupes:
            row("Duplicates deduped", f"{dupes:,}", dim)
        row("Files considered",   f"{files:,}")
        if diag_ct:
            row("Diagnostics emitted", f"{diag_ct:,}", yellow)

        if err:
            print()
            row("Error", red(err))

        # Per-ecosystem counts from the summary (may differ from local totals)
        if counts:
            print()
            print(dim("  Counts by ecosystem (from summary):"))
            for eco, n in sorted(counts.items(), key=lambda x: -x[1]):
                icon = ECOSYSTEM_ICON.get(eco, "📦")
                print(f"    {icon} {eco:<22} {n:,}")

        # Roots scanned
        if roots:
            print()
            print(dim(f"  Roots scanned ({len(roots)}):"))
            for r in roots:
                print(f"    {dim('·')} {r.get('kind','?'):<20} {r.get('path','')}")

        # HTTP delivery stats
        http_att = s.get("http_batches_attempted")
        if http_att:
            http_ok  = s.get("http_batches_succeeded", 0)
            http_fail= s.get("http_batches_failed",    0)
            http_st  = s.get("http_last_status",       "")
            print()
            ok_s  = green(str(http_ok))
            fail_s= red(str(http_fail)) if http_fail else dim("0")
            st_s  = dim(f"  last HTTP status: {http_st}") if http_st else ""
            print(f"  {dim('HTTP delivery:')}  {http_att} batch(es) — "
                  f"{ok_s} ok, {fail_s} failed{st_s}")

        print()
        print(divider())

    # -----------------------------------------------------------------------
    # Subcommand-specific renderers
    # -----------------------------------------------------------------------

    def _render_roots(self, stdout_lines):
        """Pretty-print the roots tab-separated output."""
        section("SCAN ROOTS")
        for line in stdout_lines:
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t", 1)
            if len(parts) == 2:
                kind, path = parts
                print(f"  {cyan(f'{kind:<28}')}  {path}")
            else:
                print(f"  {line}")
        print()
        print(divider())

    def _render_selftest(self, stdout_lines, exit_code):
        """Pretty-print selftest output."""
        section("SELFTEST")
        raw = " ".join(l.strip() for l in stdout_lines if l.strip())
        if exit_code == 0:
            print(green(f"  ✓  {raw}"))
        else:
            print(red(f"  ✗  {raw or 'selftest FAILED'}"))
        print()
        print(divider())

    # -----------------------------------------------------------------------
    # Main entry
    # -----------------------------------------------------------------------

    def run(self):
        bb_path = shutil.which("bumblebee")
        if bb_path is None:
            print(red("✗  'bumblebee' not found in PATH."))
            print(dim("   Install with:  "
                      "go install github.com/perplexityai/bumblebee/cmd/bumblebee@latest"))
            return 1

        args = self.args
        subcmd = args[0] if args else ""

        # ── Header ────────────────────────────────────────────────────────
        print()
        print(col(C.BOLD + C.BYELLOW, "🐝  BUMBLEBEE SUPPLY CHAIN SCANNER"))
        print(divider())
        cmd_str = "bumblebee " + " ".join(args)
        print(dim(f"   {cmd_str}"))
        print(divider())

        # ── Run bumblebee ──────────────────────────────────────────────────
        try:
            proc = subprocess.Popen(
                [bb_path] + args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except Exception as exc:
            print(red(f"✗  Failed to launch bumblebee: {exc}"))
            return 1

        stdout_lines = []
        stderr_lines = []

        def _read_stdout():
            for line in proc.stdout:
                stdout_lines.append(line)
                if subcmd == "scan":
                    self.ingest_stdout(line)

        def _read_stderr():
            for line in proc.stderr:
                stderr_lines.append(line)
                self.ingest_stderr(line)

        t_out = threading.Thread(target=_read_stdout, daemon=True)
        t_err = threading.Thread(target=_read_stderr, daemon=True)
        t_out.start()
        t_err.start()

        # Show spinner only for scan commands in a TTY
        show_spinner = (subcmd == "scan") and sys.stderr.isatty()
        t_spin = None
        if show_spinner:
            t_spin = threading.Thread(target=self._spinner_loop, daemon=True)
            t_spin.start()

        t_out.join()
        t_err.join()
        proc.wait()
        self._done = True
        if t_spin:
            t_spin.join(timeout=0.3)

        exit_code = proc.returncode

        # ── Diagnostics (always shown if present) ─────────────────────────
        if self.diags:
            self._render_diagnostics()

        # ── Subcommand-specific output ─────────────────────────────────────
        if subcmd == "scan":
            # Security findings — most important, show first
            if self.findings or any(
                a in ("--exposure-catalog", "--findings-only") for a in args
            ):
                self._render_findings()

            # Lifecycle-script packages
            if self.lifecycle_pkgs:
                self._render_lifecycle_warning()

            # Package inventory breakdown
            self._render_inventory()

            # Final scan summary
            self._render_summary()

        elif subcmd == "roots":
            self._render_roots(stdout_lines)

        elif subcmd == "selftest":
            self._render_selftest(stdout_lines, exit_code)

        elif subcmd in ("version", "--version", "-v"):
            for line in stdout_lines:
                print(line, end="")
            for line in stderr_lines:
                print(line, end="", file=sys.stderr)

        else:
            # Unknown/future subcommand: pass through verbatim
            for line in stdout_lines:
                print(line, end="")
            for line in stderr_lines:
                print(line, end="", file=sys.stderr)

        # ── Exit status line ───────────────────────────────────────────────
        print()
        if exit_code == 0:
            print(green(f"  ✓  Done  (exit {exit_code})"))
        else:
            print(red(f"  ✗  Exited with code {exit_code}"))
        print()

        return exit_code


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    raw_args = sys.argv[1:]

    # Harness-local flags (consumed here, not forwarded)
    if "--bb-help" in raw_args:
        print(__doc__)
        sys.exit(0)

    if "--bb-raw" in raw_args:
        # Pass-through mode: forward all other args and stream raw output
        forward = [a for a in raw_args if a != "--bb-raw"]
        bb = shutil.which("bumblebee")
        if bb is None:
            print("error: bumblebee not found in PATH", file=sys.stderr)
            sys.exit(1)
        result = subprocess.run([bb] + forward)
        sys.exit(result.returncode)

    if not raw_args:
        # No args: show bumblebee's own help
        bb = shutil.which("bumblebee")
        if bb:
            result = subprocess.run([bb, "--help"])
            sys.exit(result.returncode)
        else:
            print(__doc__)
            sys.exit(0)

    harness = Harness(raw_args)
    sys.exit(harness.run())


if __name__ == "__main__":
    main()
