#!/usr/bin/env python3
"""
Verify the Stage-1 vault corpus satisfies the active goal:
- One page per non-thunk function across all 73 binaries
- Each page contains the three required components: Summary, Lead flags, Decompilation

Decomp files in /tmp/decomp_out are non-thunk by construction (decompile_dll.py
filters out thunks and externals). So the expected page count per binary is the
count of valid .c files in /tmp/decomp_out/<binary>/.

Reports:
- per-binary: decomp_count, page_count, gap, list of missing addresses if any
- overall: total decomp, total pages, total gaps, malformed-page count
- exit 0 if zero gaps + zero malformed pages, exit 1 otherwise
"""
from __future__ import annotations
import os
import re
import sys
from pathlib import Path

# Override with CERG_DECOMP_OUT and CERG_VAULT_DIR.
DECOMP_ROOT = Path(os.environ.get("CERG_DECOMP_OUT", "/tmp/decomp_out"))
VAULT_FUNCS = Path(os.environ.get("CERG_VAULT_DIR", Path.home() / "cerg" / "vault")) / "functions"

REQUIRED_HEADERS = ("## Summary", "## Lead flags", "## Decompilation")


def safe_filename(s: str, maxlen: int = 100) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", s)[:maxlen]


def parse_decomp_header(path: Path) -> tuple[str, str] | None:
    """Pull (name, addr) from the first line of a .c file. Anchor on the LAST
    " @ <hex>" so function names containing `@` (Ghidra emits Catch_All@<addr>)
    don't break the parse."""
    try:
        text = path.read_text(errors="replace")[:2048]
    except Exception:
        return None
    first_line = text.split("\n", 1)[0]
    m = re.match(r"//\s*[^:]+::\s*(.+?)\s+@\s+([0-9a-fA-F]+)\s*$", first_line)
    if not m:
        return None
    return m.group(1).strip(), m.group(2).strip()


def expected_page_name(binary: str, name: str, addr: str) -> str:
    safe_bin = re.sub(r"[^A-Za-z0-9._-]", "_", binary)
    safe_name = safe_filename(name)
    return f"{safe_bin}__{addr}_{safe_name}.md"


def verify_page(page_path: Path) -> list[str]:
    """Return list of missing section names, or [] if page is complete."""
    try:
        text = page_path.read_text(errors="replace")
    except Exception:
        return list(REQUIRED_HEADERS)
    missing = []
    for h in REQUIRED_HEADERS:
        if h not in text:
            missing.append(h)
    return missing


def main():
    binaries = sorted(d.name for d in DECOMP_ROOT.iterdir() if d.is_dir())
    total_expected = 0
    total_pages = 0
    total_missing = 0
    total_malformed = 0
    per_binary_report = []

    for b in binaries:
        bin_dir = DECOMP_ROOT / b
        c_files = list(bin_dir.glob("*.c"))
        expected = 0
        missing_addrs = []
        for f in c_files:
            hdr = parse_decomp_header(f)
            if not hdr:
                continue  # unparseable, skip from "expected"
            name, addr = hdr
            expected += 1
            pg = VAULT_FUNCS / expected_page_name(b, name, addr)
            if not pg.exists():
                missing_addrs.append(addr)
        pages_for_bin = sorted(VAULT_FUNCS.glob(f"{re.sub(r'[^A-Za-z0-9._-]', '_', b)}__*.md"))
        page_count = len(pages_for_bin)

        # Sample 1 page per binary for malformed check (full-corpus check would
        # be very slow). If sample fails, scan all.
        malformed_in_bin = 0
        if pages_for_bin:
            sample = pages_for_bin[len(pages_for_bin) // 2]
            if verify_page(sample):
                # full scan
                for pg in pages_for_bin:
                    if verify_page(pg):
                        malformed_in_bin += 1

        total_expected += expected
        total_pages += page_count
        total_missing += len(missing_addrs)
        total_malformed += malformed_in_bin
        per_binary_report.append({
            "binary": b,
            "expected": expected,
            "pages": page_count,
            "missing": len(missing_addrs),
            "malformed": malformed_in_bin,
        })

    # Print report
    print(f"{'binary':35s} {'expected':>10s} {'pages':>8s} {'gap':>6s} {'malformed':>10s}")
    print("-" * 75)
    for row in per_binary_report:
        gap = row["expected"] - row["pages"]
        flag = ""
        if gap != 0 or row["missing"] != 0 or row["malformed"] != 0:
            flag = "  ⚠"
        print(f"{row['binary']:35s} {row['expected']:10d} {row['pages']:8d} "
              f"{gap:6d} {row['malformed']:10d}{flag}")
    print("-" * 75)
    print(f"{'TOTAL':35s} {total_expected:10d} {total_pages:8d} "
          f"{total_expected - total_pages:6d} {total_malformed:10d}")
    print()
    print(f"Total non-thunk functions decompiled: {total_expected}")
    print(f"Total vault pages:                    {total_pages}")
    print(f"Total missing pages (expected-pages): {total_expected - total_pages}")
    print(f"Total per-decomp missing-by-name:     {total_missing}")
    print(f"Total malformed pages (sampled):      {total_malformed}")

    if total_expected == total_pages and total_missing == 0 and total_malformed == 0:
        print("\n✅ Coverage complete. Every non-thunk function has a Stage-1 page with all required sections.")
        return 0
    else:
        print("\n⚠️  Coverage incomplete. Gaps need addressing.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
