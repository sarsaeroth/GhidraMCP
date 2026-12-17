#!/usr/bin/env python3
"""
Catch any .c files in /tmp/decomp_out/ that don't have a corresponding vault
page, parse with the corrected regex (handles Catch_All@<addr>-style names),
and generate pages for them.

Run AFTER gen_stage1_pages.py completes, to fill any remaining gaps.
"""
from __future__ import annotations
import re
import time
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent))
from gen_stage1_pages import (  # noqa: E402
    parse_header, scan_leads, name_tags, summarize, safe_filename,
    VAULT_FUNCS, DECOMP_ROOT, TODAY
)


def expected_page_name(binary: str, name: str, addr: str) -> str:
    safe_bin = re.sub(r"[^A-Za-z0-9._-]", "_", binary)
    safe_name = safe_filename(name)
    return f"{safe_bin}__{addr}_{safe_name}.md"


def main():
    VAULT_FUNCS.mkdir(parents=True, exist_ok=True)
    binaries = sorted(d.name for d in DECOMP_ROOT.iterdir() if d.is_dir())
    t0 = time.time()
    total_fixed = 0
    total_still_bad = 0
    for b in binaries:
        bin_dir = DECOMP_ROOT / b
        c_files = list(bin_dir.glob("*.c"))
        fixed_for_bin = 0
        still_bad = 0
        for f in c_files:
            try:
                text = f.read_text(errors="replace")
            except Exception:
                still_bad += 1
                continue
            name, addr, sig = parse_header(text)
            if not name or not addr:
                still_bad += 1
                continue
            pg = VAULT_FUNCS / expected_page_name(b, name, addr)
            if pg.exists():
                continue
            # Build the page using the same template as gen_stage1_pages
            lines = text.splitlines()
            body_start = 0
            for i, line in enumerate(lines[:10]):
                if line.startswith("//"):
                    body_start = i + 1
                else:
                    break
            body = "\n".join(lines[body_start:]).strip()

            leads = scan_leads(body)
            tags = name_tags(name)
            summary = summarize(name, sig, body, tags)

            safe_bin = re.sub(r"[^A-Za-z0-9._-]", "_", b)
            fm_tags = ["function", "stage1", safe_bin] + tags + [
                cwe for _, cwe in leads if not cwe.startswith("INFO-")
            ]
            seen: set[str] = set()
            fm_tags = [t for t in fm_tags if not (t in seen or seen.add(t))]

            lead_block = (
                "\n".join(f"- `{label}` ({cwe})" for label, cwe in leads)
                or "_(no heuristic-detected leads)_"
            )

            out = []
            out.append("---")
            out.append(f"tags: {fm_tags}")
            out.append(f"binary: {b}")
            out.append(f"function: {name}")
            out.append(f"address: 0x{addr}")
            out.append(f"date_documented: {TODAY}")
            out.append("stage: 1")
            out.append("source: heuristic-stage1-fixup")
            out.append("---")
            out.append("")
            out.append(f"# {b} :: `{name}` @ 0x{addr}")
            out.append("")
            out.append("## Summary")
            out.append("")
            out.append(summary)
            out.append("")
            out.append("## Signature")
            out.append("")
            out.append("```c")
            out.append(sig if sig else "(no signature recovered)")
            out.append("```")
            out.append("")
            out.append("## Lead flags")
            out.append("")
            out.append(lead_block)
            out.append("")
            out.append("## Decompilation")
            out.append("")
            out.append("```c")
            out.append(body)
            out.append("```")
            out.append("")

            pg.write_text("\n".join(out))
            fixed_for_bin += 1

        if fixed_for_bin or still_bad:
            print(f"[{b}] fixed={fixed_for_bin} still_unparseable={still_bad}")
        total_fixed += fixed_for_bin
        total_still_bad += still_bad

    print(f"\ntotal: fixed={total_fixed} still_unparseable={total_still_bad}  "
          f"{time.time()-t0:.0f}s")
    print(f"vault/functions/ now has "
          f"{sum(1 for _ in VAULT_FUNCS.glob('*.md'))} pages")


if __name__ == "__main__":
    main()
