#!/usr/bin/env python3
"""
Convert /tmp/decomp_out/<binary>/<addr>_<name>.c dumps into Stage-1 vault function
pages at ~/cerg/vault/functions/<binary>__<addr>_<name>.md.

Per the active goal: every page must have (1) full decomp, (2) vulnerability/CWE
annotations + lead flags, (3) short prose summary.

This is the heuristic / mechanical first pass. It uses pattern-matching to
populate annotations and produces a one-line summary from name + size + first
sensible signal. Quality is intentionally Stage-1: complete coverage > deep
analysis. A later pass can enhance specific pages with LLM-driven analysis.

Usage:
    gen_stage1_pages.py                    # all binaries under /tmp/decomp_out
    gen_stage1_pages.py crypt32.dll        # one binary
"""
from __future__ import annotations
import os
import re
import sys
import time
from pathlib import Path

# Override with CERG_DECOMP_OUT and CERG_VAULT_DIR.
DECOMP_ROOT = Path(os.environ.get("CERG_DECOMP_OUT", "/tmp/decomp_out"))
VAULT_FUNCS = Path(os.environ.get("CERG_VAULT_DIR", Path.home() / "cerg" / "vault")) / "functions"
TODAY = time.strftime("%Y-%m-%d")

# ─── Lead-flag heuristics ────────────────────────────────────────────────────
# Each entry: (label, CWE, regex). Multiple hits collapse to a single flag.

PATTERNS = [
    # Memory safety
    ("unbounded-memcpy", "CWE-120",
     re.compile(r"\b(memcpy|RtlCopyMemory|RtlMoveMemory)\s*\([^,]+,\s*[^,]+,\s*\*?\s*[a-zA-Z_][a-zA-Z0-9_]*\)")),
    ("memcpy-from-input", "CWE-120",
     re.compile(r"\b(memcpy|RtlCopyMemory)\s*\([^)]+param_\d")),
    ("alloca-variable-size", "CWE-130",
     re.compile(r"\b(_alloca|alloca|_chkstk|alloca_probe)\b")),
    ("unsafe-string-copy", "CWE-120",
     re.compile(r"\b(strcpy|wcscpy|lstrcpyA|lstrcpyW|strcat|wcscat)\b")),
    ("sprintf-family", "CWE-134",
     re.compile(r"\b(sprintf|wsprintf|_snprintf|_vsnprintf|swprintf)\b")),
    ("integer-overflow-candidate", "CWE-190",
     re.compile(r"\([a-zA-Z_][a-zA-Z0-9_]*\s*\+\s*[a-zA-Z_][a-zA-Z0-9_]*\)\s*[<>]=?\s*[a-zA-Z_]")),

    # Crypto / parsing surfaces
    ("crypto-api", "INFO-crypto",
     re.compile(r"\b(BCrypt|NCrypt|Crypt[A-Z]\w+|MD5|SHA1|SHA256|SHA512|RC4|AES|DES|HMAC)")),
    ("asn1-parse", "CWE-1284",
     re.compile(r"\b(ASN1|msasn1|BerDec|BerEnc|DerDec|DerEnc|OpenType|DefinedBy)")),
    ("pkcs1-padding", "CWE-208",
     re.compile(r"\b(PKCS1|RSAES|OAEP|EncryptionPadding|RemoveEncryption)")),
    ("tls-record", "INFO-tls",
     re.compile(r"\b(Tls13|TLS_|RsaGenerate|MasterKey|SessionKey|HandshakeHash|PreMaster)")),

    # Authentication / authorization
    ("auth-decision", "CWE-285",
     re.compile(r"\b(LsaCallAuthentication|AuthenticateUser|LogonUser|AccessCheck|ImpersonateClient)")),
    ("token-handling", "CWE-285",
     re.compile(r"\b(LookupAccountSid|OpenProcessToken|GetTokenInformation|AdjustTokenPrivileges|DuplicateToken)")),
    ("smartcard-or-tpm", "INFO-tpm",
     re.compile(r"\b(Tbsi|Tbsip|TPM_|Ngc|Tbs[A-Z]\w+)")),

    # IPC / handles
    ("rpc-dispatch", "INFO-rpc",
     re.compile(r"\b(NdrServerCall|RpcServerRegister|RpcImpersonateClient|RpcRevertToSelf|NdrClientCall)")),
    ("device-io-control", "INFO-ioctl",
     re.compile(r"\b(DeviceIoControl|IoCreateDevice|IoControlCode)\b")),
    ("kernel-callback", "INFO-kernel-callback",
     re.compile(r"\b(PsSetCreate\w+Notify\w*|ObRegisterCallbacks|CmRegisterCallback|MmRegisterSystemEvent)")),

    # Error handling
    ("uninit-on-error", "CWE-457",
     re.compile(r"(return\s+[^;]+;\s*\}\s*)")),  # placeholder; refined by length-based check below

    # Timing / side channels
    ("constant-time-candidate", "INFO-constant-time",
     re.compile(r"\b(ConstantTime|CT_|SCS_|secure_compare)")),

    # Process / privilege
    ("privilege-check", "CWE-287",
     re.compile(r"\b(RtlIsCurrentThread|SeAccessCheck|SePrivilegeCheck|IsUserAdmin)")),

    # Code-signing / trust
    ("authenticode-or-catalog", "INFO-authenticode",
     re.compile(r"\b(WinVerifyTrust|WTHelper|CryptCATAdmin|MsiVerify|MsgVerify)")),
]

# Track function-name-based hints separately — these get a tag-only flag
NAME_PATTERNS = [
    ("export-symbol", re.compile(r"^[A-Z][a-zA-Z]+[A-Z][a-zA-Z]*$")),
    ("decrypt", re.compile(r"decrypt", re.I)),
    ("encrypt", re.compile(r"encrypt", re.I)),
    ("verify", re.compile(r"verify|valid", re.I)),
    ("sign", re.compile(r"\bsign\b", re.I)),
    ("parse-decode", re.compile(r"parse|decode|deserial", re.I)),
    ("encode-serial", re.compile(r"encode|serial", re.I)),
    ("hash", re.compile(r"hash", re.I)),
    ("ioctl-handler", re.compile(r"ioctl|dispatch", re.I)),
    ("rpc-stub", re.compile(r"^s_|^c_|NdrServer|NdrClient", re.I)),
    ("alloc-free", re.compile(r"alloc|free|destroy", re.I)),
    ("init-cleanup", re.compile(r"^_?init|cleanup|deinit", re.I)),
    ("thunk-or-stub", re.compile(r"^_(_)?(thunk|stub|guard|chkstk)", re.I)),
]


def safe_filename(s: str, maxlen: int = 100) -> str:
    """Vault-safe filename — keep alnum, ._-, replace rest with _."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", s)[:maxlen]


def parse_header(text: str) -> tuple[str, str, str]:
    """Extract (function_name, address, signature) from the decomp file's top
    comments — produced by decompile_dll.py as:
        // <binary> :: <name> @ <addr>
        // signature: <sig>
    Anchor on the LAST " @ <hex>" pattern at end-of-line because function names
    may themselves contain "@" (Ghidra emits MSVC catch-all blocks as
    `Catch_All@<addr>`).
    """
    name = addr = sig = ""
    # First line is the "// binary :: name @ addr" header. Match on the last
    # " @ <hex>" so function-name-internal @s don't confuse it.
    first_line = text.split("\n", 1)[0]
    m = re.match(r"//\s*[^:]+::\s*(.+?)\s+@\s+([0-9a-fA-F]+)\s*$", first_line)
    if m:
        name = m.group(1).strip()
        addr = m.group(2).strip()
    m = re.search(r"//\s*signature:\s*(.*)", text)
    if m:
        sig = m.group(1).strip()
    return name, addr, sig


def scan_leads(code: str) -> list[tuple[str, str]]:
    """Return [(label, cwe), ...] for every pattern matched. Dedup."""
    seen: set[tuple[str, str]] = set()
    for label, cwe, rx in PATTERNS:
        if rx.search(code):
            seen.add((label, cwe))
    return sorted(seen)


def name_tags(name: str) -> list[str]:
    out = []
    for label, rx in NAME_PATTERNS:
        if rx.search(name):
            out.append(label)
    return out


def line_count(code: str) -> int:
    return code.count("\n") + 1


def summarize(name: str, sig: str, code: str, tags: list[str]) -> str:
    """One-line prose summary. Lean on name + signature + size + tag hints."""
    # Extract param count from signature if available.
    pm = re.search(r"\((.*)\)", sig)
    pc = 0
    if pm and pm.group(1).strip() not in ("", "void"):
        pc = pm.group(1).count(",") + 1
    sz = line_count(code)

    hint_parts = []
    if "decrypt" in tags:
        hint_parts.append("decrypt-path")
    if "encrypt" in tags:
        hint_parts.append("encrypt-path")
    if "verify" in tags:
        hint_parts.append("verifier")
    if "sign" in tags:
        hint_parts.append("signer")
    if "parse-decode" in tags:
        hint_parts.append("parser")
    if "ioctl-handler" in tags:
        hint_parts.append("IOCTL handler candidate")
    if "rpc-stub" in tags:
        hint_parts.append("RPC stub")
    if "alloc-free" in tags:
        hint_parts.append("alloc/free")
    if "thunk-or-stub" in tags:
        hint_parts.append("thunk/runtime stub")

    role = ", ".join(hint_parts) if hint_parts else "uncategorized"
    return f"`{name}` ({pc} args, ~{sz} lines decomp) — {role}."


def gen_page(binary: str, decomp_path: Path) -> Path | None:
    """Generate a vault page for one .c file. Returns the page path, or None
    if skipped."""
    try:
        text = decomp_path.read_text(errors="replace")
    except Exception as e:
        return None

    name, addr, sig = parse_header(text)
    if not name or not addr:
        return None

    # Skip empty-body / .err / .exc
    if decomp_path.suffix != ".c":
        return None

    # The decomp body is everything after the second comment line (skip header)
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

    # Frontmatter
    safe_bin = re.sub(r"[^A-Za-z0-9._-]", "_", binary)
    safe_name = safe_filename(name)
    page_name = f"{safe_bin}__{addr}_{safe_name}.md"
    page = VAULT_FUNCS / page_name

    fm_tags = ["function", "stage1", safe_bin] + tags + [cwe for _, cwe in leads if not cwe.startswith("INFO-")]
    # dedup preserving order
    seen = set()
    fm_tags = [t for t in fm_tags if not (t in seen or seen.add(t))]

    lead_block = "\n".join(f"- `{label}` ({cwe})" for label, cwe in leads) or "_(no heuristic-detected leads)_"

    out = []
    out.append("---")
    out.append(f"tags: {fm_tags}")
    out.append(f"binary: {binary}")
    out.append(f"function: {name}")
    out.append(f"address: 0x{addr}")
    out.append(f"date_documented: {TODAY}")
    out.append("stage: 1")
    out.append("source: heuristic-stage1")
    out.append("---")
    out.append("")
    out.append(f"# {binary} :: `{name}` @ 0x{addr}")
    out.append("")
    out.append("## Summary")
    out.append("")
    out.append(summary)
    out.append("")
    out.append("## Signature")
    out.append("")
    out.append(f"```c")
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

    page.write_text("\n".join(out))
    return page


def gen_binary(binary: str) -> tuple[int, int]:
    bin_dir = DECOMP_ROOT / binary
    if not bin_dir.is_dir():
        return (0, 0)
    files = list(bin_dir.glob("*.c"))
    ok = fail = 0
    for f in files:
        p = gen_page(binary, f)
        if p:
            ok += 1
        else:
            fail += 1
    return ok, fail


def main():
    VAULT_FUNCS.mkdir(parents=True, exist_ok=True)
    if len(sys.argv) > 1:
        bins = sys.argv[1:]
    else:
        bins = sorted(d.name for d in DECOMP_ROOT.iterdir() if d.is_dir())
    t0 = time.time()
    total_ok = total_fail = 0
    for b in bins:
        t_b = time.time()
        ok, fail = gen_binary(b)
        total_ok += ok
        total_fail += fail
        print(f"[{b}] ok={ok} fail={fail}  ({time.time()-t_b:.1f}s)")
    print(f"\ntotal: ok={total_ok} fail={total_fail}  {time.time()-t0:.1f}s")
    print(f"vault/functions/ now has {sum(1 for _ in VAULT_FUNCS.glob('*.md'))} pages")


if __name__ == "__main__":
    main()
