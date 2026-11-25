#!/usr/bin/env python3
"""
Æ1 Local Wallet Recovery Scanner
--------------------------------
Scans only the directories you give it for:
  - BIP-39 seed phrases (12 / 18 / 24 words)
  - wallet.dat / keystore files
  - Private keys (hex / WIF-like)
  - Common wallet app data folders

This is strictly for recovering YOUR OWN forgotten material.
Do not point it at other people’s drives or accounts.
"""

import os
import re
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DEFAULT_HIGH_PROB = [
    str(Path.home() / "Documents"),
    str(Path.home() / "Downloads"),
    str(Path.home() / "Desktop"),
    str(Path.home() / "Pictures"),
    str(Path.home() / "OneDrive"),
    str(Path.home() / "Dropbox"),
    str(Path.home() / "Google Drive"),
    str(Path.home() / "Library" / "Application Support"),   # macOS
    str(Path.home() / "AppData" / "Roaming"),               # Windows
    str(Path.home() / "AppData" / "Local"),
    str(Path.home() / ".bitcoin"),
    str(Path.home() / ".electrum"),
    str(Path.home() / ".ethereum"),
    str(Path.home() / "wallet"),
    str(Path.home() / "Wallets"),
]

INTERESTING_EXTENSIONS = {
    ".txt", ".md", ".csv", ".json", ".log", ".bak", ".old",
    ".dat", ".wallet", ".key", ".keys", ".seed", ".mnemonic",
    ".pdf", ".docx", ".rtf", ".eml", ".mbox", ".html", ".htm"
}

WALLET_FILENAMES = {
    "wallet.dat", "wallet.json", "keystore", "utc--",
    "seed.txt", "mnemonic.txt", "recovery.txt", "backup.txt"
}

# Small sample of BIP-39 words for quick filtering.
# For better accuracy, replace this with the full 2048-word English list.
BIP39_SAMPLE = {
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
    "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
    "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
    "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
    "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album",
    "alcohol", "alert", "alien", "all", "alley", "allow", "almost", "alone",
    "alpha", "already", "also", "alter", "always", "amateur", "amazing", "among",
    "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "angry",
    "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april",
    "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor",
    "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artist",
    "artwork", "ask", "aspect", "assault", "asset", "assist", "assume", "asthma",
    "athlete", "atom", "attack", "attend", "attitude", "attract", "auction", "audit",
    "august", "aunt", "author", "auto", "autumn", "average", "avocado", "avoid",
    "awake", "aware", "away", "awesome", "awful", "awkward", "axis", "baby",
}

SEED_LENGTHS = {12, 15, 18, 21, 24}

# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

def is_potential_seed(text: str) -> list[str]:
    candidates = []
    text = text.lower().replace("\n", " ").replace(",", " ").replace(".", " ")
    words = re.findall(r"[a-z]+", text)

    for length in SEED_LENGTHS:
        for i in range(len(words) - length + 1):
            phrase = words[i:i + length]
            matches = sum(1 for w in phrase if w in BIP39_SAMPLE)
            if matches >= length * 0.65:
                candidates.append(" ".join(phrase))
    return candidates


def is_potential_privkey(text: str) -> list[str]:
    found = []
    # 64-character hex private key
    for m in re.finditer(r"\b[0-9a-fA-F]{64}\b", text):
        found.append(m.group(0))
    # WIF format (starts with 5, K or L)
    for m in re.finditer(r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b", text):
        found.append(m.group(0))
    return found


def scan_file(path: Path) -> dict:
    result = {
        "path": str(path),
        "seeds": [],
        "keys": [],
        "wallet_file": False
    }

    name = path.name.lower()
    if (name in WALLET_FILENAMES or
        any(name.startswith(p) for p in ("utc--", "keystore"))):
        result["wallet_file"] = True

    try:
        if path.stat().st_size > 20_000_000:   # skip files > 20 MB
            return result
    except OSError:
        return result

    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
        result["seeds"] = is_potential_seed(text)
        result["keys"]  = is_potential_privkey(text)
    except Exception:
        pass

    if result["seeds"] or result["keys"] or result["wallet_file"]:
        return result
    return {}


def walk_and_scan(root: Path, max_workers: int = 8) -> list[dict]:
    findings = []
    files_to_scan = []

    for dirpath, dirnames, filenames in os.walk(root):
        # Skip noisy / system directories
        dirnames[:] = [d for d in dirnames if d not in {
            ".git", "node_modules", "__pycache__", ".cache",
            "Library/Caches", "AppData/Local/Temp",
            "Windows", "System Volume Information", "$Recycle.Bin"
        }]

        for fname in filenames:
            p = Path(dirpath) / fname
            if (p.suffix.lower() in INTERESTING_EXTENSIONS or
                fname.lower() in WALLET_FILENAMES):
                files_to_scan.append(p)

    print(f"  → {len(files_to_scan)} candidate files under {root}")

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_file, f): f for f in files_to_scan}
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                findings.append(res)

    return findings


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="Æ1 Local Wallet Recovery Scanner – own files only"
    )
    parser.add_argument(
        "paths", nargs="*", default=[str(Path.home())],
        help="Directories to scan (default: your home folder)"
    )
    parser.add_argument(
        "--expand", action="store_true",
        help="If primary scan finds nothing strong, also search high-probability locations"
    )
    parser.add_argument(
        "--workers", type=int, default=8,
        help="Number of parallel workers (default 8)"
    )
    args = parser.parse_args()

    print("=" * 64)
    print("Æ1 Local Wallet Recovery Scanner")
    print("Only scans folders you own. No network. No spending.")
    print("=" * 64)

    all_findings = []
    scanned = set()

    # Primary scan
    for p in args.paths:
        root = Path(p).expanduser().resolve()
        if not root.exists():
            print(f"[skip] {root} does not exist")
            continue
        print(f"\nPrimary scan: {root}")
        findings = walk_and_scan(root, args.workers)
        all_findings.extend(findings)
        scanned.add(str(root))

    # Expand only if requested and nothing strong was found
    strong_hits = [
        f for f in all_findings
        if f.get("seeds") or f.get("keys") or f.get("wallet_file")
    ]

    if args.expand and not strong_hits:
        print("\nNo strong hits in primary locations. Expanding search...")
        for loc in DEFAULT_HIGH_PROB:
            root = Path(loc).expanduser()
            if str(root) in scanned or not root.exists():
                continue
            print(f"\nExpanding: {root}")
            findings = walk_and_scan(root, args.workers)
            all_findings.extend(findings)

    # Report
    print("\n" + "=" * 64)
    print("RESULTS")
    print("=" * 64)

    if not all_findings:
        print("No candidate seed phrases, private keys, or wallet files found.")
        return

    for f in all_findings:
        print(f"\nFile: {f['path']}")
        if f.get("wallet_file"):
            print("  • Possible wallet/keystore file")
        for seed in f.get("seeds", []):
            print(f"  • Possible seed phrase ({len(seed.split())} words):")
            print(f"      {seed}")
        for key in f.get("keys", []):
            print(f"  • Possible private key: {key[:12]}...{key[-8:]}")

    print("\nDone. Review any hits carefully on an offline machine.")
    print("Never paste seed phrases or private keys into websites or online tools.")


if __name__ == "__main__":
    main()
