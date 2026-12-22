#!/usr/bin/env python3
"""
Builds SentinelDroid's binary Bloom filter database (`sentinel_hashes.sntl`)
matching SentinelBloomFilter.kt byte-for-byte:
  - Magic: 4 bytes ("SNTL")
  - Version: uint32/int32 big-endian (1)
  - bitCount: int32 big-endian
  - hashCount (k): int32 big-endian
  - itemCount: int32 big-endian
  - byteLen: int32 big-endian
  - bits: raw byte array (LSB-first per byte: 1 << (idx & 7))
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import struct
import sys
import urllib.request
from pathlib import Path

MAGIC = b"SNTL"
FORMAT_VERSION = 1
USER_AGENT = "SentinelDroid-DB-Builder/1.0"

# Always include harmless industry-standard EICAR self-test hashes
BUILTIN_TEST_HASHES = [
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",  # SHA-256
    "3395856ce81f2b7382dee72602f798b642f14140",                          # SHA-1
    "44d88612fea8a8f36de82e1278abb02f",                                  # MD5
]

HEX_HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")
DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")

DOMAIN_FEEDS = [
    "https://urlhaus.abuse.ch/downloads/hostfile/",
    "https://phishing.army/download/phishing_army_blocklist.txt",
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
]


def fetch_text(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def extract_domain(raw: str) -> str | None:
    line = raw.split("#", 1)[0].strip().lower()
    if not line:
        return None
    if line.startswith(("0.0.0.0 ", "127.0.0.1 ", "0.0.0.0\t", "127.0.0.1\t")):
        parts = line.split()
        if len(parts) < 2:
            return None
        line = parts[1].strip()
    line = line.rstrip(".")
    if line in ("localhost", "local") or not (4 <= len(line) <= 253):
        return None
    if not DOMAIN_RE.match(line):
        return None
    return line


class SentinelBloomFilter:
    def __init__(self, expected_insertions: int, false_positive_rate: float = 0.001) -> None:
        n = max(100, expected_insertions)
        p = min(0.1, max(0.00001, false_positive_rate))
        m = int(math.ceil((-n * math.log(p)) / (math.log(2.0) ** 2)))
        m = max(1024, min(64 * 1024 * 1024, m))
        k = int(math.ceil((m / float(n)) * math.log(2.0)))
        k = max(2, min(16, k))
        byte_len = (m + 7) // 8
        self.bit_count = byte_len * 8
        self.hash_count = k
        self.bits = bytearray(byte_len)
        self.item_count = 0

    @staticmethod
    def _hash_pair(value: str) -> tuple[int, int]:
        digest = hashlib.sha256(value.encode("utf-8")).digest()
        h1 = int.from_bytes(digest[0:8], "big", signed=False) & 0x7FFFFFFFFFFFFFFF
        h2 = (int.from_bytes(digest[8:16], "big", signed=False) & 0x7FFFFFFFFFFFFFFF) | 1
        return h1, h2

    def add(self, value: str) -> None:
        norm = value.strip().lower()
        if not norm:
            return
        h1, h2 = self._hash_pair(norm)
        bc = self.bit_count
        for i in range(self.hash_count):
            idx = ((h1 + i * h2) % bc + bc) % bc
            byte_idx = idx >> 3
            bit_mask = 1 << (idx & 7)
            self.bits[byte_idx] |= bit_mask
        self.item_count += 1

    def might_contain(self, value: str) -> bool:
        norm = value.strip().lower()
        if not norm:
            return False
        h1, h2 = self._hash_pair(norm)
        bc = self.bit_count
        for i in range(self.hash_count):
            idx = ((h1 + i * h2) % bc + bc) % bc
            byte_idx = idx >> 3
            bit_mask = 1 << (idx & 7)
            if (self.bits[byte_idx] & bit_mask) == 0:
                return False
        return True

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as f:
            f.write(MAGIC)
            f.write(struct.pack(">iiiii", FORMAT_VERSION, self.bit_count, self.hash_count, self.item_count, len(self.bits)))
            f.write(self.bits)


def collect_hashes(repo_root: Path) -> list[str]:
    hashes = set(BUILTIN_TEST_HASHES)
    # Optional user-maintained hash list inside the repository
    custom_file = repo_root / "custom_hashes.txt"
    if custom_file.exists():
        for raw in custom_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = raw.split("#", 1)[0].strip().lower()
            if HEX_HASH_RE.match(clean):
                hashes.add(clean)
    return sorted(hashes)


def collect_domains(max_domains: int = 250_000) -> list[str]:
    domains: set[str] = set()
    for url in DOMAIN_FEEDS:
        if len(domains) >= max_domains:
            break
        try:
            text = fetch_text(url)
            added = 0
            for raw in text.splitlines():
                if len(domains) >= max_domains:
                    break
                d = extract_domain(raw)
                if d and d not in domains:
                    domains.add(d)
                    added += 1
            print(f"[OK] {url}: +{added} domains")
        except Exception as exc:
            print(f"[WARN] {url}: {exc}", file=sys.stderr)
    return sorted(domains)


def main() -> int:
    repo_root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("dist-threat-db")
    skip_network = os.environ.get("SKIP_NETWORK") == "1"

    hashes = collect_hashes(repo_root)
    expected = max(1024, len(hashes) * 2)
    bf = SentinelBloomFilter(expected_insertions=expected, false_positive_rate=0.0005)
    for h in hashes:
        bf.add(h)

    bloom_path = out_dir / "sentinel_hashes.sntl"
    bf.save(bloom_path)

    # Self-check every EICAR test hash
    for h in BUILTIN_TEST_HASHES:
        assert bf.might_contain(h), f"Self-test failed for {h}"

    print(f"[OK] Wrote {bloom_path}: {bf.item_count} hashes, {len(bf.bits)} bytes, k={bf.hash_count}")

    if not skip_network:
        domains = collect_domains()
        domains_path = out_dir / "threat_domains_bundle.txt"
        domains_path.write_text("\n".join(domains) + "\n", encoding="utf-8")
        print(f"[OK] Wrote {domains_path}: {len(domains)} domains")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
