#!/usr/bin/env python3
"""
Builds SentinelDroid's binary Bloom filter database (`sentinel_hashes.sntl`)
matching SentinelBloomFilter.kt byte-for-byte:
  - Magic: 4 bytes ("SNTL")
  - Version: int32 big-endian (1)
  - bitCount: int32 big-endian
  - hashCount (k): int32 big-endian
  - itemCount: int32 big-endian
  - byteLen: int32 big-endian
  - bits: raw byte array (LSB-first per byte: 1 << (idx & 7))
"""
from __future__ import annotations

import argparse
import hashlib
import math
import os
import re
import struct
import sys
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"SNTL"
FORMAT_VERSION = 1
USER_AGENT = "SentinelDroid-DB-Builder/1.0"
DEFAULT_CUSTOM_HASHES_FILE = "custom_hashes.txt"
DEFAULT_OUTPUT_DIR = "dist-threat-db"
DEFAULT_REQUEST_TIMEOUT_SECONDS = 30
DEFAULT_MAX_DOMAINS = 250_000
DEFAULT_BLOOM_FP_RATE = 0.0005
MIN_BLOOM_CAPACITY = 1024

MIN_EXPECTED_ITEMS = 100
MIN_FP_RATE = 0.00001
MAX_FP_RATE = 0.1
MIN_BIT_COUNT = 1024
MAX_BIT_COUNT = 64 * 1024 * 1024
MIN_HASH_COUNT = 2
MAX_HASH_COUNT = 16
BITS_PER_BYTE = 8
BIT_INDEX_MASK = 7
INT63_MASK = (1 << 63) - 1

MIN_DOMAIN_LENGTH = 4
MAX_DOMAIN_LENGTH = 253
LOOPBACK_PREFIXES = ("0.0.0.0 ", "127.0.0.1 ", "0.0.0.0\t", "127.0.0.1\t")
IGNORED_DOMAINS = frozenset({"localhost", "local"})

BUILTIN_TEST_HASHES = (
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",  # SHA-256
    "3395856ce81f2b7382dee72602f798b642f14140",                          # SHA-1
    "44d88612fea8a8f36de82e1278abb02f",                                  # MD5
)

HEX_HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")
DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")

DOMAIN_FEEDS = (
    "https://urlhaus.abuse.ch/downloads/hostfile/",
    "https://phishing.army/download/phishing_army_blocklist.txt",
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
)


@dataclass(frozen=True)
class BuildConfig:
    repo_root: Path
    output_dir: Path
    should_fetch_domains: bool
    custom_hashes_filename: str = DEFAULT_CUSTOM_HASHES_FILE
    max_domains: int = DEFAULT_MAX_DOMAINS
    fp_rate: float = DEFAULT_BLOOM_FP_RATE


def _normalize_line(raw: str) -> str:
    return raw.split("#", 1)[0].strip().lower()


def _is_valid_domain(domain: str) -> bool:
    if domain in IGNORED_DOMAINS:
        return False
    if not (MIN_DOMAIN_LENGTH <= len(domain) <= MAX_DOMAIN_LENGTH):
        return False
    return bool(DOMAIN_RE.match(domain))


def fetch_text(url: str, timeout: int = DEFAULT_REQUEST_TIMEOUT_SECONDS) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="ignore")


def extract_domain(raw: str) -> str | None:
    line = _normalize_line(raw)
    if not line:
        return None
    if line.startswith(LOOPBACK_PREFIXES):
        parts = line.split()
        if len(parts) < 2:
            return None
        line = parts[1].strip()
    domain = line.rstrip(".")
    return domain if _is_valid_domain(domain) else None


class SentinelBloomFilter:
    def __init__(self, expected_insertions: int, false_positive_rate: float = 0.001) -> None:
        item_capacity = max(MIN_EXPECTED_ITEMS, expected_insertions)
        clamped_fp_rate = min(MAX_FP_RATE, max(MIN_FP_RATE, false_positive_rate))
        raw_bit_count = int(math.ceil((-item_capacity * math.log(clamped_fp_rate)) / (math.log(2.0) ** 2)))
        bounded_bit_count = max(MIN_BIT_COUNT, min(MAX_BIT_COUNT, raw_bit_count))
        raw_hash_count = int(math.ceil((bounded_bit_count / float(item_capacity)) * math.log(2.0)))

        byte_length = (bounded_bit_count + BIT_INDEX_MASK) // BITS_PER_BYTE
        self.bit_count = byte_length * BITS_PER_BYTE
        self.hash_count = max(MIN_HASH_COUNT, min(MAX_HASH_COUNT, raw_hash_count))
        self.bits = bytearray(byte_length)
        self.item_count = 0

    @staticmethod
    def _hash_pair(value: str) -> tuple[int, int]:
        digest = hashlib.sha256(value.encode("utf-8")).digest()
        primary = int.from_bytes(digest[0:8], "big", signed=False) & INT63_MASK
        secondary = (int.from_bytes(digest[8:16], "big", signed=False) & INT63_MASK) | 1
        return primary, secondary

    def _iter_bit_positions(self, value: str) -> Iterator[tuple[int, int]]:
        primary, secondary = self._hash_pair(value)
        for index in range(self.hash_count):
            bit_index = (primary + index * secondary) % self.bit_count
            yield bit_index >> 3, 1 << (bit_index & BIT_INDEX_MASK)

    def add(self, value: str) -> None:
        normalized = value.strip().lower()
        if not normalized:
            return
        for byte_index, bit_mask in self._iter_bit_positions(normalized):
            self.bits[byte_index] |= bit_mask
        self.item_count += 1

    def might_contain(self, value: str) -> bool:
        normalized = value.strip().lower()
        if not normalized:
            return False
        return all(
            (self.bits[byte_index] & bit_mask) != 0
            for byte_index, bit_mask in self._iter_bit_positions(normalized)
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        header = struct.pack(
            ">iiiii",
            FORMAT_VERSION,
            self.bit_count,
            self.hash_count,
            self.item_count,
            len(self.bits),
        )
        with path.open("wb") as handle:
            handle.write(MAGIC)
            handle.write(header)
            handle.write(self.bits)


def collect_hashes(repo_root: Path, filename: str = DEFAULT_CUSTOM_HASHES_FILE) -> list[str]:
    hashes = set(BUILTIN_TEST_HASHES)
    custom_file = repo_root / filename
    if custom_file.exists():
        for raw in custom_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            candidate = _normalize_line(raw)
            if HEX_HASH_RE.match(candidate):
                hashes.add(candidate)
    return sorted(hashes)


def build_bloom_filter(hashes: list[str], fp_rate: float = DEFAULT_BLOOM_FP_RATE) -> SentinelBloomFilter:
    capacity = max(MIN_BLOOM_CAPACITY, len(hashes) * 2)
    bloom_filter = SentinelBloomFilter(expected_insertions=capacity, false_positive_rate=fp_rate)
    for file_hash in hashes:
        bloom_filter.add(file_hash)
    return bloom_filter


def verify_builtin_hashes(bloom_filter: SentinelBloomFilter) -> None:
    for test_hash in BUILTIN_TEST_HASHES:
        if not bloom_filter.might_contain(test_hash):
            raise RuntimeError(f"Self-test failed for built-in hash: {test_hash}")


def _add_feed_domains(feed_text: str, target: set[str], max_domains: int) -> int:
    added = 0
    for raw in feed_text.splitlines():
        if len(target) >= max_domains:
            break
        domain = extract_domain(raw)
        if domain and domain not in target:
            target.add(domain)
            added += 1
    return added


def collect_domains(max_domains: int = DEFAULT_MAX_DOMAINS) -> list[str]:
    domains: set[str] = set()
    for url in DOMAIN_FEEDS:
        if len(domains) >= max_domains:
            break
        try:
            feed_text = fetch_text(url)
            added = _add_feed_domains(feed_text, domains, max_domains)
            print(f"[OK] {url}: +{added} domains")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"[WARN] {url}: {exc}", file=sys.stderr)
    return sorted(domains)


def parse_args(argv: list[str] | None = None) -> BuildConfig:
    parser = argparse.ArgumentParser(description="Build SentinelDroid threat database.")
    parser.add_argument("repo_root", nargs="?", default=".", type=Path)
    parser.add_argument("output_dir", nargs="?", default=DEFAULT_OUTPUT_DIR, type=Path)
    parser.add_argument(
        "--skip-network",
        action="store_true",
        default=(os.environ.get("SKIP_NETWORK") == "1"),
        help="Skip downloading remote domain blocklists.",
    )
    args = parser.parse_args(argv)
    return BuildConfig(
        repo_root=args.repo_root,
        output_dir=args.output_dir,
        should_fetch_domains=not args.skip_network,
    )


def main(argv: list[str] | None = None) -> int:
    config = parse_args(argv)
    hashes = collect_hashes(config.repo_root, config.custom_hashes_filename)
    bloom_filter = build_bloom_filter(hashes, config.fp_rate)
    verify_builtin_hashes(bloom_filter)

    bloom_path = config.output_dir / "sentinel_hashes.sntl"
    bloom_filter.save(bloom_path)
    print(
        f"[OK] Wrote {bloom_path}: {bloom_filter.item_count} hashes, "
        f"{len(bloom_filter.bits)} bytes, k={bloom_filter.hash_count}"
    )

    if config.should_fetch_domains:
        domains = collect_domains(config.max_domains)
        domains_path = config.output_dir / "threat_domains_bundle.txt"
        domains_path.write_text("\n".join(domains) + "\n", encoding="utf-8")
        print(f"[OK] Wrote {domains_path}: {len(domains)} domains")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
