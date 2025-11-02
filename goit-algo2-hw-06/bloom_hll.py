
"""
goit-algo2-hw-06
================

Contains two independent parts:

1) BloomFilter + password uniqueness checker.
2) HyperLogLog vs exact unique count (with log loader and benchmarking).

Python 3.10+
"""

from __future__ import annotations
import hashlib
import math
import os
import re
import time
from dataclasses import dataclass
from typing import Iterable, Dict, List, Optional, Tuple


# -----------------------------
# Task 1: Bloom Filter
# -----------------------------

class BloomFilter:
    """
    Simple Bloom Filter implementation using a bytearray as the bit array
    and k independent hash functions derived from SHA-256 + different seeds.
    """
    def __init__(self, size: int, num_hashes: int = 3) -> None:
        if size <= 0:
            raise ValueError("size must be positive")
        if num_hashes <= 0:
            raise ValueError("num_hashes must be positive")
        self.size = size  # number of bits
        self.num_hashes = num_hashes
        # store bits in a bytearray
        self._bytes = bytearray((size + 7) // 8)
        # precompute seeds
        self._seeds = [f"seed{i}".encode("utf-8") for i in range(num_hashes)]

    def _bit_ops(self, bit_index: int, set_one: bool = False) -> bool:
        """Get or set a bit. Returns previous bit value (False/True)."""
        if bit_index < 0 or bit_index >= self.size:
            raise IndexError("bit index out of range")
        byte_i = bit_index // 8
        mask = 1 << (bit_index % 8)
        was_one = (self._bytes[byte_i] & mask) != 0
        if set_one:
            self._bytes[byte_i] |= mask
        return was_one

    def _hash_positions(self, item: str) -> List[int]:
        if item is None:
            item = "None"
        s = str(item).encode("utf-8")
        positions = []
        for seed in self._seeds:
            h = hashlib.sha256(seed + s).digest()
            # take 8 bytes -> 64-bit int
            val = int.from_bytes(h[:8], "big", signed=False)
            positions.append(val % self.size)
        return positions

    def add(self, item: str) -> None:
        for pos in self._hash_positions(item):
            self._bit_ops(pos, set_one=True)

    def __contains__(self, item: str) -> bool:
        # Return True if *possibly* present (no zero among k bits)
        for pos in self._hash_positions(item):
            if not self._bit_ops(pos, set_one=False):
                return False
        return True


def check_password_uniqueness(bloom: BloomFilter, new_passwords: Iterable[object]) -> Dict[str, str]:
    """
    Check a list of passwords for uniqueness against a Bloom filter that
    already contains previously seen passwords.

    Returns a dict: {password_str: "вже використаний"/"унікальний"/"некоректне значення"}.
    """
    results: Dict[str, str] = {}
    for pw in new_passwords:
        if pw is None:
            key = "None"
            results[key] = "некоректне значення"
            continue
        pw_str = str(pw)
        if pw_str.strip() == "":
            results[pw_str] = "некоректне значення"
            continue
        if pw_str in bloom:
            results[pw_str] = "вже використаний"
        else:
            results[pw_str] = "унікальний"
            bloom.add(pw_str)
    return results


# -----------------------------
# Task 2: HyperLogLog vs exact
# -----------------------------

_IP_RE = re.compile(r"(?:^|\\s)(\\d{1,3}(?:\\.\\d{1,3}){3})(?:\\s|$)")

def iter_ips_from_log(path: str) -> Iterable[str]:
    """
    Stream IP addresses from a text log file.
    - Reads line by line (memory efficient).
    - Ignores malformed lines (no IP found).
    """
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = _IP_RE.search(line)
            if not m:
                continue
            ip = m.group(1)
            # quick filter invalid IPv4 octets > 255
            try:
                parts = [int(x) for x in ip.split(".")]
                if all(0 <= p <= 255 for p in parts):
                    yield ip
            except ValueError:
                continue


class HyperLogLog:
    """
    Minimal HyperLogLog implementation for educational use.
    Uses 64-bit hashes. p controls precision; m = 2**p registers.
    Typical p in [4..18]. Relative error ≈ 1.04 / sqrt(m).
    """
    def __init__(self, p: int = 14) -> None:
        if not (4 <= p <= 18):
            raise ValueError("p should be between 4 and 18")
        self.p = p
        self.m = 1 << p
        self.registers = [0] * self.m
        # alpha_m constant
        if self.m == 16:
            self.alpha_m = 0.673
        elif self.m == 32:
            self.alpha_m = 0.697
        elif self.m == 64:
            self.alpha_m = 0.709
        else:
            self.alpha_m = 0.7213 / (1 + 1.079 / self.m)

    @staticmethod
    def _hash64(x: str) -> int:
        # 64-bit hash via SHA-1 (take first 8 bytes)
        h = hashlib.sha1(x.encode("utf-8")).digest()
        return int.from_bytes(h[:8], "big", signed=False)

    @staticmethod
    def _leading_zeros(v: int, width: int) -> int:
        """Count leading zeros in 'width'-bit integer v. Returns in [0..width]."""
        if v == 0:
            return width
        return (v.bit_length() ^ width)

    def add(self, x: str) -> None:
        h = self._hash64(x)
        idx = h >> (64 - self.p)              # first p bits
        w = h & ((1 << (64 - self.p)) - 1)    # remaining bits
        rank = 1 + self._leading_zeros(w, 64 - self.p)
        if rank > self.registers[idx]:
            self.registers[idx] = rank

    def estimate(self) -> float:
        # Raw estimate
        Z = sum(2.0 ** (-r) for r in self.registers)
        E = self.alpha_m * self.m * self.m / Z

        # Small range correction (linear counting)
        V = self.registers.count(0)
        if E <= 5.0 * self.m and V > 0:
            E_lin = self.m * math.log(self.m / V)
            return E_lin

        # Large range correction (not usually needed with 64-bit, but included)
        TWO_64 = 2.0 ** 64
        if E > (TWO_64 / 30.0):
            return -TWO_64 * math.log(1.0 - E / TWO_64)

        return E


def exact_unique_count(iterable: Iterable[str]) -> int:
    s = set()
    for x in iterable:
        s.add(x)
    return len(s)


@dataclass
class BenchmarkResult:
    method: str
    unique_elements: float
    elapsed_sec: float


def benchmark_unique_counters(data_iter_factory, p: int = 14) -> List[BenchmarkResult]:
    """
    data_iter_factory: callable producing a *fresh* iterator each time.
    This avoids exhausting a single generator twice.
    """
    results: List[BenchmarkResult] = []

    # Exact (set)
    t0 = time.perf_counter()
    exact = exact_unique_count(data_iter_factory())
    t1 = time.perf_counter()
    results.append(BenchmarkResult("Точний підрахунок (set)", float(exact), t1 - t0))

    # HyperLogLog
    hll = HyperLogLog(p=p)
    t0 = time.perf_counter()
    for item in data_iter_factory():
        hll.add(item)
    est = hll.estimate()
    t1 = time.perf_counter()
    results.append(BenchmarkResult(f"HyperLogLog (p={p}, m={1<<p})", float(est), t1 - t0))

    return results


def load_or_generate_ips(log_path: str, n_synth: int = 200_000) -> Tuple[Iterable[str], bool]:
    """
    If log file exists, return iterator over real IPs.
    Otherwise, generate a synthetic dataset of n_synth IPv4 strings with repeats.
    Returns (iterable, used_synthetic_flag)
    """
    if os.path.exists(log_path):
        def factory():
            return iter_ips_from_log(log_path)
        return factory, False
    else:
        import random
        random.seed(42)
        base_ips = [f"192.168.{i%256}.{(i*13)%256}" for i in range(10_000)]
        # introduce repeats
        synth = [random.choice(base_ips) for _ in range(n_synth)]
        def factory():
            return iter(synth)
        return factory, True


# Demo when run directly
if __name__ == "__main__":
    # -------- Task 1 demo --------
    bloom = BloomFilter(size=1000, num_hashes=3)
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for pw in existing_passwords:
        bloom.add(pw)

    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest", "", None]
    results = check_password_uniqueness(bloom, new_passwords_to_check)
    for password, status in results.items():
        print(f"Пароль '{password}' — {status}.")

    print("\n--- Task 2: HLL vs exact ---")
    log_path = "lms-stage-access.log"
    data_factory, is_synth = load_or_generate_ips(log_path)
    bench = benchmark_unique_counters(data_factory, p=14)
    print(f"Джерело даних: {'синтетичний набір' if is_synth else log_path}")
    for b in bench:
        print(f"{b.method:30s} Унікальні: {b.unique_elements:10.1f}  Час (сек.): {b.elapsed_sec:.4f}")
