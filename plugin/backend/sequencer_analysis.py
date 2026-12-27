"""Randomness analysis of a sample of tokens (session IDs, CSRF tokens, ...).

Pure functions, no I/O. Three views of the same sample:

- character level: per position, how many symbols appear and how evenly
  (Shannon entropy, chi-square uniformity against the token alphabet);
- bit level: the tokens decoded to bits, and each bit position tested across
  the sample in capture order (monobit and runs tests, NIST SP 800-22 style).
  The number of positions that pass is the effective entropy estimate;
- FIPS 140-2 on the concatenated bit stream, in 20,000 bit blocks, without the
  positions that never change (the version of a UUID would fail every block).

Positions can each look random and still repeat one another, so the estimate
is also limited by how many of them are independent.

Plus plain patterns: duplicates, fixed positions, counters and timestamps.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
import time
from collections import Counter
from operator import itemgetter
from typing import Any, Sequence

from lanius_sdk import PluginApiError

MAX_TOKENS = 20000
MAX_TOKEN_LENGTH = 1024
MAX_SAMPLE_CHARACTERS = 2_000_000  # bounds the bit matrix to a few tens of MB
FIPS_BLOCK_BITS = 20000
MIN_RATED = 100  # with fewer tokens only bad news is certain
SPARE = 20  # tokens beyond the independent ones; by chance once in 2**20 samples

_HEX = re.compile(r"^[0-9a-fA-F]+$")
_DECIMAL = re.compile(r"^[0-9]+$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_B64URL = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_BASE62 = re.compile(r"^[A-Za-z0-9]+$")
_BASE62_SURE = 440  # random base64 of this many characters has one of its two others, but for 1 in a million

ALPHABETS = {
    "hex": "0123456789abcdef",
    "uuid": "0123456789abcdef",
    "decimal": "0123456789",
    "base62": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "base64": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    "base64url": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
}


class SampleError(PluginApiError):
    pass


# --- statistics helpers -----------------------------------------------------

def _gamma_q(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a, x)."""
    if x <= 0:
        return 1.0
    if x < a + 1:
        # Series for P(a, x).
        term = total = 1.0 / a
        n = a
        for _ in range(1000):
            n += 1
            term *= x / n
            total += term
            if abs(term) < abs(total) * 1e-15:
                break
        return max(0.0, 1.0 - total * math.exp(-x + a * math.log(x) - math.lgamma(a)))
    # Continued fraction for Q(a, x) (modified Lentz).
    tiny = 1e-300
    b = x + 1 - a
    c = 1 / tiny
    d = 1 / b
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = tiny if abs(d) < tiny else d
        c = b + an / c
        c = tiny if abs(c) < tiny else c
        d = 1 / d
        delta = d * c
        h *= delta
        if abs(delta - 1) < 1e-15:
            break
    return min(1.0, math.exp(-x + a * math.log(x) - math.lgamma(a)) * h)


def chi_square_p(observed: Sequence[int], expected: float) -> float:
    """p-value that ``observed`` counts come from a uniform distribution."""
    k = len(observed)
    if k < 2 or expected <= 0:
        return 1.0
    statistic = sum((count - expected) ** 2 / expected for count in observed)
    return _gamma_q((k - 1) / 2, statistic / 2)


def monobit_p(bits: Sequence[int]) -> float:
    return _monobit_p(len(bits), sum(1 for bit in bits if bit))


def _monobit_p(n: int, ones: int) -> float:
    if n == 0:
        return 1.0
    s = 2 * ones - n
    return math.erfc(abs(s) / math.sqrt(2 * n))


def runs_p(bits: Sequence[int]) -> float:
    return _runs_p(len(bits), sum(bits), 1 + sum(1 for i in range(1, len(bits)) if bits[i] != bits[i - 1]))


def _runs_p(n: int, ones: int, runs: int) -> float:
    if n < 2:
        return 1.0
    pi = ones / n
    if abs(pi - 0.5) >= 2 / math.sqrt(n):
        return 0.0  # the monobit precondition fails; runs are meaningless
    spread = 2 * math.sqrt(2 * n) * pi * (1 - pi)
    return math.erfc(abs(runs - 2 * n * pi * (1 - pi)) / spread)


def shannon_bits(counts: Counter[str] | Counter[int]) -> float:
    total = sum(counts.values())
    return -sum((c / total) * math.log2(c / total) for c in counts.values() if c)


# --- decoding ---------------------------------------------------------------

def detect_encoding(tokens: Sequence[str]) -> str:
    if all(_UUID.match(t) for t in tokens):
        return "uuid"
    if all(_DECIMAL.match(t) for t in tokens):
        return "decimal"
    if all(_HEX.match(t) for t in tokens) and len({len(t) for t in tokens}) == 1:
        return "hex"
    seen = set("".join(tokens))
    # Letters or digits alone are some other alphabet; decoding them as
    # base64 would give biased bits and understate the entropy.
    mixed = any(c.isupper() for c in seen) and any(c.islower() for c in seen) and any(c.isdigit() for c in seen)
    if mixed and sum(len(t) for t in tokens) >= _BASE62_SURE and all(_BASE62.match(t) for t in tokens):
        return "base62"
    for name, pattern in (("base64url", _B64URL), ("base64", _B64)):
        if mixed and all(pattern.match(t) for t in tokens):
            try:
                lengths = {len(_b64decode(t, name)) for t in tokens}
            except (binascii.Error, ValueError):
                continue
            if len(lengths) == 1:
                return name
    return "text"


def _b64decode(token: str, encoding: str) -> bytes:
    padded = token + "=" * (-len(token) % 4)
    if encoding == "base64url":
        return base64.urlsafe_b64decode(padded)
    return base64.b64decode(padded, validate=True)


def to_bits(tokens: Sequence[str], encoding: str) -> tuple[list[str], str | None]:
    """Each token as a text of 0 and 1, all the same width, or a reason why not."""
    if encoding in {"hex", "uuid"}:
        raw = [t.replace("-", "") for t in tokens]
        width = len(raw[0]) * 4
        return [f"{int(t, 16):0{width}b}" for t in raw], None
    if encoding == "decimal":
        values = [int(t) for t in tokens]
        width = max(v.bit_length() for v in values) or 1
        return [f"{v:0{width}b}" for v in values], None
    if encoding in {"base64", "base64url"}:
        decoded = [_b64decode(t, encoding) for t in tokens]
        return [f"{int.from_bytes(d, 'big'):0{8 * len(d)}b}" for d in decoded], None
    alphabet = sorted({ch for t in tokens for ch in t})
    if len({len(t) for t in tokens}) != 1:
        return [], "tokens differ in length and use no known encoding"
    size = len(alphabet)
    if size < 2 or size & (size - 1):
        return [], f"the {size} symbols seen are not a power-of-two alphabet, so bits would be biased"
    width = size.bit_length() - 1
    code = {ch: f"{i:0{width}b}" for i, ch in enumerate(alphabet)}
    return ["".join(code[ch] for ch in t) for t in tokens], None


# --- dependence between positions ------------------------------------------------

def independent_bits(bit_tokens: Sequence[str]) -> int | None:
    """How many bit positions the others can be computed from by XOR, or None
    when the sample is too small to tell."""
    rows = [int(bits, 2) for bits in bit_tokens[:len(bit_tokens[0]) + SPARE + 1]]
    basis: dict[int, int] = {}  # highest bit -> row
    for row in rows[1:]:
        row ^= rows[0]
        while row and (top := row.bit_length()) in basis:
            row ^= basis[top]
        if row:
            basis[row.bit_length()] = row
    return len(basis) if len(rows) - 1 - len(basis) >= SPARE else None


def independent_characters(tokens: Sequence[str], positions: Sequence[dict[str, Any]]) -> float:
    """The entropy of the positions, counting those that always change together once."""
    seen: set[tuple[int, ...]] = set()
    total = 0.0
    for position in positions:
        names: dict[str, int] = {}
        shape = tuple(names.setdefault(t[position["index"]], len(names)) for t in tokens)
        if shape not in seen:
            seen.add(shape)
            total += position["entropy_bits"]
    return total


# --- the three views ----------------------------------------------------------

def character_level(tokens: Sequence[str], encoding: str, significance: float) -> dict[str, Any]:
    folded = [t.lower() for t in tokens] if encoding in {"hex", "uuid"} else list(tokens)
    alphabet = ALPHABETS.get(encoding) or "".join(sorted({ch for t in folded for ch in t}))
    width = min(len(t) for t in folded)
    n = len(folded)
    positions = []
    for index in range(width):
        counts = Counter(t[index] for t in folded)
        k = len(alphabet) if len(counts) > 1 else 1
        expected = n / k
        if len(counts) == 1:
            verdict = "fixed"
            p = 0.0
        elif expected < 5:
            verdict = "insufficient sample"
            p = None
        else:
            p = chi_square_p([counts.get(ch, 0) for ch in alphabet], expected)
            verdict = "pass" if p >= significance else "fail"
        positions.append({
            "index": index,
            "distinct": len(counts),
            "entropy_bits": round(shannon_bits(counts), 3),
            "max_bits": round(math.log2(len(alphabet)), 3) if len(alphabet) > 1 else 0.0,
            "p_value": None if p is None else round(p, 6),
            "verdict": verdict,
        })
    return {
        "alphabet_size": len(alphabet),
        "positions_compared": width,
        "variable_length": len({len(t) for t in folded}) > 1,
        "positions": positions,
        "entropy_bits": round(sum(p["entropy_bits"] for p in positions), 1),
        "max_entropy_bits": round(sum(p["max_bits"] for p in positions), 1),
    }


def bit_level(bit_tokens: Sequence[str], significance: float) -> dict[str, Any]:
    """A bit position of all tokens is one large number: counting in it is a single step each."""
    n = len(bit_tokens)
    width = len(bit_tokens[0])
    joined = "".join(bit_tokens)
    positions = []
    effective = 0
    for index in range(width):
        column = int(joined[index::width], 2)
        ones = column.bit_count()
        if ones in (0, n):
            verdict, mono, runs = "fixed", 0.0, 0.0
        else:
            mono = _monobit_p(n, ones)
            changes = ((column ^ (column >> 1)) & ((1 << (n - 1)) - 1)).bit_count()
            runs = _runs_p(n, ones, 1 + changes)
            verdict = "pass" if mono >= significance and runs >= significance else "fail"
        effective += verdict == "pass"
        positions.append({
            "index": index,
            "ones_ratio": round(ones / n, 4),
            "monobit_p": round(mono, 6),
            "runs_p": round(runs, 6),
            "verdict": verdict,
        })
    return {
        "bits_per_token": width,
        "effective_bits": effective,
        "fixed_bits": sum(1 for p in positions if p["verdict"] == "fixed"),
        "failed_bits": sum(1 for p in positions if p["verdict"] == "fail"),
        "positions": positions,
    }


def fips_140_2(stream: str) -> dict[str, Any]:
    blocks = len(stream) // FIPS_BLOCK_BITS
    run_limits = {1: (2315, 2685), 2: (1114, 1386), 3: (527, 723), 4: (240, 384), 5: (103, 209), 6: (103, 209)}
    passed = {"monobit": 0, "poker": 0, "runs": 0, "long_run": 0}
    for b in range(blocks):
        block = stream[b * FIPS_BLOCK_BITS:(b + 1) * FIPS_BLOCK_BITS]
        ones = block.count("1")
        passed["monobit"] += 9725 < ones < 10275
        nibbles = Counter(re.findall("....", block))
        poker = 16 / 5000 * sum(c * c for c in nibbles.values()) - 5000
        passed["poker"] += 2.16 < poker < 46.17
        runs: dict[tuple[int, int], int] = Counter()
        longest = 1
        for run in re.findall("0+|1+", block):
            runs[(int(run[0]), min(len(run), 6))] += 1
            longest = max(longest, len(run))
        passed["runs"] += all(
            low <= runs[(bit, size)] <= high
            for size, (low, high) in run_limits.items() for bit in (0, 1)
        )
        passed["long_run"] += longest < 26
    return {"blocks": blocks, "passed": passed}


def patterns(tokens: Sequence[str], encoding: str) -> dict[str, Any]:
    counts = Counter(tokens)
    duplicates = sum(c - 1 for c in counts.values() if c > 1)
    prefix = _common_prefix(tokens)
    suffix = _common_prefix([t[::-1] for t in tokens])
    found: list[str] = []
    values: list[int] | None = None
    if encoding == "decimal":
        values = [int(t) for t in tokens]
    elif encoding in {"hex"} and len(tokens[0]) <= 16:
        values = [int(t, 16) for t in tokens]
    if values and len(values) >= 3:
        deltas = [b - a for a, b in zip(values, values[1:])]
        increasing = sum(1 for d in deltas if d > 0)
        small = sorted(abs(d) for d in deltas)[len(deltas) // 2] < 2 ** 20
        if increasing >= 0.8 * len(deltas) and small:
            found.append("values mostly increase in small steps: a counter or a clock")
        now = time.time()
        if all(abs(v - now) < 10 * 365 * 86400 for v in values) or all(
            abs(v / 1000 - now) < 10 * 365 * 86400 for v in values
        ):
            found.append("values look like Unix timestamps")
    if duplicates:
        found.append(f"{duplicates} repeated token(s)")
    return {
        "duplicates": duplicates,
        "common_prefix": prefix,
        "common_suffix": suffix[::-1],
        "findings": found,
    }


def _common_prefix(values: Sequence[str]) -> str:
    if not values:
        return ""
    first = min(values)
    last = max(values)
    size = 0
    while size < len(first) and first[size] == last[size]:
        size += 1
    return first[:size]


def verdict(looks_random: int, independent: int | None, at_most: float, sample: int, findings: list[str]) -> dict[str, Any]:
    """looks_random and independent: bits; at_most: what the format has room for."""
    estimate = looks_random if independent is None else min(looks_random, independent)
    if sample < MIN_RATED:
        rating = "poor" if at_most < 32 else "insufficient"
    elif estimate < 32:
        rating = "poor"
    elif estimate < 64:
        rating = "weak"
    elif estimate < 96:
        rating = "reasonable"
    else:
        rating = "good"
    if any("counter" in f or "timestamp" in f or "repeated" in f for f in findings):
        rating = "poor"
    notes = []
    if sample < MIN_RATED:
        notes.append(f"Fewer than {MIN_RATED} tokens: too few to call them random. A generator with a handful of values would look the same.")
    elif sample < 1000:
        notes.append("Under 1,000 tokens: weak patterns may go unnoticed. Collect thousands for a firm result.")
    if estimate < looks_random:
        notes.append(f"{looks_random} bits look random one by one, but they depend on each other: only about {estimate} are independent.")
    notes.append(
        "The estimate counts bit positions that look random across this sample. It is an upper bound: "
        "passing these tests does not prove a token is unpredictable."
    )
    return {"rating": rating, "estimated_bits": estimate, "notes": notes}


def analyze(tokens: Sequence[str], significance: float = 0.01) -> dict[str, Any]:
    cleaned = [t.strip() for t in tokens if isinstance(t, str) and t.strip()]
    if len(cleaned) < 2:
        raise SampleError("give at least two tokens")
    if len(cleaned) > MAX_TOKENS:
        raise SampleError(f"at most {MAX_TOKENS} tokens")
    if any(len(t) > MAX_TOKEN_LENGTH for t in cleaned):
        raise SampleError(f"tokens longer than {MAX_TOKEN_LENGTH} characters are not supported")
    if sum(len(t) for t in cleaned) > MAX_SAMPLE_CHARACTERS:
        raise SampleError(f"the sample is larger than {MAX_SAMPLE_CHARACTERS:,} characters in total")
    if not 0 < significance < 0.5:
        raise SampleError("significance must be between 0 and 0.5")
    encoding = detect_encoding(cleaned)
    lengths = Counter(len(t) for t in cleaned)
    char = character_level(cleaned, encoding, significance)
    bits, reason = to_bits(cleaned, encoding)
    bit = bit_level(bits, significance) if bits else None
    changing = [p["index"] for p in bit["positions"] if p["verdict"] != "fixed"] if bit else []
    kept = itemgetter(*changing) if len(changing) > 1 else None
    stream = "".join("".join(kept(token)) for token in bits) if kept else "".join(token[i] for token in bits for i in changing)
    if bit:
        looks_random, independent, at_most = bit["effective_bits"], independent_bits(bits), bit["bits_per_token"]
    else:
        folded = [t.lower() for t in cleaned] if encoding in {"hex", "uuid"} else cleaned
        looks_random, at_most = int(char["entropy_bits"]), char["max_entropy_bits"]
        independent = int(independent_characters(folded, char["positions"]))
    pattern = patterns(cleaned, encoding)
    return {
        "sample": len(cleaned),
        "unique": len(set(cleaned)),
        "encoding": encoding,
        "significance": significance,
        "lengths": {"min": min(lengths), "max": max(lengths), "most_common": lengths.most_common(1)[0][0]},
        "character": char,
        "bits": bit,
        "bits_unavailable": reason,
        "fips": fips_140_2(stream) if stream else None,
        "patterns": pattern,
        "verdict": verdict(looks_random, independent, at_most, len(cleaned), pattern["findings"]),
    }
