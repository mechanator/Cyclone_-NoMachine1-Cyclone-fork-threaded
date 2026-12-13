#!/usr/bin/env python3
import hashlib
import os
import re
import subprocess
import sys

# --- Pure-Python secp256k1 Point Multiplication (no external dependencies) ---
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)

def privkey_to_hash160(priv_int: int) -> str:
    result = None
    addend = (Gx, Gy)
    k = priv_int
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    x, y = result
    prefix = b"\x02" if (y % 2 == 0) else b"\x03"
    compressed_pubkey = prefix + x.to_bytes(32, "big")
    sha = hashlib.sha256(compressed_pubkey).digest()
    return hashlib.new("ripemd160", sha).hexdigest()

# --- Test Runner ---
def get_binary_path() -> str:
    if len(sys.argv) > 1:
        return sys.argv[1]
    if os.name == "nt":
        for candidate in [
            r".\x64\Release_VS2026\Cyclone.exe",
            r".\x64\Release\Cyclone.exe",
            r".\Cyclone.exe",
        ]:
            if os.path.exists(candidate):
                return candidate
        return r".\Cyclone.exe"
    return "./Cyclone"

def run_cyclone(binary: str, args: list) -> str:
    cmd = [binary] + args
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return proc.stdout + "\n" + proc.stderr

def verify_found(binary: str, label: str, target_priv: int, range_arg: list, threads: int):
    target_h160 = privkey_to_hash160(target_priv)
    expected_priv_hex = f"{target_priv:064x}"
    out = run_cyclone(binary, ["-h", target_h160] + range_arg + ["-t", str(threads), "-S"])
    match = re.search(r"Private Key\s*:\s*([0-9a-fA-F]{64})", out)
    found_hex = match.group(1).lower() if match else None
    if found_hex == expected_priv_hex:
        print(f"[PASS] {label}: Found 0x{target_priv:X} (threads={threads})")
    else:
        print(f"[FAIL] {label}: Expected {expected_priv_hex}, got {found_hex}")
        print(out)
        sys.exit(1)

def verify_miss_count(binary: str, label: str, start_int: int, end_int: int, threads: int):
    expected_total = end_int - start_int + 1
    dummy_h160 = "00" * 20
    range_str = f"{start_int:x}:{end_int:x}"
    out = run_cyclone(binary, ["-h", dummy_h160, "-r", range_str, "-t", str(threads), "-S"])
    match = re.search(r"Total Checked\s*:\s*(\d+)", out)
    checked = int(match.group(1)) if match else -1
    if checked == expected_total:
        print(f"[PASS] {label}: Checked exact {checked} keys in {range_str} (threads={threads})")
    else:
        print(f"[FAIL] {label}: Expected {expected_total} keys, reported {checked}")
        print(out)
        sys.exit(1)

def main():
    binary = get_binary_path()
    if not os.path.exists(binary):
        print(f"Error: Binary not found at '{binary}'. Pass the path as an argument.")
        sys.exit(1)

    max_threads = os.cpu_count() or 1
    print(f"Testing binary: {binary} (detected max threads: {max_threads})\n")

    # Odd, non-power-of-2 range: 0x100000 to 0x102712 (10,003 keys)
    r_start = 0x100000
    r_end = 0x102712
    r_arg = ["-r", f"{r_start:x}:{r_end:x}"]

    print("=== Step 1: Boundary, Batch Seam (0x1FF), and Thread Seam Keys ===")
    # 10,003 keys split across 4 threads -> chunk=2500, rem=3 -> Thread 0 gets 2501 keys [0x100000..0x1009C4]
    seam_keys = [
        ("Range Start Key", r_start),
        ("Range End Key (tail flush)", r_end),
        ("Batch 0 End (+0x1FE / +510)", r_start + 0x1FE),
        ("Batch 1 Start (+0x1FF / +511)", r_start + 0x1FF),
        ("Batch 1 Second (+0x200 / +512)", r_start + 0x200),
        ("Thread 0 End Seam (4 threads)", 0x1009C4),
        ("Thread 1 Start Seam (4 threads)", 0x1009C5),
    ]
    for label, key in seam_keys:
        verify_found(binary, label, key, r_arg, threads=min(4, max_threads))

    print("\n=== Step 2: Exhaustive Miss Count Verification (Non-Power-of-2) ===")
    for t in sorted({1, min(3, max_threads), min(4, max_threads), max_threads}):
        verify_miss_count(binary, f"Full Miss Count ({t} threads)", r_start, r_end, threads=t)

    print("\n=== Step 3: Tiny Edge-Case Ranges (1 Key & Sub-SIMD 7 Keys) ===")
    verify_found(binary, "Single-Key Range (1 key)", 0x100000, ["-r", "100000:100000"], threads=max_threads)
    verify_miss_count(binary, "Single-Key Miss Count", 0x100000, 0x100000, threads=max_threads)
    verify_miss_count(binary, "Sub-SIMD Tail Range (7 keys)", 0x100000, 0x100006, threads=max_threads)

    print("\n=== Step 4: Known Bitcoin Puzzle 20 Verification (-p 20) ===")
    verify_found(binary, "Puzzle 20 (1 thread)", 0xD2C55, ["-p", "20"], threads=1)
    verify_found(binary, f"Puzzle 20 ({max_threads} threads)", 0xD2C55, ["-p", "20"], threads=max_threads)

    print("\nALL VERIFICATION CHECKS PASSED WITH ZERO SKIPPED KEYS!")

if __name__ == "__main__":
    main()
