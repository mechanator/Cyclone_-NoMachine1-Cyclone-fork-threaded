# Cyclone — High-Speed AVX2/OpenMP Secp256k1 Hash160 Key Solver

Cyclone is a multithreaded CPU brute-force solver for secp256k1 private key puzzles and custom key ranges, targeting 20-byte compressed-pubkey **Hash160** (`RIPEMD160(SHA256(pubkey))`) digests.

Core elliptic-curve tables and modular inversion (`DivStep62`) built upon Jean-Luc Pons' [VanitySearch](https://github.com/JeanLucPons/VanitySearch), paired with a custom branchless 256-bit field engine and a fused register-only 8-way AVX2 hashing pipeline.

## Key Features

- **Branchless 256-Bit Field Engine (`SecpField256.h`):** Force-inlined 32-byte (`Fe256`) modular addition, subtraction, BMI2 `_mulx_u64` multiplication, 10-multiply squaring, and stack-allocated Montgomery batch inversion (`512` shared `deltaX` inversions per `1024` keys).
- **Fused 8-Way AVX2 Hash160 (`Hash160Avx2.h`):** Packs compressed public keys directly into SoA SHA-256 message words, runs unrolled zero-elided SHA-256 → byte-swap → zero-elided RIPEMD-160 → target comparison completely in YMM registers.
- **Zero-Gap Sequential & Random Modes:** Exact inclusive key-range partitioning across any thread count (`1..max`), incremental `AddDirect` batch striding in `-S` mode, and per-thread speed benchmarks.

## Building

See [BUILD.md](BUILD.md) for full Windows (`build.bat`) and Linux/WSL2 (`make`) instructions.

## CLI Usage

```text
Cyclone -h <hash160> (-p <bits> | -r <startHex:endHex>) [options]

Required:
  -h <hash160>       Target 20-byte compressed Hash160 (40 hex chars)

Search Space (choose one):
  -p <bits>          Bitcoin puzzle bit length (1..256) This does not autofill the h160 for the puzzle # address, you still have to specify the -h hash160.
  -r <start:end>     Inclusive hex key range (1 <= start <= end <= N-1)

Options:
  -t <N|max>         CPU threads to use (1..max, default: max)
  -S                 Sequential scan mode (zero-gap contiguous sweep)
  -R                 Random batch-center scan mode (default)
  -o <file>          Append found key to file (default: KEYFOUND.txt)
  --help, -?         Display the help menu
```

### Examples

```bash
# Solve Bitcoin Puzzle 20 sequentially using all CPU threads
./Cyclone -h b907c3a2a3b27789dfb509b730dd47703c272868 -p 20 -t max -S

# Random search on Bitcoin Puzzle 71 with 8 threads
./Cyclone -h f6f5431d25bbf7b12e8add9af5e3475c44a0a5b8 -p 71 -t 8 -R

# Sequential scan over a custom hex private key range on 4 threads
./Cyclone -h c406f2f8bd6209dc0d20f2fb5de423be07a9de26 -r 100000:1fffff -t 4 -S
```

## Verification Suite

Run `python test_cyclone.py` (or `run_tests.bat` on Windows) to verify:
1. Boundary, batch-seam, and thread-seam key recovery.
2. Exact non-power-of-2 miss counts (`10003` keys across `1`, `3`, `4`, and `max` threads).
3. Single-key (`1`) and sub-SIMD (`7`) edge-case ranges.
4. Bitcoin Puzzle 20 key recovery (`0xD2C55`).
