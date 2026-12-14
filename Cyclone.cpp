#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <omp.h>

#ifdef _MSC_VER
#include <intrin.h>
#endif

#include "Hash160Avx2.h"
#include "Int.h"
#include "Point.h"
#include "SECP256K1.h"
#include "SecpField256.h"

namespace {

using cyc::Fe256;
using cyc::HASH_BATCH_SIZE;
using cyc::TargetHashVec;
using cyc::feAdd;
using cyc::feBatchInv;
using cyc::feFromInt;
using cyc::feMulK1;
using cyc::feSqrK1;
using cyc::feSub;
using cyc::hash160MatchAvx2;
using cyc::packPubKeyWords;

// 1024 contiguous keys per batch: [center - 511, center + 512] (128 full 8-way AVX2 flushes).
constexpr int HALF_BATCH = 512;
constexpr int BATCH_KEYS = 2 * HALF_BATCH;

struct ThreadRange {
    Int start;
    Int end;
};

std::atomic<bool> g_found(false);
std::atomic<uint64_t> g_totalChecked(0);

inline double int256ToDouble(const Int& v) {
    constexpr double TWO64 = 18446744073709551616.0;
    return ((static_cast<double>(v.bits64[3]) * TWO64 +
             static_cast<double>(v.bits64[2])) * TWO64 +
             static_cast<double>(v.bits64[1])) * TWO64 +
             static_cast<double>(v.bits64[0]);
}

inline Int bigNumAdd(const Int& a, const Int& b) {
    Int res;
    res.SetInt32(0);
#ifdef _MSC_VER
    unsigned char carry = 0;
    for (int i = 0; i < 4; ++i) {
        carry = _addcarry_u64(carry, a.bits64[i], b.bits64[i], &res.bits64[i]);
    }
    res.bits64[4] = carry;
#else
    __uint128_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        __uint128_t s = static_cast<__uint128_t>(a.bits64[i]) + b.bits64[i] + carry;
        res.bits64[i] = static_cast<uint64_t>(s);
        carry = s >> 64;
    }
    res.bits64[4] = static_cast<uint64_t>(carry);
#endif
    return res;
}

inline Int bigNumSub(const Int& a, const Int& b) {
    Int res;
    res.SetInt32(0);
#ifdef _MSC_VER
    unsigned char borrow = 0;
    for (int i = 0; i < 4; ++i) {
        borrow = _subborrow_u64(borrow, a.bits64[i], b.bits64[i], &res.bits64[i]);
    }
    res.bits64[4] = borrow ? ~0ULL : 0ULL;
#else
    __int128_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        __int128_t d = static_cast<__int128_t>(a.bits64[i]) - static_cast<__int128_t>(b.bits64[i]) - borrow;
        if (d < 0) {
            res.bits64[i] = static_cast<uint64_t>(d + (static_cast<__int128_t>(1) << 64));
            borrow = 1;
        } else {
            res.bits64[i] = static_cast<uint64_t>(d);
            borrow = 0;
        }
    }
    res.bits64[4] = borrow ? ~0ULL : 0ULL;
#endif
    return res;
}

inline Int bigNumAddU64(const Int& a, uint64_t val) {
    Int b;
    b.SetInt32(0);
    b.bits64[0] = val;
    return bigNumAdd(a, b);
}

inline Int bigNumSubU64(const Int& a, uint64_t val) {
    Int b;
    b.SetInt32(0);
    b.bits64[0] = val;
    return bigNumSub(a, b);
}

void bigNumDivide(const Int& numerator, uint64_t divisor, Int& quotient, uint64_t& remainder) {
    quotient.SetInt32(0);
    remainder = 0;
    if (divisor == 0) return;

#ifdef _MSC_VER
    for (int i = 3; i >= 0; --i) {
        quotient.bits64[i] = _udiv128(remainder, numerator.bits64[i], divisor, &remainder);
    }
#else
    for (int i = 3; i >= 0; --i) {
        __uint128_t temp = (static_cast<__uint128_t>(remainder) << 64) | numerator.bits64[i];
        quotient.bits64[i] = static_cast<uint64_t>(temp / divisor);
        remainder = static_cast<uint64_t>(temp % divisor);
    }
#endif
}

std::string intToHexPadded(const Int& val) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 3; i >= 0; --i) {
        oss << std::setw(16) << val.bits64[i];
    }
    return oss.str();
}

bool parseHexToInt(const std::string& hexStr, Int& out) {
    std::string clean = hexStr;
    if (clean.rfind("0x", 0) == 0 || clean.rfind("0X", 0) == 0) {
        clean = clean.substr(2);
    }
    if (clean.empty() || clean.size() > 64) return false;
    for (char c : clean) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    out.SetBase16(const_cast<char*>(clean.c_str()));
    return true;
}

bool parseHash160(const std::string& hexStr, std::array<uint8_t, 20>& out, std::string& normalizedHex) {
    std::string clean = hexStr;
    if (clean.rfind("0x", 0) == 0 || clean.rfind("0X", 0) == 0) {
        clean = clean.substr(2);
    }
    if (clean.size() != 40) return false;
    normalizedHex.resize(40);
    for (size_t i = 0; i < 20; ++i) {
        char hi = clean[i * 2];
        char lo = clean[i * 2 + 1];
        if (!std::isxdigit(static_cast<unsigned char>(hi)) ||
            !std::isxdigit(static_cast<unsigned char>(lo))) {
            return false;
        }
        normalizedHex[i * 2] = static_cast<char>(std::tolower(static_cast<unsigned char>(hi)));
        normalizedHex[i * 2 + 1] = static_cast<char>(std::tolower(static_cast<unsigned char>(lo)));
        std::string byteStr = clean.substr(i * 2, 2);
        out[i] = static_cast<uint8_t>(std::strtoul(byteStr.c_str(), nullptr, 16));
    }
    return true;
}

bool parseStrictInt(const std::string& s, int& out) {
    if (s.empty()) return false;
    for (char c : s) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    char* endPtr = nullptr;
    unsigned long val = std::strtoul(s.c_str(), &endPtr, 10);
    if (!endPtr || *endPtr != '\0' || val > 1000000UL) return false;
    out = static_cast<int>(val);
    return true;
}

// Unbiased random key in [minKey, maxKey] without calling Int::Div.
Int generateRandomPrivateKey(const Int& minKey, const Int& maxKey, std::mt19937_64& rng) {
    Int span = bigNumSub(maxKey, minKey);
    if (span.bits64[3] == 0 && span.bits64[2] == 0 && span.bits64[1] == 0) {
        std::uniform_int_distribution<uint64_t> dist(0ULL, span.bits64[0]);
        return bigNumAddU64(minKey, dist(rng));
    }

    int topLimb = 3;
    while (topLimb > 0 && span.bits64[topLimb] == 0) {
        --topLimb;
    }
    uint64_t topVal = span.bits64[topLimb];
    uint64_t topMask = ~0ULL;
    while ((topMask >> 1) >= topVal) {
        topMask >>= 1;
    }

    Int offset;
    for (;;) {
        offset.SetInt32(0);
        for (int i = 0; i < topLimb; ++i) {
            offset.bits64[i] = rng();
        }
        offset.bits64[topLimb] = rng() & topMask;

        bool greater = false;
        for (int i = topLimb; i >= 0; --i) {
            if (offset.bits64[i] > span.bits64[i]) {
                greater = true;
                break;
            }
            if (offset.bits64[i] < span.bits64[i]) {
                break;
            }
        }
        if (!greater) {
            return bigNumAdd(minKey, offset);
        }
    }
}

inline bool isSmallKey(const Int& key, uint64_t threshold) {
    return key.bits64[3] == 0 && key.bits64[2] == 0 &&
           key.bits64[1] == 0 && key.bits64[0] <= threshold;
}

std::string baseProgramName(const char* argv0) {
    if (!argv0 || !*argv0) return "Cyclone";
    std::string s(argv0);
    size_t pos = s.find_last_of("/\\");
    return (pos == std::string::npos) ? s : s.substr(pos + 1);
}

void printUsage(const char* prog) {
    std::string bin = baseProgramName(prog);
    std::cout
        << "Usage:\n"
        << "  " << bin << " -h <hash160> (-p <bits> | -r <startHex:endHex>) [options]\n\n"
        << "Required:\n"
        << "  -h <hash160>       Target 20-byte compressed Hash160 (40 hex chars)\n\n"
        << "Search Space (choose one):\n"
        << "  -p <bits>          Bitcoin puzzle bit length (1..256)\n"
        << "  -r <start:end>     Inclusive hex key range (1 <= start <= end <= N-1)\n\n"
        << "Options:\n"
        << "  -t <N|max>         CPU threads to use (1..max, default: max)\n"
        << "  -S                 Sequential scan mode (zero-gap contiguous sweep)\n"
        << "  -R                 Random batch-center scan mode (default)\n"
        << "  -o <file>          Append found key to file (default: KEYFOUND.txt)\n"
        << "  --help, -?         Display this help menu\n\n"
        << "Examples:\n"
        << "  " << bin << " -h b907c3a2a3b27789dfb509b730dd47703c272868 -p 20 -t max -S\n"
        << "  " << bin << " -h f6f5431d25bbf7b12e8add9af5e3475c44a0a5b8 -p 71 -t 8 -R\n"
        << "  " << bin << " -h c406f2f8bd6209dc0d20f2fb5de423be07a9de26 -r 100000:1fffff -t 4 -S\n"
        << "======================================================================\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc <= 1) {
        printUsage(argv[0]);
        return 0;
    }

    std::string targetHashStr;
    std::string rangeStr;
    std::string outputFile = "KEYFOUND.txt";
    int puzzleBits = 0;
    bool hasPuzzle = false;
    bool hasRange = false;
    bool hasSeqFlag = false;
    bool hasRandFlag = false;
    bool sequentialMode = false;
    int maxHwThreads = (std::max)(1, omp_get_num_procs());
    int requestedThreads = maxHwThreads;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" && i + 1 < argc) {
            targetHashStr = argv[++i];
        } else if (arg == "-p" && i + 1 < argc) {
            hasPuzzle = true;
            if (!parseStrictInt(argv[++i], puzzleBits) || puzzleBits < 1 || puzzleBits > 256) {
                std::cerr << "Error: Puzzle bits (-p) must be an integer between 1 and 256.\n";
                return 1;
            }
        } else if (arg == "-r" && i + 1 < argc) {
            hasRange = true;
            rangeStr = argv[++i];
        } else if (arg == "-t" && i + 1 < argc) {
            std::string tVal = argv[++i];
            if (tVal == "max" || tVal == "MAX") {
                requestedThreads = maxHwThreads;
            } else {
                if (!parseStrictInt(tVal, requestedThreads) || requestedThreads < 1 || requestedThreads > maxHwThreads) {
                    std::cerr << "Error: Thread count (-t) must be an integer between 1 and " << maxHwThreads << " (or 'max').\n";
                    return 1;
                }
            }
        } else if (arg == "-S") {
            hasSeqFlag = true;
            sequentialMode = true;
        } else if (arg == "-R") {
            hasRandFlag = true;
            sequentialMode = false;
        } else if (arg == "-o" && i + 1 < argc) {
            outputFile = argv[++i];
            if (outputFile.empty()) {
                std::cerr << "Error: Output file path (-o) cannot be empty.\n";
                return 1;
            }
        } else if (arg == "--help" || arg == "-help" || arg == "-?" || arg == "/?") {
            printUsage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            printUsage(argv[0]);
            return 1;
        }
    }

    if (hasSeqFlag && hasRandFlag) {
        std::cerr << "Error: Cannot specify both -S (sequential) and -R (random).\n";
        return 1;
    }
    if (hasPuzzle && hasRange) {
        std::cerr << "Error: Specify either -p <bits> or -r <startHex:endHex>, not both.\n";
        return 1;
    }

    std::array<uint8_t, 20> targetHash160;
    std::string normalizedHashStr;
    if (!parseHash160(targetHashStr, targetHash160, normalizedHashStr)) {
        std::cerr << "Error: Invalid or missing target -h <hash160> (expected 40 hex characters).\n";
        printUsage(argv[0]);
        return 1;
    }
    targetHashStr = normalizedHashStr;

    TargetHashVec targetVec;
    for (int i = 0; i < 5; ++i) {
        uint32_t word = 0;
        std::memcpy(&word, targetHash160.data() + i * 4, 4);
        targetVec.w[i] = _mm256_set1_epi32(static_cast<int>(word));
    }

    Int maxValidKey;
    maxValidKey.SetBase16(const_cast<char*>("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140"));

    Int minKey, maxKey;
    minKey.SetInt32(0);
    maxKey.SetInt32(0);

    if (hasPuzzle) {
        minKey.SetInt32(1);
        minKey.ShiftL(puzzleBits - 1);
        if (puzzleBits == 256) {
            maxKey.Set(&maxValidKey);
        } else {
            maxKey.SetInt32(1);
            maxKey.ShiftL(puzzleBits);
            maxKey = bigNumSubU64(maxKey, 1);
        }
    } else if (hasRange) {
        size_t colonPos = rangeStr.find(':');
        if (colonPos == std::string::npos || rangeStr.find(':', colonPos + 1) != std::string::npos) {
            std::cerr << "Error: Range (-r) must be formatted as startHex:endHex.\n";
            return 1;
        }
        if (!parseHexToInt(rangeStr.substr(0, colonPos), minKey) ||
            !parseHexToInt(rangeStr.substr(colonPos + 1), maxKey)) {
            std::cerr << "Error: Invalid hex bounds in -r argument.\n";
            return 1;
        }
        if (minKey.IsGreater(&maxKey) || minKey.IsZero() || maxKey.IsGreater(&maxValidKey)) {
            std::cerr << "Error: Range requires 1 <= start <= end <= secp256k1 order - 1.\n";
            return 1;
        }
    } else {
        std::cerr << "Error: Must specify either -p <bits> or -r <startHex:endHex>.\n";
        printUsage(argv[0]);
        return 1;
    }

    Int rangeSize = bigNumAddU64(bigNumSub(maxKey, minKey), 1);

    int numThreads = requestedThreads;
    if (rangeSize.bits64[3] == 0 && rangeSize.bits64[2] == 0 && rangeSize.bits64[1] == 0) {
        if (rangeSize.bits64[0] < static_cast<uint64_t>(numThreads)) {
            numThreads = static_cast<int>((std::max)(static_cast<uint64_t>(1), rangeSize.bits64[0]));
        }
    }

    Secp256K1 secp;
    secp.Init();

    // Precompute compact 32-byte affine coordinates for i*G (i = 1..HALF_BATCH).
    std::vector<Fe256> gX(HALF_BATCH);
    std::vector<Fe256> gY(HALF_BATCH);

    Point stepPt = secp.G;
    for (int i = 0; i < HALF_BATCH; ++i) {
        feFromInt(gX[i], stepPt.x);
        feFromInt(gY[i], stepPt.y);

        if (i + 1 < HALF_BATCH) {
            stepPt = (i == 0) ? secp.DoubleDirect(secp.G) : secp.AddDirect(stepPt, secp.G);
        }
    }

    Int strideInt;
    strideInt.SetInt32(BATCH_KEYS);
    Point stridePoint = secp.ComputePublicKey(&strideInt);

    Int chunkSize;
    uint64_t remainder = 0;
    bigNumDivide(rangeSize, static_cast<uint64_t>(numThreads), chunkSize, remainder);

    std::vector<ThreadRange> threadRanges(numThreads);
    Int cursor(const_cast<Int*>(&minKey));
    for (int t = 0; t < numThreads; ++t) {
        threadRanges[t].start.Set(&cursor);
        Int thisChunk(const_cast<Int*>(&chunkSize));
        if (static_cast<uint64_t>(t) < remainder) {
            thisChunk = bigNumAddU64(thisChunk, 1);
        }
        Int endVal = bigNumSubU64(bigNumAdd(cursor, thisChunk), 1);
        threadRanges[t].end.Set(&endVal);
        cursor = bigNumAddU64(endVal, 1);
    }

    std::cout << "================= Cyclone Search =================\n"
              << "Target Hash160 : " << targetHashStr << "\n"
              << "Range Start    : " << intToHexPadded(minKey) << "\n"
              << "Range End      : " << intToHexPadded(maxKey) << "\n"
              << "Threads        : " << numThreads << " (Hardware Max: " << maxHwThreads << ")\n"
              << "Mode           : " << (sequentialMode ? "Sequential (-S)" : "Random (-R)") << "\n"
              << "==================================================\n";

    Int foundPrivKey;
    foundPrivKey.SetInt32(0);
    g_totalChecked.store(0, std::memory_order_relaxed);

    const double totalRangeKeys = int256ToDouble(rangeSize);
    std::atomic<bool> searchDone(false);
    std::atomic<bool> printedLiveStatus(false);

    auto wallStart = std::chrono::steady_clock::now();

    std::thread monitorThread([&]() {
        int nextTickSec = 1;
        while (!searchDone.load(std::memory_order_relaxed) && !g_found.load(std::memory_order_relaxed)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            if (searchDone.load(std::memory_order_relaxed) || g_found.load(std::memory_order_relaxed)) {
                break;
            }
            double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - wallStart).count();
            if (elapsed >= static_cast<double>(nextTickSec)) {
                uint64_t checked = g_totalChecked.load(std::memory_order_relaxed);
                double speed = (elapsed > 0.0) ? (static_cast<double>(checked) / 1e6 / elapsed) : 0.0;
                double pct = 0.0;
                if (totalRangeKeys > 0.0) {
                    double ratio = static_cast<double>(checked) / totalRangeKeys;
                    if (sequentialMode) {
                        pct = (std::min)(100.0, 100.0 * ratio);
                    } else {
                        // Random sampling with replacement: Poisson hit probability 1 - exp(-checked / N).
                        pct = -100.0 * std::expm1(-ratio);
                        if (pct > 99.99) pct = 99.99;
                    }
                }

                std::ostringstream line;
                line << "\rTime: " << std::fixed << std::setprecision(1) << elapsed << " s"
                     << " | Speed: " << std::setprecision(2) << speed << " Mkeys/s"
                     << "  | Progress: " << std::setprecision(2) << pct << " %   ";
                std::cout << line.str() << std::flush;
                printedLiveStatus.store(true, std::memory_order_relaxed);

                nextTickSec = static_cast<int>(elapsed) + 1;
            }
        }
    });

    #pragma omp parallel num_threads(numThreads)
    {
        int tid = omp_get_thread_num();

        Int tRangeStart(const_cast<Int*>(&threadRanges[tid].start));
        Int tRangeEnd(const_cast<Int*>(&threadRanges[tid].end));

        std::random_device rd;
        std::seed_seq seed{rd(), rd(), static_cast<unsigned int>(tid),
                           static_cast<unsigned int>(std::chrono::high_resolution_clock::now().time_since_epoch().count())};
        std::mt19937_64 rng(seed);

        alignas(32) Fe256 deltaX[HALF_BATCH];
        alignas(32) Fe256 subp[HALF_BATCH];
        alignas(32) uint32_t pubW[9][HASH_BATCH_SIZE];
        int32_t offsetBatch[HASH_BATCH_SIZE];
        Int keyBatch[HASH_BATCH_SIZE];

        uint64_t pendingChecked = 0;
        Int batchStart(const_cast<Int*>(&tRangeStart));
        Int centerKey;
        Point centerPoint;
        bool hasCenterPoint = false;

        if (sequentialMode) {
            centerKey = bigNumAddU64(batchStart, HALF_BATCH - 1);
            centerPoint = secp.ComputePublicKey(&centerKey);
            hasCenterPoint = true;
        }

        while (!g_found.load(std::memory_order_relaxed)) {
            if (sequentialMode) {
                if (batchStart.IsGreater(&tRangeEnd)) {
                    break;
                }
                if (!hasCenterPoint) {
                    centerPoint = secp.ComputePublicKey(&centerKey);
                    hasCenterPoint = true;
                }
            } else {
                centerKey = generateRandomPrivateKey(tRangeStart, tRangeEnd, rng);
                centerPoint = secp.ComputePublicKey(&centerKey);
            }

            bool smallCenter = isSmallKey(centerKey, HALF_BATCH);
            bool fullBatchInRange = false;
            if (!smallCenter) {
                Int batchLo = bigNumSubU64(centerKey, HALF_BATCH - 1);
                Int batchHi = bigNumAddU64(centerKey, HALF_BATCH);
                fullBatchInRange = !batchLo.IsLower(&tRangeStart) && !batchHi.IsGreater(&tRangeEnd);
            }

            if (fullBatchInRange) {
                Fe256 cx, cy;
                feFromInt(cx, centerPoint.x);
                feFromInt(cy, centerPoint.y);

                for (int i = 0; i < HALF_BATCH; ++i) {
                    feSub(deltaX[i], gX[i], cx);
                }
                feBatchInv(deltaX, subp, HALF_BATCH);

                int slot = 0;
                packPubKeyWords(cx, cy.v[0], pubW, slot);
                offsetBatch[slot++] = 0;

                {
                    constexpr int last = HALF_BATCH - 1;
                    Fe256 dy, s, rx, ry, sumX;
                    feAdd(sumX, cx, gX[last]);
                    feSub(dy, gY[last], cy);
                    feMulK1(s, dy, deltaX[last]);
                    feSqrK1(rx, s);
                    feSub(rx, rx, sumX);
                    feSub(ry, cx, rx);
                    feMulK1(ry, ry, s);
                    feSub(ry, ry, cy);

                    packPubKeyWords(rx, ry.v[0], pubW, slot);
                    offsetBatch[slot++] = HALF_BATCH;
                }

                for (int i = 0; i < HALF_BATCH - 1; ++i) {
                    const Fe256& invDx = deltaX[i];
                    const Fe256& gy = gY[i];
                    Fe256 sumX;
                    feAdd(sumX, cx, gX[i]);

                    // center + (i + 1)*G
                    {
                        Fe256 dy, s, rx, ry;
                        feSub(dy, gy, cy);
                        feMulK1(s, dy, invDx);
                        feSqrK1(rx, s);
                        feSub(rx, rx, sumX);
                        feSub(ry, cx, rx);
                        feMulK1(ry, ry, s);
                        feSub(ry, ry, cy);

                        packPubKeyWords(rx, ry.v[0], pubW, slot);
                        offsetBatch[slot++] = i + 1;
                    }

                    // center - (i + 1)*G via u = (gy + cy)*invDx = -slope
                    {
                        Fe256 sy, u, rx, ry;
                        feAdd(sy, gy, cy);
                        feMulK1(u, sy, invDx);
                        feSqrK1(rx, u);
                        feSub(rx, rx, sumX);
                        feSub(ry, rx, cx);
                        feMulK1(ry, ry, u);
                        feSub(ry, ry, cy);

                        packPubKeyWords(rx, ry.v[0], pubW, slot);
                        offsetBatch[slot++] = -(i + 1);
                    }

                    if (slot == HASH_BATCH_SIZE) {
                        pendingChecked += HASH_BATCH_SIZE;
                        slot = 0;
                        int hit = hash160MatchAvx2(pubW, HASH_BATCH_SIZE, targetVec);
                        if (hit >= 0) {
                            if (!g_found.exchange(true)) {
                                int32_t off = offsetBatch[hit];
                                Int key = (off >= 0) ? bigNumAddU64(centerKey, static_cast<uint64_t>(off))
                                                     : bigNumSubU64(centerKey, static_cast<uint64_t>(-off));
                                foundPrivKey.Set(&key);
                            }
                            break;
                        }
                    }
                }
            } else {
                int slot = 0;
                Int k = sequentialMode ? batchStart
                                       : (smallCenter ? tRangeStart : bigNumSubU64(centerKey, HALF_BATCH - 1));
                if (k.IsLower(&tRangeStart)) k.Set(&tRangeStart);

                Int batchLimit = bigNumAddU64(centerKey, HALF_BATCH);
                if (batchLimit.IsGreater(&tRangeEnd)) batchLimit.Set(&tRangeEnd);

                while (!k.IsGreater(&batchLimit) && !g_found.load(std::memory_order_relaxed)) {
                    Point pt = secp.ComputePublicKey(&k);
                    Fe256 px;
                    feFromInt(px, pt.x);
                    packPubKeyWords(px, pt.y.bits64[0], pubW, slot);
                    keyBatch[slot].Set(&k);
                    ++slot;
                    ++pendingChecked;

                    if (slot == HASH_BATCH_SIZE) {
                        int hit = hash160MatchAvx2(pubW, slot, targetVec);
                        slot = 0;
                        if (hit >= 0) {
                            if (!g_found.exchange(true)) {
                                foundPrivKey.Set(&keyBatch[hit]);
                            }
                            break;
                        }
                    }
                    k = bigNumAddU64(k, 1);
                }

                if (slot > 0 && !g_found.load(std::memory_order_relaxed)) {
                    for (int pad = slot; pad < HASH_BATCH_SIZE; ++pad) {
                        for (int w = 0; w < 9; ++w) {
                            pubW[w][pad] = pubW[w][0];
                        }
                    }
                    int hit = hash160MatchAvx2(pubW, slot, targetVec);
                    if (hit >= 0 && !g_found.exchange(true)) {
                        foundPrivKey.Set(&keyBatch[hit]);
                    }
                }
            }

            if (pendingChecked >= 16384) {
                g_totalChecked.fetch_add(pendingChecked, std::memory_order_relaxed);
                pendingChecked = 0;
            }

            if (sequentialMode) {
                batchStart = bigNumAddU64(batchStart, BATCH_KEYS);
                if (batchStart.IsGreater(&tRangeEnd) || g_found.load(std::memory_order_relaxed)) {
                    break;
                }
                centerKey = bigNumAddU64(centerKey, BATCH_KEYS);
                if (centerPoint.x.IsEqual(&stridePoint.x)) {
                    hasCenterPoint = false;
                } else {
                    centerPoint = secp.AddDirect(centerPoint, stridePoint);
                }
            }
        }

        if (pendingChecked > 0) {
            g_totalChecked.fetch_add(pendingChecked, std::memory_order_relaxed);
        }
    }

    auto wallEnd = std::chrono::steady_clock::now();
    searchDone.store(true, std::memory_order_relaxed);
    if (monitorThread.joinable()) {
        monitorThread.join();
    }
    if (printedLiveStatus.load(std::memory_order_relaxed)) {
        std::cout << "\n";
    }

    double elapsedSec = std::chrono::duration<double>(wallEnd - wallStart).count();
    uint64_t totalChecked = g_totalChecked.load(std::memory_order_relaxed);
    double totalMkeys = (elapsedSec > 0.0) ? (static_cast<double>(totalChecked) / 1e6 / elapsedSec) : 0.0;

    std::cout << "\n==================== Summary =====================\n"
              << "Total Checked  : " << totalChecked << "\n"
              << "Elapsed Time   : " << std::fixed << std::setprecision(3) << elapsedSec << " s\n"
              << "Speed          : " << std::fixed << std::setprecision(2) << totalMkeys << " Mkeys/s\n";

    if (g_found.load()) {
        std::string privHex = intToHexPadded(foundPrivKey);
        std::cout << "STATUS         : KEY FOUND!\n"
                  << "Private Key    : " << privHex << "\n";

        std::ofstream out(outputFile, std::ios::app);
        if (out.is_open()) {
            out << "Hash160: " << targetHashStr << " | Private Key: " << privHex << "\n";
        }
    } else {
        std::cout << "STATUS         : Search completed (key not found in range).\n";
    }
    std::cout << "==================================================\n";

    return 0;
}
