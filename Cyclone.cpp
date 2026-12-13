#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <array>
#include <string>
#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <cmath>
#include <chrono>
#include <thread>
#include <mutex>
#include <atomic>
#include <random>
#include <algorithm>
#include <iomanip>
#include <immintrin.h>
#include <omp.h>

#ifdef _MSC_VER
#include <intrin.h>
#endif

#include "SECP256K1.h"
#include "Int.h"
#include "IntGroup.h"
#include "Point.h"
#include "Random.h"
#include "Timer.h"
#include "sha256_avx2.h"
#include "ripemd160_avx2.h"

constexpr int POINTS_BATCH_SIZE = 256;
constexpr int HASH_BATCH_SIZE = 8;

static std::atomic<bool> g_found(false);
static std::atomic<uint64_t> g_totalCompared(0);
static std::mutex g_outputMutex;

struct ThreadRange {
    Int start;
    Int end;
};

static Int bigNumAdd(const Int& a, const Int& b) {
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
        __uint128_t s = (__uint128_t)a.bits64[i] + (__uint128_t)b.bits64[i] + carry;
        res.bits64[i] = (uint64_t)s;
        carry = s >> 64;
    }
    res.bits64[4] = (uint64_t)carry;
#endif
    return res;
}

static Int bigNumSub(const Int& a, const Int& b) {
    Int res;
    res.SetInt32(0);
#ifdef _MSC_VER
    unsigned char borrow = 0;
    for (int i = 0; i < 4; ++i) {
        borrow = _subborrow_u64(borrow, a.bits64[i], b.bits64[i], &res.bits64[i]);
    }
    res.bits64[4] = 0;
#else
    uint64_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        uint64_t diff = a.bits64[i] - b.bits64[i] - borrow;
        borrow = (a.bits64[i] < b.bits64[i] + borrow || (borrow && b.bits64[i] == UINT64_MAX)) ? 1 : 0;
        res.bits64[i] = diff;
    }
    res.bits64[4] = 0;
#endif
    return res;
}

static Int bigNumAddU64(const Int& a, uint64_t val) {
    Int b;
    b.SetInt32(0);
    b.bits64[0] = val;
    return bigNumAdd(a, b);
}

static Int bigNumSubU64(const Int& a, uint64_t val) {
    Int b;
    b.SetInt32(0);
    b.bits64[0] = val;
    return bigNumSub(a, b);
}

static void bigNumDivide(const Int& numerator, uint64_t divisor, Int& quotient, uint64_t& remainder) {
    quotient.SetInt32(0);
    remainder = 0;
    if (divisor == 0) return;

#ifdef _MSC_VER
    for (int i = 3; i >= 0; --i) {
        quotient.bits64[i] = _udiv128(remainder, numerator.bits64[i], divisor, &remainder);
    }
#else
    for (int i = 3; i >= 0; --i) {
        __uint128_t temp = ((__uint128_t)remainder << 64) | numerator.bits64[i];
        quotient.bits64[i] = (uint64_t)(temp / divisor);
        remainder = (uint64_t)(temp % divisor);
    }
#endif
}

static void bigNumMod(const Int& numerator, const Int& modulus, Int& remainder) {
    Int numCopy(const_cast<Int*>(&numerator));
    Int modCopy(const_cast<Int*>(&modulus));
    if (modCopy.IsZero()) {
        remainder.SetInt32(0);
        return;
    }
    numCopy.Mod(&modCopy);
    remainder.Set(&numCopy);
}

static std::string intToHexPadded(const Int& val) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 3; i >= 0; --i) {
        oss << std::setw(16) << val.bits64[i];
    }
    return oss.str();
}

static bool parseHexToInt(const std::string& hexStr, Int& out) {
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

static bool parseHash160(const std::string& hexStr, std::array<uint8_t, 20>& out) {
    std::string clean = hexStr;
    if (clean.rfind("0x", 0) == 0 || clean.rfind("0X", 0) == 0) {
        clean = clean.substr(2);
    }
    if (clean.size() != 40) return false;
    for (size_t i = 0; i < 20; ++i) {
        std::string byteStr = clean.substr(i * 2, 2);
        char* endPtr = nullptr;
        unsigned long val = std::strtoul(byteStr.c_str(), &endPtr, 16);
        if (!endPtr || *endPtr != '\0') return false;
        out[i] = static_cast<uint8_t>(val);
    }
    return true;
}

static Int generateRandomPrivateKey(const Int& minKey, const Int& maxKey, std::mt19937_64& rng) {
    Int rangeSpan = bigNumSub(maxKey, minKey);
    rangeSpan = bigNumAddU64(rangeSpan, 1);

    Int randVal;
    randVal.SetInt32(0);
    for (int i = 0; i < 4; ++i) {
        randVal.bits64[i] = rng();
    }
    randVal.bits64[4] = 0;

    Int offset;
    bigNumMod(randVal, rangeSpan, offset);
    return bigNumAdd(minKey, offset);
}

static void computeCompressedPubKeyBytes(const Point& pt, uint8_t out[33]) {
    out[0] = ((pt.y.bits64[0] & 1ULL) == 0) ? 0x02 : 0x03;
    for (int i = 0; i < 4; ++i) {
        uint64_t limb = pt.x.bits64[3 - i];
        for (int b = 0; b < 8; ++b) {
            out[1 + i * 8 + b] = static_cast<uint8_t>((limb >> (56 - b * 8)) & 0xFF);
        }
    }
}

static Point negateSecpPoint(const Point& pt) {
    Point negPt;
    negPt.x.Set(const_cast<Int*>(&pt.x));
    negPt.y.Set(const_cast<Int*>(&pt.y));
    negPt.z.Set(const_cast<Int*>(&pt.z));
    negPt.y.ModNeg();
    return negPt;
}

static void flushHashBatch(
    uint8_t pubBatch[HASH_BATCH_SIZE][33],
    Int keyBatch[HASH_BATCH_SIZE],
    int count,
    const std::array<uint8_t, 20>& targetHash160,
    Int& foundPrivKey
) {
    if (count <= 0) return;

    for (int i = count; i < HASH_BATCH_SIZE; ++i) {
        std::memcpy(pubBatch[i], pubBatch[0], 33);
        keyBatch[i].Set(&keyBatch[0]);
    }

    alignas(32) uint8_t shaOut[HASH_BATCH_SIZE][32];
    alignas(32) uint8_t rmdOut[HASH_BATCH_SIZE][20];

    sha256avx2_8B(
        pubBatch[0], pubBatch[1], pubBatch[2], pubBatch[3],
        pubBatch[4], pubBatch[5], pubBatch[6], pubBatch[7],
        shaOut[0], shaOut[1], shaOut[2], shaOut[3],
        shaOut[4], shaOut[5], shaOut[6], shaOut[7]
    );

    ripemd160avx2::ripemd160avx2_32(
        shaOut[0], shaOut[1], shaOut[2], shaOut[3],
        shaOut[4], shaOut[5], shaOut[6], shaOut[7],
        rmdOut[0], rmdOut[1], rmdOut[2], rmdOut[3],
        rmdOut[4], rmdOut[5], rmdOut[6], rmdOut[7]
    );

    for (int i = 0; i < count; ++i) {
        if (std::memcmp(rmdOut[i], targetHash160.data(), 20) == 0) {
            if (!g_found.exchange(true)) {
                foundPrivKey.Set(&keyBatch[i]);
            }
            return;
        }
    }
}

static void printUsage(const char* prog) {
    std::cout << "Usage: " << prog << " -h <hash160> (-p <puzzle_bits> | -r <startHex:endHex>) [options]\n"
              << "Options:\n"
              << "  -h <hash160>           Target 20-byte compressed Hash160 in hex (40 chars)\n"
              << "  -p <bits>              Bitcoin puzzle bit length (1..256)\n"
              << "  -r <start:end>         Inclusive hex private key range\n"
              << "  -t <threads>           Number of CPU threads (1 to max available, or 'max')\n"
              << "  -S                     Sequential scan mode (default is random start per batch)\n"
              << "  -o <file>              Output file for found key (default: KEYFOUND.txt)\n";
}

int main(int argc, char* argv[]) {
    std::string targetHashStr;
    std::string rangeStr;
    std::string outputFile = "KEYFOUND.txt";
    int puzzleBits = 0;
    bool sequentialMode = false;
    int maxHwThreads = (std::max)(1, omp_get_num_procs());
    int requestedThreads = maxHwThreads;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" && i + 1 < argc) {
            targetHashStr = argv[++i];
        } else if (arg == "-p" && i + 1 < argc) {
            puzzleBits = std::atoi(argv[++i]);
        } else if (arg == "-r" && i + 1 < argc) {
            rangeStr = argv[++i];
        } else if (arg == "-t" && i + 1 < argc) {
            std::string tVal = argv[++i];
            if (tVal == "max" || tVal == "MAX") {
                requestedThreads = maxHwThreads;
            } else {
                requestedThreads = std::atoi(tVal.c_str());
                if (requestedThreads < 1 || requestedThreads > maxHwThreads) {
                    std::cerr << "Error: Thread count (-t) must be between 1 and " << maxHwThreads << ".\n";
                    return 1;
                }
            }
        } else if (arg == "-S") {
            sequentialMode = true;
        } else if (arg == "-o" && i + 1 < argc) {
            outputFile = argv[++i];
        } else if (arg == "--help") {
            printUsage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            printUsage(argv[0]);
            return 1;
        }
    }

    std::array<uint8_t, 20> targetHash160;
    if (!parseHash160(targetHashStr, targetHash160)) {
        std::cerr << "Error: Invalid or missing target -h <hash160> (expected 40 hex characters).\n";
        printUsage(argv[0]);
        return 1;
    }

    Int minKey, maxKey;
    minKey.SetInt32(0);
    maxKey.SetInt32(0);

    if (puzzleBits > 0) {
        if (puzzleBits < 1 || puzzleBits > 256) {
            std::cerr << "Error: Puzzle bits (-p) must be between 1 and 256.\n";
            return 1;
        }
        minKey.SetInt32(1);
        minKey.ShiftL(puzzleBits - 1);

        if (puzzleBits == 256) {
            maxKey.SetBase16(const_cast<char*>("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140"));
        } else {
            maxKey.SetInt32(1);
            maxKey.ShiftL(puzzleBits);
            maxKey = bigNumSubU64(maxKey, 1);
        }
    } else if (!rangeStr.empty()) {
        size_t colonPos = rangeStr.find(':');
        if (colonPos == std::string::npos) {
            std::cerr << "Error: Range (-r) must be formatted as startHex:endHex.\n";
            return 1;
        }
        std::string startHex = rangeStr.substr(0, colonPos);
        std::string endHex = rangeStr.substr(colonPos + 1);
        if (!parseHexToInt(startHex, minKey) || !parseHexToInt(endHex, maxKey)) {
            std::cerr << "Error: Invalid hex bounds in -r argument.\n";
            return 1;
        }
        if (minKey.IsGreater(&maxKey) || minKey.IsZero()) {
            std::cerr << "Error: Range requires 1 <= start <= end.\n";
            return 1;
        }
    } else {
        std::cerr << "Error: Must specify either -p <bits> or -r <startHex:endHex>.\n";
        printUsage(argv[0]);
        return 1;
    }

    Int rangeSize = bigNumSub(maxKey, minKey);
    rangeSize = bigNumAddU64(rangeSize, 1);

    int numCPUs = requestedThreads;
    if (rangeSize.bits64[3] == 0 && rangeSize.bits64[2] == 0 && rangeSize.bits64[1] == 0) {
        if (rangeSize.bits64[0] < static_cast<uint64_t>(numCPUs)) {
            numCPUs = static_cast<int>((std::max)(static_cast<uint64_t>(1), rangeSize.bits64[0]));
        }
    }

    Secp256K1 secp;
    secp.Init();

    std::vector<Point> G_steps(POINTS_BATCH_SIZE);
    std::vector<Point> G_neg_steps(POINTS_BATCH_SIZE);
    G_steps[0] = secp.G;
    G_neg_steps[0] = negateSecpPoint(secp.G);
    for (int i = 1; i < POINTS_BATCH_SIZE; ++i) {
        G_steps[i] = secp.AddDirect(G_steps[i - 1], secp.G);
        G_neg_steps[i] = negateSecpPoint(G_steps[i]);
    }

    Int chunkSize;
    uint64_t remainder = 0;
    bigNumDivide(rangeSize, static_cast<uint64_t>(numCPUs), chunkSize, remainder);

    std::vector<ThreadRange> threadRanges(numCPUs);
    Int cursor(const_cast<Int*>(&minKey));
    for (int t = 0; t < numCPUs; ++t) {
        threadRanges[t].start.Set(&cursor);
        Int thisChunk(const_cast<Int*>(&chunkSize));
        if (static_cast<uint64_t>(t) < remainder) {
            thisChunk = bigNumAddU64(thisChunk, 1);
        }
        Int endVal = bigNumAdd(cursor, thisChunk);
        endVal = bigNumSubU64(endVal, 1);
        threadRanges[t].end.Set(&endVal);
        cursor = bigNumAddU64(endVal, 1);
    }

    std::cout << "================= Cyclone Search =================\n"
              << "Target Hash160 : " << targetHashStr << "\n"
              << "Range Start    : " << intToHexPadded(minKey) << "\n"
              << "Range End      : " << intToHexPadded(maxKey) << "\n"
              << "Threads        : " << numCPUs << " (Hardware Max: " << maxHwThreads << ")\n"
              << "Mode           : " << (sequentialMode ? "Sequential (-S)" : "Random") << "\n"
              << "==================================================\n";

    auto startTime = std::chrono::steady_clock::now();
    Int foundPrivKey;
    foundPrivKey.SetInt32(0);

    constexpr uint64_t uniqueBatchSize = static_cast<uint64_t>(2 * POINTS_BATCH_SIZE - 1);

    #pragma omp parallel num_threads(numCPUs)
    {
        int tid = omp_get_thread_num();
        Int threadRangeStart(const_cast<Int*>(&threadRanges[tid].start));
        Int threadRangeEnd(const_cast<Int*>(&threadRanges[tid].end));

        std::random_device rd;
        std::seed_seq seed{rd(), rd(), static_cast<unsigned int>(tid),
                           static_cast<unsigned int>(std::chrono::high_resolution_clock::now().time_since_epoch().count())};
        std::mt19937_64 rng(seed);

        IntGroup modGroup(2 * POINTS_BATCH_SIZE);
        std::vector<Int> deltaX(2 * POINTS_BATCH_SIZE);
        std::vector<Int> pointBatchX(2 * POINTS_BATCH_SIZE);
        std::vector<Int> pointBatchY(2 * POINTS_BATCH_SIZE);
        std::vector<Int> keyBatchInt(2 * POINTS_BATCH_SIZE);

        alignas(32) uint8_t pubHashBatch[HASH_BATCH_SIZE][33];
        Int privHashBatch[HASH_BATCH_SIZE];
        int hashBatchCount = 0;

        uint64_t localComparedCount = 0;
        Int currentBatchStart(const_cast<Int*>(&threadRangeStart));

        while (!g_found.load(std::memory_order_relaxed)) {
            Int centerKey;
            if (sequentialMode) {
                if (currentBatchStart.IsGreater(&threadRangeEnd)) {
                    break;
                }
                centerKey = bigNumAddU64(currentBatchStart, POINTS_BATCH_SIZE - 1);
                if (centerKey.IsGreater(&threadRangeEnd)) {
                    centerKey.Set(&threadRangeEnd);
                }
            } else {
                centerKey = generateRandomPrivateKey(threadRangeStart, threadRangeEnd, rng);
            }

            Point centerPoint = secp.ComputePublicKey(&centerKey);

            int validCount = 0;

            if (!centerKey.IsLower(&threadRangeStart) && !centerKey.IsGreater(&threadRangeEnd)) {
                pointBatchX[validCount].Set(&centerPoint.x);
                pointBatchY[validCount].Set(&centerPoint.y);
                keyBatchInt[validCount].Set(&centerKey);
                ++validCount;
            }

            for (int i = 1; i < POINTS_BATCH_SIZE; ++i) {
                Int plusKey = bigNumAddU64(centerKey, static_cast<uint64_t>(i));
                if (!plusKey.IsLower(&threadRangeStart) && !plusKey.IsGreater(&threadRangeEnd)) {
                    deltaX[validCount].ModSub(&G_steps[i - 1].x, &centerPoint.x);
                    keyBatchInt[validCount].Set(&plusKey);
                    ++validCount;
                }

                Int minusKey = bigNumSubU64(centerKey, static_cast<uint64_t>(i));
                if (!minusKey.IsLower(&threadRangeStart) && !minusKey.IsGreater(&threadRangeEnd)) {
                    deltaX[validCount].ModSub(&G_neg_steps[i - 1].x, &centerPoint.x);
                    keyBatchInt[validCount].Set(&minusKey);
                    ++validCount;
                }
            }

            if (validCount > 1) {
                int startIdx = (!centerKey.IsLower(&threadRangeStart) && !centerKey.IsGreater(&threadRangeEnd)) ? 1 : 0;
                int invCount = validCount - startIdx;
                if (invCount > 0) {
                    IntGroup stepGroup(invCount);
                    stepGroup.Set(deltaX.data() + startIdx);
                    stepGroup.ModInv();
                }
            }

            int idx = 0;
            if (!centerKey.IsLower(&threadRangeStart) && !centerKey.IsGreater(&threadRangeEnd)) {
                ++idx;
            }

            for (int i = 1; i < POINTS_BATCH_SIZE; ++i) {
                Int plusKey = bigNumAddU64(centerKey, static_cast<uint64_t>(i));
                if (!plusKey.IsLower(&threadRangeStart) && !plusKey.IsGreater(&threadRangeEnd)) {
                    Int dy, slope, rx, ry;
                    dy.ModSub(&G_steps[i - 1].y, &centerPoint.y);
                    slope.ModMulK1(&dy, &deltaX[idx]);
                    rx.ModSquareK1(&slope);
                    rx.ModSub(&centerPoint.x);
                    rx.ModSub(&G_steps[i - 1].x);

                    ry.ModSub(&centerPoint.x, &rx);
                    ry.ModMulK1(&slope);
                    ry.ModSub(&centerPoint.y);

                    pointBatchX[idx].Set(&rx);
                    pointBatchY[idx].Set(&ry);
                    ++idx;
                }

                Int minusKey = bigNumSubU64(centerKey, static_cast<uint64_t>(i));
                if (!minusKey.IsLower(&threadRangeStart) && !minusKey.IsGreater(&threadRangeEnd)) {
                    Int dy, slope, rx, ry;
                    dy.ModSub(&G_neg_steps[i - 1].y, &centerPoint.y);
                    slope.ModMulK1(&dy, &deltaX[idx]);
                    rx.ModSquareK1(&slope);
                    rx.ModSub(&centerPoint.x);
                    rx.ModSub(&G_neg_steps[i - 1].x);

                    ry.ModSub(&centerPoint.x, &rx);
                    ry.ModMulK1(&slope);
                    ry.ModSub(&centerPoint.y);

                    pointBatchX[idx].Set(&rx);
                    pointBatchY[idx].Set(&ry);
                    ++idx;
                }
            }

            for (int k = 0; k < validCount; ++k) {
                Point pt;
                pt.x.Set(&pointBatchX[k]);
                pt.y.Set(&pointBatchY[k]);
                computeCompressedPubKeyBytes(pt, pubHashBatch[hashBatchCount]);
                privHashBatch[hashBatchCount].Set(&keyBatchInt[k]);
                ++hashBatchCount;
                ++localComparedCount;

                if (hashBatchCount == HASH_BATCH_SIZE) {
                    flushHashBatch(pubHashBatch, privHashBatch, HASH_BATCH_SIZE, targetHash160, foundPrivKey);
                    hashBatchCount = 0;
                    if (g_found.load(std::memory_order_relaxed)) break;
                }
            }

            if (localComparedCount >= 65536) {
                g_totalCompared.fetch_add(localComparedCount, std::memory_order_relaxed);
                localComparedCount = 0;
            }

            if (sequentialMode) {
                currentBatchStart = bigNumAddU64(currentBatchStart, uniqueBatchSize);
            }
        }

        if (hashBatchCount > 0 && !g_found.load(std::memory_order_relaxed)) {
            flushHashBatch(pubHashBatch, privHashBatch, hashBatchCount, targetHash160, foundPrivKey);
            hashBatchCount = 0;
        }

        if (localComparedCount > 0) {
            g_totalCompared.fetch_add(localComparedCount, std::memory_order_relaxed);
        }
    }

    auto endTime = std::chrono::steady_clock::now();
    double elapsedSec = std::chrono::duration<double>(endTime - startTime).count();
    uint64_t totalChecked = g_totalCompared.load();
    double mkeysPerSec = (elapsedSec > 0.0) ? (static_cast<double>(totalChecked) / 1e6 / elapsedSec) : 0.0;

    std::cout << "\n==================== Summary =====================\n"
              << "Total Checked  : " << totalChecked << "\n"
              << "Elapsed Time   : " << std::fixed << std::setprecision(3) << elapsedSec << " s\n"
              << "Speed          : " << std::fixed << std::setprecision(2) << mkeysPerSec << " Mkeys/s\n";

    if (g_found.load()) {
        std::string privHex = intToHexPadded(foundPrivKey);
        std::cout << "STATUS         : KEY FOUND!\n"
                  << "Private Key    : " << privHex << "\n";

        std::ofstream out(outputFile, std::ios::app);
        if (out.is_open()) {
            out << "Hash160: " << targetHashStr << " | Private Key: " << privHex << "\n";
            out.close();
        }
    } else {
        std::cout << "STATUS         : Search completed (key not found in range).\n";
    }
    std::cout << "==================================================\n";

    return 0;
}
