#ifndef HASH160_AVX2_H
#define HASH160_AVX2_H

#include <cstdint>
#include <immintrin.h>
#include "SecpField256.h"

namespace cyc {

constexpr int HASH_BATCH_SIZE = 8;

struct TargetHashVec {
    __m256i w[5];
};

// Packs a 33-byte compressed pubkey + 0x80 padding directly into SoA SHA-256 words W[0..8].
CYC_FORCEINLINE void packPubKeyWords(const Fe256& x, uint64_t y0, uint32_t pubW[9][HASH_BATCH_SIZE], int slot) {
    const uint32_t prefix = (y0 & 1ULL) ? 0x03U : 0x02U;
    const uint64_t x3 = x.v[3];
    const uint64_t x2 = x.v[2];
    const uint64_t x1 = x.v[1];
    const uint64_t x0 = x.v[0];

    pubW[0][slot] = (prefix << 24) | static_cast<uint32_t>(x3 >> 40);
    pubW[1][slot] = static_cast<uint32_t>(x3 >> 8);
    pubW[2][slot] = (static_cast<uint32_t>(x3) << 24) | static_cast<uint32_t>(x2 >> 40);
    pubW[3][slot] = static_cast<uint32_t>(x2 >> 8);
    pubW[4][slot] = (static_cast<uint32_t>(x2) << 24) | static_cast<uint32_t>(x1 >> 40);
    pubW[5][slot] = static_cast<uint32_t>(x1 >> 8);
    pubW[6][slot] = (static_cast<uint32_t>(x1) << 24) | static_cast<uint32_t>(x0 >> 40);
    pubW[7][slot] = static_cast<uint32_t>(x0 >> 8);
    pubW[8][slot] = (static_cast<uint32_t>(x0) << 24) | 0x00800000U;
}

CYC_FORCEINLINE __m256i ror32(__m256i x, int n) {
    return _mm256_or_si256(_mm256_srli_epi32(x, n), _mm256_slli_epi32(x, 32 - n));
}

// Fused 8-way AVX2 SHA-256 (fully unrolled, zero-elided) -> RIPEMD-160 (zero-elided) -> YMM target compare.
// Kept noinline so all 16 YMM registers are dedicated to hashing without spilling in the EC loop.
#ifdef _MSC_VER
__declspec(noinline)
#else
__attribute__((noinline))
#endif
inline int hash160MatchAvx2(
    const uint32_t pubW[9][HASH_BATCH_SIZE],
    int count,
    const TargetHashVec& target
) {
    __m256i W0  = _mm256_load_si256(reinterpret_cast<const __m256i*>(pubW[0]));
    __m256i W1  = _mm256_load_si256(reinterpret_cast<const __m256i*>(pubW[1]));
    __m256i W2  = _mm256_load_si256(reinterpret_cast<const __m256i*>(pubW[2]));
    __m256i W3  = _mm256_load_si256(reinterpret_cast<const __m256i*>(pubW[3]));
    __m256i W4  = _mm256_load_si256(reinterpret_cast<const __m256i*>(pubW[4]));
    __m256i W5  = _mm256_load_si256(reinterpret_cast<const __m256i*>(pubW[5]));
    __m256i W6  = _mm256_load_si256(reinterpret_cast<const __m256i*>(pubW[6]));
    __m256i W7  = _mm256_load_si256(reinterpret_cast<const __m256i*>(pubW[7]));
    __m256i W8  = _mm256_load_si256(reinterpret_cast<const __m256i*>(pubW[8]));
    __m256i W9  = _mm256_setzero_si256();
    __m256i W10 = _mm256_setzero_si256();
    __m256i W11 = _mm256_setzero_si256();
    __m256i W12 = _mm256_setzero_si256();
    __m256i W13 = _mm256_setzero_si256();
    __m256i W14 = _mm256_setzero_si256();
    __m256i W15 = _mm256_set1_epi32(0x00000108);

    __m256i a = _mm256_set1_epi32(0x6a09e667);
    __m256i b = _mm256_set1_epi32(0xbb67ae85);
    __m256i c = _mm256_set1_epi32(0x3c6ef372);
    __m256i d = _mm256_set1_epi32(0xa54ff53a);
    __m256i e = _mm256_set1_epi32(0x510e527f);
    __m256i f = _mm256_set1_epi32(0x9b05688c);
    __m256i g = _mm256_set1_epi32(0x1f83d9ab);
    __m256i h = _mm256_set1_epi32(0x5be0cd19);

#define SHA_SIG0(x) _mm256_xor_si256(ror32((x), 7), _mm256_xor_si256(ror32((x), 18), _mm256_srli_epi32((x), 3)))
#define SHA_SIG1(x) _mm256_xor_si256(ror32((x), 17), _mm256_xor_si256(ror32((x), 19), _mm256_srli_epi32((x), 10)))

#define SHA_STEP(A, B, C, D, E, F, G, H, KW) do {                                                     \
    __m256i s1  = _mm256_xor_si256(ror32(E, 6), _mm256_xor_si256(ror32(E, 11), ror32(E, 25)));        \
    __m256i ch  = _mm256_xor_si256(G, _mm256_and_si256(E, _mm256_xor_si256(F, G)));                   \
    __m256i t1  = _mm256_add_epi32(_mm256_add_epi32(H, s1), _mm256_add_epi32(ch, (KW)));              \
    __m256i s0  = _mm256_xor_si256(ror32(A, 2), _mm256_xor_si256(ror32(A, 13), ror32(A, 22)));        \
    __m256i maj = _mm256_or_si256(_mm256_and_si256(A, B), _mm256_and_si256(C, _mm256_or_si256(A, B)));\
    D = _mm256_add_epi32(D, t1);                                                                      \
    H = _mm256_add_epi32(t1, _mm256_add_epi32(s0, maj));                                              \
} while (0)

#define SHA_RW(A, B, C, D, E, F, G, H, Kval, Wt) SHA_STEP(A, B, C, D, E, F, G, H, _mm256_add_epi32(_mm256_set1_epi32(Kval), Wt))
#define SHA_R0(A, B, C, D, E, F, G, H, Kval)     SHA_STEP(A, B, C, D, E, F, G, H, _mm256_set1_epi32(Kval))

#define SHA_EXP_R(A, B, C, D, E, F, G, H, Kval, Wcur, Wm15, Wm7, Wm2) do {                            \
    Wcur = _mm256_add_epi32(_mm256_add_epi32(Wcur, SHA_SIG0(Wm15)), _mm256_add_epi32(Wm7, SHA_SIG1(Wm2))); \
    SHA_RW(A, B, C, D, E, F, G, H, Kval, Wcur);                                                       \
} while (0)

    // Rounds 0..15 (W9..W14 == 0 elided; Round 15 pre-adds K[15] + 0x108 = 0xc19bf27c).
    SHA_RW(a, b, c, d, e, f, g, h, 0x428a2f98, W0);
    SHA_RW(h, a, b, c, d, e, f, g, 0x71374491, W1);
    SHA_RW(g, h, a, b, c, d, e, f, 0xb5c0fbcf, W2);
    SHA_RW(f, g, h, a, b, c, d, e, 0xe9b5dba5, W3);
    SHA_RW(e, f, g, h, a, b, c, d, 0x3956c25b, W4);
    SHA_RW(d, e, f, g, h, a, b, c, 0x59f111f1, W5);
    SHA_RW(c, d, e, f, g, h, a, b, 0x923f82a4, W6);
    SHA_RW(b, c, d, e, f, g, h, a, 0xab1c5ed5, W7);
    SHA_RW(a, b, c, d, e, f, g, h, 0xd807aa98, W8);
    SHA_R0(h, a, b, c, d, e, f, g, 0x12835b01);
    SHA_R0(g, h, a, b, c, d, e, f, 0x243185be);
    SHA_R0(f, g, h, a, b, c, d, e, 0x550c7dc3);
    SHA_R0(e, f, g, h, a, b, c, d, 0x72be5d74);
    SHA_R0(d, e, f, g, h, a, b, c, 0x80deb1fe);
    SHA_R0(c, d, e, f, g, h, a, b, 0x9bdc06a7);
    SHA_R0(b, c, d, e, f, g, h, a, 0xc19bf27c);

    // Rounds 16..21 (algebraically simplified using W9..W14 == 0 and sig1(0x108) == 0x00a50000).
    W0 = _mm256_add_epi32(W0, SHA_SIG0(W1));
    SHA_RW(a, b, c, d, e, f, g, h, 0xe49b69c1, W0);

    W1 = _mm256_add_epi32(W1, _mm256_add_epi32(SHA_SIG0(W2), _mm256_set1_epi32(0x00a50000)));
    SHA_RW(h, a, b, c, d, e, f, g, 0xefbe4786, W1);

    W2 = _mm256_add_epi32(W2, _mm256_add_epi32(SHA_SIG0(W3), SHA_SIG1(W0)));
    SHA_RW(g, h, a, b, c, d, e, f, 0x0fc19dc6, W2);

    W3 = _mm256_add_epi32(W3, _mm256_add_epi32(SHA_SIG0(W4), SHA_SIG1(W1)));
    SHA_RW(f, g, h, a, b, c, d, e, 0x240ca1cc, W3);

    W4 = _mm256_add_epi32(W4, _mm256_add_epi32(SHA_SIG0(W5), SHA_SIG1(W2)));
    SHA_RW(e, f, g, h, a, b, c, d, 0x2de92c6f, W4);

    W5 = _mm256_add_epi32(W5, _mm256_add_epi32(SHA_SIG0(W6), SHA_SIG1(W3)));
    SHA_RW(d, e, f, g, h, a, b, c, 0x4a7484aa, W5);

    // Rounds 22..31
    SHA_EXP_R(c, d, e, f, g, h, a, b, 0x5cb0a9dc, W6,  W7,  W15, W4);
    SHA_EXP_R(b, c, d, e, f, g, h, a, 0x76f988da, W7,  W8,  W0,  W5);
    SHA_EXP_R(a, b, c, d, e, f, g, h, 0x983e5152, W8,  W9,  W1,  W6);
    SHA_EXP_R(h, a, b, c, d, e, f, g, 0xa831c66d, W9,  W10, W2,  W7);
    SHA_EXP_R(g, h, a, b, c, d, e, f, 0xb00327c8, W10, W11, W3,  W8);
    SHA_EXP_R(f, g, h, a, b, c, d, e, 0xbf597fc7, W11, W12, W4,  W9);
    SHA_EXP_R(e, f, g, h, a, b, c, d, 0xc6e00bf3, W12, W13, W5,  W10);
    SHA_EXP_R(d, e, f, g, h, a, b, c, 0xd5a79147, W13, W14, W6,  W11);
    SHA_EXP_R(c, d, e, f, g, h, a, b, 0x06ca6351, W14, W15, W7,  W12);
    SHA_EXP_R(b, c, d, e, f, g, h, a, 0x14292967, W15, W0,  W8,  W13);

    // Rounds 32..47
    SHA_EXP_R(a, b, c, d, e, f, g, h, 0x27b70a85, W0,  W1,  W9,  W14);
    SHA_EXP_R(h, a, b, c, d, e, f, g, 0x2e1b2138, W1,  W2,  W10, W15);
    SHA_EXP_R(g, h, a, b, c, d, e, f, 0x4d2c6dfc, W2,  W3,  W11, W0);
    SHA_EXP_R(f, g, h, a, b, c, d, e, 0x53380d13, W3,  W4,  W12, W1);
    SHA_EXP_R(e, f, g, h, a, b, c, d, 0x650a7354, W4,  W5,  W13, W2);
    SHA_EXP_R(d, e, f, g, h, a, b, c, 0x766a0abb, W5,  W6,  W14, W3);
    SHA_EXP_R(c, d, e, f, g, h, a, b, 0x81c2c92e, W6,  W7,  W15, W4);
    SHA_EXP_R(b, c, d, e, f, g, h, a, 0x92722c85, W7,  W8,  W0,  W5);
    SHA_EXP_R(a, b, c, d, e, f, g, h, 0xa2bfe8a1, W8,  W9,  W1,  W6);
    SHA_EXP_R(h, a, b, c, d, e, f, g, 0xa81a664b, W9,  W10, W2,  W7);
    SHA_EXP_R(g, h, a, b, c, d, e, f, 0xc24b8b70, W10, W11, W3,  W8);
    SHA_EXP_R(f, g, h, a, b, c, d, e, 0xc76c51a3, W11, W12, W4,  W9);
    SHA_EXP_R(e, f, g, h, a, b, c, d, 0xd192e819, W12, W13, W5,  W10);
    SHA_EXP_R(d, e, f, g, h, a, b, c, 0xd6990624, W13, W14, W6,  W11);
    SHA_EXP_R(c, d, e, f, g, h, a, b, 0xf40e3585, W14, W15, W7,  W12);
    SHA_EXP_R(b, c, d, e, f, g, h, a, 0x106aa070, W15, W0,  W8,  W13);

    // Rounds 48..63
    SHA_EXP_R(a, b, c, d, e, f, g, h, 0x19a4c116, W0,  W1,  W9,  W14);
    SHA_EXP_R(h, a, b, c, d, e, f, g, 0x1e376c08, W1,  W2,  W10, W15);
    SHA_EXP_R(g, h, a, b, c, d, e, f, 0x2748774c, W2,  W3,  W11, W0);
    SHA_EXP_R(f, g, h, a, b, c, d, e, 0x34b0bcb5, W3,  W4,  W12, W1);
    SHA_EXP_R(e, f, g, h, a, b, c, d, 0x391c0cb3, W4,  W5,  W13, W2);
    SHA_EXP_R(d, e, f, g, h, a, b, c, 0x4ed8aa4a, W5,  W6,  W14, W3);
    SHA_EXP_R(c, d, e, f, g, h, a, b, 0x5b9cca4f, W6,  W7,  W15, W4);
    SHA_EXP_R(b, c, d, e, f, g, h, a, 0x682e6ff3, W7,  W8,  W0,  W5);
    SHA_EXP_R(a, b, c, d, e, f, g, h, 0x748f82ee, W8,  W9,  W1,  W6);
    SHA_EXP_R(h, a, b, c, d, e, f, g, 0x78a5636f, W9,  W10, W2,  W7);
    SHA_EXP_R(g, h, a, b, c, d, e, f, 0x84c87814, W10, W11, W3,  W8);
    SHA_EXP_R(f, g, h, a, b, c, d, e, 0x8cc70208, W11, W12, W4,  W9);
    SHA_EXP_R(e, f, g, h, a, b, c, d, 0x90befffa, W12, W13, W5,  W10);
    SHA_EXP_R(d, e, f, g, h, a, b, c, 0xa4506ceb, W13, W14, W6,  W11);
    SHA_EXP_R(c, d, e, f, g, h, a, b, 0xbef9a3f7, W14, W15, W7,  W12);
    SHA_EXP_R(b, c, d, e, f, g, h, a, 0xc67178f2, W15, W0,  W8,  W13);

#undef SHA_SIG0
#undef SHA_SIG1
#undef SHA_STEP
#undef SHA_RW
#undef SHA_R0
#undef SHA_EXP_R

    // Byte-swap SHA-256 big-endian output directly into RIPEMD-160 little-endian message words.
    const __m256i bswap32 = _mm256_setr_epi8(
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12,
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);

    const __m256i w0  = _mm256_shuffle_epi8(_mm256_add_epi32(a, _mm256_set1_epi32(0x6a09e667)), bswap32);
    const __m256i w1  = _mm256_shuffle_epi8(_mm256_add_epi32(b, _mm256_set1_epi32(0xbb67ae85)), bswap32);
    const __m256i w2  = _mm256_shuffle_epi8(_mm256_add_epi32(c, _mm256_set1_epi32(0x3c6ef372)), bswap32);
    const __m256i w3  = _mm256_shuffle_epi8(_mm256_add_epi32(d, _mm256_set1_epi32(0xa54ff53a)), bswap32);
    const __m256i w4  = _mm256_shuffle_epi8(_mm256_add_epi32(e, _mm256_set1_epi32(0x510e527f)), bswap32);
    const __m256i w5  = _mm256_shuffle_epi8(_mm256_add_epi32(f, _mm256_set1_epi32(0x9b05688c)), bswap32);
    const __m256i w6  = _mm256_shuffle_epi8(_mm256_add_epi32(g, _mm256_set1_epi32(0x1f83d9ab)), bswap32);
    const __m256i w7  = _mm256_shuffle_epi8(_mm256_add_epi32(h, _mm256_set1_epi32(0x5be0cd19)), bswap32);
    const __m256i w8  = _mm256_set1_epi32(0x00000080);
    const __m256i w14 = _mm256_set1_epi32(256);

    __m256i a1 = _mm256_set1_epi32(0x67452301);
    __m256i b1 = _mm256_set1_epi32(0xEFCDAB89);
    __m256i c1 = _mm256_set1_epi32(0x98BADCFE);
    __m256i d1 = _mm256_set1_epi32(0x10325476);
    __m256i e1 = _mm256_set1_epi32(0xC3D2E1F0);
    __m256i a2 = a1, b2 = b1, c2 = c1, d2 = d1, e2 = e1;
    __m256i u;

#define RMD_NOT(x) _mm256_xor_si256((x), _mm256_set1_epi32(-1))
#define RMD_ROL(x, n) _mm256_or_si256(_mm256_slli_epi32((x), (n)), _mm256_srli_epi32((x), 32 - (n)))
#define RMD_F1(x, y, z) _mm256_xor_si256((x), _mm256_xor_si256((y), (z)))
#define RMD_F2(x, y, z) _mm256_or_si256(_mm256_and_si256((x), (y)), _mm256_andnot_si256((x), (z)))
#define RMD_F3(x, y, z) _mm256_xor_si256(_mm256_or_si256((x), RMD_NOT(y)), (z))
#define RMD_F4(x, y, z) _mm256_or_si256(_mm256_and_si256((x), (z)), _mm256_andnot_si256((z), (y)))
#define RMD_F5(x, y, z) _mm256_xor_si256((x), _mm256_or_si256((y), RMD_NOT(z)))

#define RMD_R(A, B, C, D, E, F, X, Kval, r)                                                               \
    u = _mm256_add_epi32(_mm256_add_epi32((A), (F)), _mm256_add_epi32((X), _mm256_set1_epi32(Kval)));     \
    A = _mm256_add_epi32(RMD_ROL(u, r), (E));                                                             \
    C = RMD_ROL(C, 10);
#define RMD_R_Z(A, B, C, D, E, F, Kval, r)                                                                \
    u = _mm256_add_epi32(_mm256_add_epi32((A), (F)), _mm256_set1_epi32(Kval));                           \
    A = _mm256_add_epi32(RMD_ROL(u, r), (E));                                                             \
    C = RMD_ROL(C, 10);
#define RMD_R_K0(A, B, C, D, E, F, X, r)                                                                  \
    u = _mm256_add_epi32(_mm256_add_epi32((A), (F)), (X));                                               \
    A = _mm256_add_epi32(RMD_ROL(u, r), (E));                                                             \
    C = RMD_ROL(C, 10);
#define RMD_R_K0Z(A, B, C, D, E, F, r)                                                                    \
    u = _mm256_add_epi32((A), (F));                                                                       \
    A = _mm256_add_epi32(RMD_ROL(u, r), (E));                                                             \
    C = RMD_ROL(C, 10);

#define R11(A, B, C, D, E, X, r) RMD_R_K0(A, B, C, D, E, RMD_F1(B, C, D), X, r)
#define R11Z(A, B, C, D, E, r)   RMD_R_K0Z(A, B, C, D, E, RMD_F1(B, C, D), r)
#define R21(A, B, C, D, E, X, r) RMD_R(A, B, C, D, E, RMD_F2(B, C, D), X, 0x5A827999U, r)
#define R21Z(A, B, C, D, E, r)   RMD_R_Z(A, B, C, D, E, RMD_F2(B, C, D), 0x5A827999U, r)
#define R31(A, B, C, D, E, X, r) RMD_R(A, B, C, D, E, RMD_F3(B, C, D), X, 0x6ED9EBA1U, r)
#define R31Z(A, B, C, D, E, r)   RMD_R_Z(A, B, C, D, E, RMD_F3(B, C, D), 0x6ED9EBA1U, r)
#define R41(A, B, C, D, E, X, r) RMD_R(A, B, C, D, E, RMD_F4(B, C, D), X, 0x8F1BBCDCU, r)
#define R41Z(A, B, C, D, E, r)   RMD_R_Z(A, B, C, D, E, RMD_F4(B, C, D), 0x8F1BBCDCU, r)
#define R51(A, B, C, D, E, X, r) RMD_R(A, B, C, D, E, RMD_F5(B, C, D), X, 0xA953FD4EU, r)
#define R51Z(A, B, C, D, E, r)   RMD_R_Z(A, B, C, D, E, RMD_F5(B, C, D), 0xA953FD4EU, r)
#define R12(A, B, C, D, E, X, r) RMD_R(A, B, C, D, E, RMD_F5(B, C, D), X, 0x50A28BE6U, r)
#define R12Z(A, B, C, D, E, r)   RMD_R_Z(A, B, C, D, E, RMD_F5(B, C, D), 0x50A28BE6U, r)
#define R22(A, B, C, D, E, X, r) RMD_R(A, B, C, D, E, RMD_F4(B, C, D), X, 0x5C4DD124U, r)
#define R22Z(A, B, C, D, E, r)   RMD_R_Z(A, B, C, D, E, RMD_F4(B, C, D), 0x5C4DD124U, r)
#define R32(A, B, C, D, E, X, r) RMD_R(A, B, C, D, E, RMD_F3(B, C, D), X, 0x6D703EF3U, r)
#define R32Z(A, B, C, D, E, r)   RMD_R_Z(A, B, C, D, E, RMD_F3(B, C, D), 0x6D703EF3U, r)
#define R42(A, B, C, D, E, X, r) RMD_R(A, B, C, D, E, RMD_F2(B, C, D), X, 0x7A6D76E9U, r)
#define R42Z(A, B, C, D, E, r)   RMD_R_Z(A, B, C, D, E, RMD_F2(B, C, D), 0x7A6D76E9U, r)
#define R52(A, B, C, D, E, X, r) RMD_R_K0(A, B, C, D, E, RMD_F1(B, C, D), X, r)
#define R52Z(A, B, C, D, E, r)   RMD_R_K0Z(A, B, C, D, E, RMD_F1(B, C, D), r)

    R11(a1, b1, c1, d1, e1, w0,  11);   R12(a2, b2, c2, d2, e2, w5,  8);
    R11(e1, a1, b1, c1, d1, w1,  14);   R12(e2, a2, b2, c2, d2, w14, 9);
    R11(d1, e1, a1, b1, c1, w2,  15);   R12(d2, e2, a2, b2, c2, w7,  9);
    R11(c1, d1, e1, a1, b1, w3,  12);   R12(c2, d2, e2, a2, b2, w0,  11);
    R11(b1, c1, d1, e1, a1, w4,  5);    R12Z(b2, c2, d2, e2, a2, 13);
    R11(a1, b1, c1, d1, e1, w5,  8);    R12(a2, b2, c2, d2, e2, w2,  15);
    R11(e1, a1, b1, c1, d1, w6,  7);    R12Z(e2, a2, b2, c2, d2, 15);
    R11(d1, e1, a1, b1, c1, w7,  9);    R12(d2, e2, a2, b2, c2, w4,  5);
    R11(c1, d1, e1, a1, b1, w8,  11);   R12Z(c2, d2, e2, a2, b2, 7);
    R11Z(b1, c1, d1, e1, a1, 13);       R12(b2, c2, d2, e2, a2, w6,  7);
    R11Z(a1, b1, c1, d1, e1, 14);       R12Z(a2, b2, c2, d2, e2, 8);
    R11Z(e1, a1, b1, c1, d1, 15);       R12(e2, a2, b2, c2, d2, w8,  11);
    R11Z(d1, e1, a1, b1, c1, 6);        R12(d2, e2, a2, b2, c2, w1,  14);
    R11Z(c1, d1, e1, a1, b1, 7);        R12Z(c2, d2, e2, a2, b2, 14);
    R11(b1, c1, d1, e1, a1, w14, 9);    R12(b2, c2, d2, e2, a2, w3,  12);
    R11Z(a1, b1, c1, d1, e1, 8);        R12Z(a2, b2, c2, d2, e2, 6);

    R21(e1, a1, b1, c1, d1, w7,  7);    R22(e2, a2, b2, c2, d2, w6,  9);
    R21(d1, e1, a1, b1, c1, w4,  6);    R22Z(d2, e2, a2, b2, c2, 13);
    R21Z(c1, d1, e1, a1, b1, 8);        R22(c2, d2, e2, a2, b2, w3,  15);
    R21(b1, c1, d1, e1, a1, w1,  13);   R22(b2, c2, d2, e2, a2, w7,  7);
    R21Z(a1, b1, c1, d1, e1, 11);       R22(a2, b2, c2, d2, e2, w0,  12);
    R21(e1, a1, b1, c1, d1, w6,  9);    R22Z(e2, a2, b2, c2, d2, 8);
    R21Z(d1, e1, a1, b1, c1, 7);        R22(d2, e2, a2, b2, c2, w5,  9);
    R21(c1, d1, e1, a1, b1, w3,  15);   R22Z(c2, d2, e2, a2, b2, 11);
    R21Z(b1, c1, d1, e1, a1, 7);        R22(b2, c2, d2, e2, a2, w14, 7);
    R21(a1, b1, c1, d1, e1, w0,  12);   R22Z(a2, b2, c2, d2, e2, 7);
    R21Z(e1, a1, b1, c1, d1, 15);       R22(e2, a2, b2, c2, d2, w8,  12);
    R21(d1, e1, a1, b1, c1, w5,  9);    R22Z(d2, e2, a2, b2, c2, 7);
    R21(c1, d1, e1, a1, b1, w2,  11);   R22(c2, d2, e2, a2, b2, w4,  6);
    R21(b1, c1, d1, e1, a1, w14, 7);    R22Z(b2, c2, d2, e2, a2, 15);
    R21Z(a1, b1, c1, d1, e1, 13);       R22(a2, b2, c2, d2, e2, w1,  13);
    R21(e1, a1, b1, c1, d1, w8,  12);   R22(e2, a2, b2, c2, d2, w2,  11);

    R31(d1, e1, a1, b1, c1, w3,  11);   R32Z(d2, e2, a2, b2, c2, 9);
    R31Z(c1, d1, e1, a1, b1, 13);       R32(c2, d2, e2, a2, b2, w5,  7);
    R31(b1, c1, d1, e1, a1, w14, 6);    R32(b2, c2, d2, e2, a2, w1,  15);
    R31(a1, b1, c1, d1, e1, w4,  7);    R32(a2, b2, c2, d2, e2, w3,  11);
    R31Z(e1, a1, b1, c1, d1, 14);       R32(e2, a2, b2, c2, d2, w7,  8);
    R31Z(d1, e1, a1, b1, c1, 9);        R32(d2, e2, a2, b2, c2, w14, 6);
    R31(c1, d1, e1, a1, b1, w8,  13);   R32(c2, d2, e2, a2, b2, w6,  6);
    R31(b1, c1, d1, e1, a1, w1,  15);   R32Z(b2, c2, d2, e2, a2, 14);
    R31(a1, b1, c1, d1, e1, w2,  14);   R32Z(a2, b2, c2, d2, e2, 12);
    R31(e1, a1, b1, c1, d1, w7,  8);    R32(e2, a2, b2, c2, d2, w8,  13);
    R31(d1, e1, a1, b1, c1, w0,  13);   R32Z(d2, e2, a2, b2, c2, 5);
    R31(c1, d1, e1, a1, b1, w6,  6);    R32(c2, d2, e2, a2, b2, w2,  14);
    R31Z(b1, c1, d1, e1, a1, 5);        R32Z(b2, c2, d2, e2, a2, 13);
    R31Z(a1, b1, c1, d1, e1, 12);       R32(a2, b2, c2, d2, e2, w0,  13);
    R31(e1, a1, b1, c1, d1, w5,  7);    R32(e2, a2, b2, c2, d2, w4,  7);
    R31Z(d1, e1, a1, b1, c1, 5);        R32Z(d2, e2, a2, b2, c2, 5);

    R41(c1, d1, e1, a1, b1, w1,  11);   R42(c2, d2, e2, a2, b2, w8,  15);
    R41Z(b1, c1, d1, e1, a1, 12);       R42(b2, c2, d2, e2, a2, w6,  5);
    R41Z(a1, b1, c1, d1, e1, 14);       R42(a2, b2, c2, d2, e2, w4,  8);
    R41Z(e1, a1, b1, c1, d1, 15);       R42(e2, a2, b2, c2, d2, w1,  11);
    R41(d1, e1, a1, b1, c1, w0,  14);   R42(d2, e2, a2, b2, c2, w3,  14);
    R41(c1, d1, e1, a1, b1, w8,  15);   R42Z(c2, d2, e2, a2, b2, 14);
    R41Z(b1, c1, d1, e1, a1, 9);        R42Z(b2, c2, d2, e2, a2, 6);
    R41(a1, b1, c1, d1, e1, w4,  8);    R42(a2, b2, c2, d2, e2, w0,  14);
    R41Z(e1, a1, b1, c1, d1, 9);        R42(e2, a2, b2, c2, d2, w5,  6);
    R41(d1, e1, a1, b1, c1, w3,  14);   R42Z(d2, e2, a2, b2, c2, 9);
    R41(c1, d1, e1, a1, b1, w7,  5);    R42(c2, d2, e2, a2, b2, w2,  12);
    R41Z(b1, c1, d1, e1, a1, 6);        R42Z(b2, c2, d2, e2, a2, 9);
    R41(a1, b1, c1, d1, e1, w14, 8);    R42Z(a2, b2, c2, d2, e2, 12);
    R41(e1, a1, b1, c1, d1, w5,  6);    R42(e2, a2, b2, c2, d2, w7,  5);
    R41(d1, e1, a1, b1, c1, w6,  5);    R42Z(d2, e2, a2, b2, c2, 15);
    R41(c1, d1, e1, a1, b1, w2,  12);   R42(c2, d2, e2, a2, b2, w14, 8);

    R51(b1, c1, d1, e1, a1, w4,  9);    R52Z(b2, c2, d2, e2, a2, 8);
    R51(a1, b1, c1, d1, e1, w0,  15);   R52Z(a2, b2, c2, d2, e2, 5);
    R51(e1, a1, b1, c1, d1, w5,  5);    R52Z(e2, a2, b2, c2, d2, 12);
    R51Z(d1, e1, a1, b1, c1, 11);       R52(d2, e2, a2, b2, c2, w4,  9);
    R51(c1, d1, e1, a1, b1, w7,  6);    R52(c2, d2, e2, a2, b2, w1,  12);
    R51Z(b1, c1, d1, e1, a1, 8);        R52(b2, c2, d2, e2, a2, w5,  5);
    R51(a1, b1, c1, d1, e1, w2,  13);   R52(a2, b2, c2, d2, e2, w8,  14);
    R51Z(e1, a1, b1, c1, d1, 12);       R52(e2, a2, b2, c2, d2, w7,  6);
    R51(d1, e1, a1, b1, c1, w14, 5);    R52(d2, e2, a2, b2, c2, w6,  8);
    R51(c1, d1, e1, a1, b1, w1,  12);   R52(c2, d2, e2, a2, b2, w2,  13);
    R51(b1, c1, d1, e1, a1, w3,  13);   R52Z(b2, c2, d2, e2, a2, 6);
    R51(a1, b1, c1, d1, e1, w8,  14);   R52(a2, b2, c2, d2, e2, w14, 5);
    R51Z(e1, a1, b1, c1, d1, 11);       R52(e2, a2, b2, c2, d2, w0,  15);
    R51(d1, e1, a1, b1, c1, w6,  8);    R52(d2, e2, a2, b2, c2, w3,  13);
    R51Z(c1, d1, e1, a1, b1, 5);        R52Z(c2, d2, e2, a2, b2, 11);
    R51Z(b1, c1, d1, e1, a1, 6);        R52Z(b2, c2, d2, e2, a2, 11);

#undef R11
#undef R11Z
#undef R21
#undef R21Z
#undef R31
#undef R31Z
#undef R41
#undef R41Z
#undef R51
#undef R51Z
#undef R12
#undef R12Z
#undef R22
#undef R22Z
#undef R32
#undef R32Z
#undef R42
#undef R42Z
#undef R52
#undef R52Z
#undef RMD_NOT
#undef RMD_ROL
#undef RMD_F1
#undef RMD_F2
#undef RMD_F3
#undef RMD_F4
#undef RMD_F5
#undef RMD_R
#undef RMD_R_Z
#undef RMD_R_K0
#undef RMD_R_K0Z

    __m256i r0 = _mm256_add_epi32(_mm256_add_epi32(_mm256_set1_epi32(0xEFCDAB89), c1), d2);
    __m256i cmp0 = _mm256_cmpeq_epi32(r0, target.w[0]);
    if (_mm256_movemask_epi8(cmp0) == 0) {
        return -1;
    }

    __m256i r1 = _mm256_add_epi32(_mm256_add_epi32(_mm256_set1_epi32(0x98BADCFE), d1), e2);
    __m256i r2 = _mm256_add_epi32(_mm256_add_epi32(_mm256_set1_epi32(0x10325476), e1), a2);
    __m256i r3 = _mm256_add_epi32(_mm256_add_epi32(_mm256_set1_epi32(0xC3D2E1F0), a1), b2);
    __m256i r4 = _mm256_add_epi32(_mm256_add_epi32(_mm256_set1_epi32(0x67452301), b1), c2);

    __m256i eq = _mm256_and_si256(cmp0,
        _mm256_and_si256(_mm256_cmpeq_epi32(r1, target.w[1]),
        _mm256_and_si256(_mm256_cmpeq_epi32(r2, target.w[2]),
        _mm256_and_si256(_mm256_cmpeq_epi32(r3, target.w[3]),
                         _mm256_cmpeq_epi32(r4, target.w[4])))));

    int mask = _mm256_movemask_epi8(eq);
    if (mask == 0) return -1;

    for (int lane = 0; lane < count; ++lane) {
        if (((mask >> (lane * 4)) & 0xF) == 0xF) {
            return lane;
        }
    }
    return -1;
}

}  // namespace cyc

#endif  // HASH160_AVX2_H
