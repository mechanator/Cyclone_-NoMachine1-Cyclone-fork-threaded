#ifndef SECP_FIELD_256_H
#define SECP_FIELD_256_H

#include <cstdint>
#ifdef _MSC_VER
#include <intrin.h>
#define CYC_FORCEINLINE __forceinline
#else
#include <x86intrin.h>
#define CYC_FORCEINLINE inline __attribute__((always_inline))
#endif

#include "Int.h"

namespace cyc {

// Canonical 256-bit secp256k1 field element modulo P = 2^256 - 0x1000003D1.
// Exactly 32 bytes (two elements per 64-byte cache line).
struct alignas(32) Fe256 {
    uint64_t v[4];
};

static constexpr uint64_t SECP_K = 0x1000003D1ULL;

CYC_FORCEINLINE void feFromInt(Fe256& dst, const Int& src) {
    dst.v[0] = src.bits64[0];
    dst.v[1] = src.bits64[1];
    dst.v[2] = src.bits64[2];
    dst.v[3] = src.bits64[3];
}

CYC_FORCEINLINE void feToInt(Int& dst, const Fe256& src) {
    dst.bits64[0] = src.v[0];
    dst.bits64[1] = src.v[1];
    dst.bits64[2] = src.v[2];
    dst.bits64[3] = src.v[3];
    dst.bits64[4] = 0ULL;
}

// Branchless modular addition: r = (a + b) mod P.
CYC_FORCEINLINE void feAdd(Fe256& r, const Fe256& a, const Fe256& b) {
    uint64_t s0, s1, s2, s3;
    unsigned char c1 = _addcarry_u64(0, a.v[0], b.v[0], &s0);
    c1 = _addcarry_u64(c1, a.v[1], b.v[1], &s1);
    c1 = _addcarry_u64(c1, a.v[2], b.v[2], &s2);
    c1 = _addcarry_u64(c1, a.v[3], b.v[3], &s3);

    uint64_t t0, t1, t2, t3;
    unsigned char c2 = _addcarry_u64(0, s0, SECP_K, &t0);
    c2 = _addcarry_u64(c2, s1, 0ULL, &t1);
    c2 = _addcarry_u64(c2, s2, 0ULL, &t2);
    c2 = _addcarry_u64(c2, s3, 0ULL, &t3);

    bool reduce = (c1 | c2) != 0;
    r.v[0] = reduce ? t0 : s0;
    r.v[1] = reduce ? t1 : s1;
    r.v[2] = reduce ? t2 : s2;
    r.v[3] = reduce ? t3 : s3;
}

// Branchless modular subtraction: r = (a - b) mod P.
CYC_FORCEINLINE void feSub(Fe256& r, const Fe256& a, const Fe256& b) {
    uint64_t d0, d1, d2, d3;
    unsigned char br = _subborrow_u64(0, a.v[0], b.v[0], &d0);
    br = _subborrow_u64(br, a.v[1], b.v[1], &d1);
    br = _subborrow_u64(br, a.v[2], b.v[2], &d2);
    br = _subborrow_u64(br, a.v[3], b.v[3], &d3);

    uint64_t adj = br ? SECP_K : 0ULL;
    br = _subborrow_u64(0, d0, adj, &r.v[0]);
    br = _subborrow_u64(br, d1, 0ULL, &r.v[1]);
    br = _subborrow_u64(br, d2, 0ULL, &r.v[2]);
    _subborrow_u64(br, d3, 0ULL, &r.v[3]);
}

CYC_FORCEINLINE uint64_t mul64(uint64_t a, uint64_t b, uint64_t& hi) {
#ifdef _MSC_VER
    return _mulx_u64(a, b, &hi);
#else
    unsigned __int128 p = static_cast<unsigned __int128>(a) * b;
    hi = static_cast<uint64_t>(p >> 64);
    return static_cast<uint64_t>(p);
#endif
}

// Reduces a 512-bit product (r0..r7) modulo P = 2^256 - 0x1000003D1 into canonical [0, P).
CYC_FORCEINLINE void feReduce512(
    Fe256& out,
    uint64_t r0, uint64_t r1, uint64_t r2, uint64_t r3,
    uint64_t r4, uint64_t r5, uint64_t r6, uint64_t r7
) {
    uint64_t h0, h1, h2, h3;
    uint64_t l0 = mul64(r4, SECP_K, h0);
    uint64_t l1 = mul64(r5, SECP_K, h1);
    uint64_t l2 = mul64(r6, SECP_K, h2);
    uint64_t l3 = mul64(r7, SECP_K, h3);

    unsigned char c = _addcarry_u64(0, l1, h0, &l1);
    c = _addcarry_u64(c, l2, h1, &l2);
    c = _addcarry_u64(c, l3, h2, &l3);
    uint64_t top = h3 + c;

    uint64_t s0, s1, s2, s3;
    c = _addcarry_u64(0, r0, l0, &s0);
    c = _addcarry_u64(c, r1, l1, &s1);
    c = _addcarry_u64(c, r2, l2, &s2);
    c = _addcarry_u64(c, r3, l3, &s3);
    top += c;

    uint64_t fh;
    uint64_t fl = mul64(top, SECP_K, fh);
    unsigned char cf = _addcarry_u64(0, s0, fl, &s0);
    cf = _addcarry_u64(cf, s1, fh, &s1);
    cf = _addcarry_u64(cf, s2, 0ULL, &s2);
    cf = _addcarry_u64(cf, s3, 0ULL, &s3);

    uint64_t t0, t1, t2, t3;
    unsigned char c2 = _addcarry_u64(0, s0, SECP_K, &t0);
    c2 = _addcarry_u64(c2, s1, 0ULL, &t1);
    c2 = _addcarry_u64(c2, s2, 0ULL, &t2);
    c2 = _addcarry_u64(c2, s3, 0ULL, &t3);

    bool reduce = (cf | c2) != 0;
    out.v[0] = reduce ? t0 : s0;
    out.v[1] = reduce ? t1 : s1;
    out.v[2] = reduce ? t2 : s2;
    out.v[3] = reduce ? t3 : s3;
}

// Force-inlined 256x256 modular multiplication: r = (a * b) mod P.
CYC_FORCEINLINE void feMulK1(Fe256& r, const Fe256& a, const Fe256& b) {
    const uint64_t a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3];
    uint64_t r0, r1, r2, r3, r4, r5, r6, r7;
    uint64_t h0, h1, h2, h3, l0, l1, l2, l3;
    unsigned char c;

    // Row 0
    const uint64_t b0 = b.v[0];
    r0 = mul64(a0, b0, h0);
    l1 = mul64(a1, b0, h1);
    l2 = mul64(a2, b0, h2);
    l3 = mul64(a3, b0, h3);
    c = _addcarry_u64(0, l1, h0, &r1);
    c = _addcarry_u64(c, l2, h1, &r2);
    c = _addcarry_u64(c, l3, h2, &r3);
    r4 = h3 + c;

    // Row 1
    const uint64_t b1 = b.v[1];
    l0 = mul64(a0, b1, h0);
    l1 = mul64(a1, b1, h1);
    l2 = mul64(a2, b1, h2);
    l3 = mul64(a3, b1, h3);
    c = _addcarry_u64(0, l1, h0, &l1);
    c = _addcarry_u64(c, l2, h1, &l2);
    c = _addcarry_u64(c, l3, h2, &l3);
    uint64_t top1 = h3 + c;
    c = _addcarry_u64(0, r1, l0, &r1);
    c = _addcarry_u64(c, r2, l1, &r2);
    c = _addcarry_u64(c, r3, l2, &r3);
    c = _addcarry_u64(c, r4, l3, &r4);
    r5 = top1 + c;

    // Row 2
    const uint64_t b2 = b.v[2];
    l0 = mul64(a0, b2, h0);
    l1 = mul64(a1, b2, h1);
    l2 = mul64(a2, b2, h2);
    l3 = mul64(a3, b2, h3);
    c = _addcarry_u64(0, l1, h0, &l1);
    c = _addcarry_u64(c, l2, h1, &l2);
    c = _addcarry_u64(c, l3, h2, &l3);
    uint64_t top2 = h3 + c;
    c = _addcarry_u64(0, r2, l0, &r2);
    c = _addcarry_u64(c, r3, l1, &r3);
    c = _addcarry_u64(c, r4, l2, &r4);
    c = _addcarry_u64(c, r5, l3, &r5);
    r6 = top2 + c;

    // Row 3
    const uint64_t b3 = b.v[3];
    l0 = mul64(a0, b3, h0);
    l1 = mul64(a1, b3, h1);
    l2 = mul64(a2, b3, h2);
    l3 = mul64(a3, b3, h3);
    c = _addcarry_u64(0, l1, h0, &l1);
    c = _addcarry_u64(c, l2, h1, &l2);
    c = _addcarry_u64(c, l3, h2, &l3);
    uint64_t top3 = h3 + c;
    c = _addcarry_u64(0, r3, l0, &r3);
    c = _addcarry_u64(c, r4, l1, &r4);
    c = _addcarry_u64(c, r5, l2, &r5);
    c = _addcarry_u64(c, r6, l3, &r6);
    r7 = top3 + c;

    feReduce512(r, r0, r1, r2, r3, r4, r5, r6, r7);
}

// Force-inlined 256-bit modular squaring: r = a^2 mod P (10 multiplications instead of 16).
CYC_FORCEINLINE void feSqrK1(Fe256& r, const Fe256& a) {
    const uint64_t a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3];
    uint64_t m01h, m02h, m03h, m12h, m13h, m23h;
    uint64_t m01l = mul64(a0, a1, m01h);
    uint64_t m02l = mul64(a0, a2, m02h);
    uint64_t m03l = mul64(a0, a3, m03h);
    uint64_t m12l = mul64(a1, a2, m12h);
    uint64_t m13l = mul64(a1, a3, m13h);
    uint64_t m23l = mul64(a2, a3, m23h);

    // Sum off-diagonal cross products (c1..c6) before doubling.
    uint64_t c1 = m01l, c2, c3, c4, c5, c6;
    unsigned char c = _addcarry_u64(0, m01h, m02l, &c2);
    c = _addcarry_u64(c, m02h, m03l, &c3);
    c = _addcarry_u64(c, m03h, m13l, &c4);
    c = _addcarry_u64(c, m13h, m23l, &c5);
    c6 = m23h + c;

    c = _addcarry_u64(0, c3, m12l, &c3);
    c = _addcarry_u64(c, c4, m12h, &c4);
    c = _addcarry_u64(c, c5, 0ULL, &c5);
    c6 += c;

    // Double cross terms (shift left by 1 bit).
    uint64_t c7 = c6 >> 63;
    c6 = (c6 << 1) | (c5 >> 63);
    c5 = (c5 << 1) | (c4 >> 63);
    c4 = (c4 << 1) | (c3 >> 63);
    c3 = (c3 << 1) | (c2 >> 63);
    c2 = (c2 << 1) | (c1 >> 63);
    c1 = (c1 << 1);

    // Add diagonal squares (a0^2, a1^2, a2^2, a3^2).
    uint64_t d0h, d1h, d2h, d3h;
    uint64_t r0 = mul64(a0, a0, d0h);
    uint64_t d1l = mul64(a1, a1, d1h);
    uint64_t d2l = mul64(a2, a2, d2h);
    uint64_t d3l = mul64(a3, a3, d3h);

    uint64_t r1, r2, r3, r4, r5, r6, r7;
    c = _addcarry_u64(0, c1, d0h, &r1);
    c = _addcarry_u64(c, c2, d1l, &r2);
    c = _addcarry_u64(c, c3, d1h, &r3);
    c = _addcarry_u64(c, c4, d2l, &r4);
    c = _addcarry_u64(c, c5, d2h, &r5);
    c = _addcarry_u64(c, c6, d3l, &r6);
    r7 = c7 + d3h + c;

    feReduce512(r, r0, r1, r2, r3, r4, r5, r6, r7);
}

// In-place Montgomery batch inversion using 256-bit field multiplications and one DivStep62 ModInv.
inline void feBatchInv(Fe256* values, Fe256* products, int count) {
    if (count <= 0) return;
    products[0] = values[0];
    for (int i = 1; i < count; ++i) {
        feMulK1(products[i], products[i - 1], values[i]);
    }

    Int invInt;
    feToInt(invInt, products[count - 1]);
    invInt.ModInv();

    Fe256 inv;
    feFromInt(inv, invInt);

    for (int i = count - 1; i > 0; --i) {
        Fe256 tmp;
        feMulK1(tmp, products[i - 1], inv);
        feMulK1(inv, inv, values[i]);
        values[i] = tmp;
    }
    values[0] = inv;
}

}  // namespace cyc

#endif  // SECP_FIELD_256_H
