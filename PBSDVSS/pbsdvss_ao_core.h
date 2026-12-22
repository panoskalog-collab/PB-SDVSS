// pbsdvss_ao_core.h
// PB-SDVSS (Abe--Okamoto-based) over OpenSSL EC: public parameters,
// RFC 9380 hash-to-curve, and the signer / user / verifier / Simul algorithms.
// Shared by the single-core (pbsdvss_ao.c) and multi-core
// (pbsdvss_ao_multicore.c) benchmarks. All functions are static; include once.
//
// Thread safety: a pp_t and the keys are read-only after initialization and may
// be shared by threads; each thread needs its own BN_CTX and its own session
// state, messages and signature objects.

#ifndef PBSDVSS_AO_CORE_H
#define PBSDVSS_AO_CORE_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#if defined(__GNUC__)
#define PB_MAYBE_UNUSED __attribute__((unused))
#else
#define PB_MAYBE_UNUSED
#endif

#ifndef CHECK
#define CHECK(c, msg) do { if (!(c)) { fprintf(stderr, "Error: %s (%s:%d)\n", msg, __FILE__, __LINE__); exit(EXIT_FAILURE); } } while (0)
#endif

// =====================================================================
// Public parameters, including the hash-to-curve configuration
// =====================================================================

typedef struct {
    int nid;
    const char *name;        // human-readable name
    const char *tag;         // short tag used in domain-separation tags
    EC_GROUP *group;
    const EC_POINT *g;
    BIGNUM *p, *a, *b, *q;
    int pbits, qbits;
    size_t fbytes, qbytes, pt_len;
    // hash-to-curve configuration
    const EVP_MD *md;
    int k_sec;               // target security level k (bits)
    size_t L_field, L_scalar;
    int rfc_suite;           // 1 if this is an RFC 9380 suite
    int use_iso;             // 1 for secp256k1 (3-isogeny)
    BIGNUM *mA, *mB, *Z;     // SSWU map curve and constant Z
    BIGNUM *c_negB_over_A, *c_B_over_ZA;
    BIGNUM *iso[13];         // k10..k13, k20, k21, k30..k33, k40..k42
    char dst_F[160], dst_H[160], dst_D[160];
} pp_t;

// secp256k1 3-isogeny constants, RFC 9380 Appendix E.1.
static const char *K256_ISO_HEX[13] = {
    "8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa8c7", // k10
    "07d3d4c80bc321d5b9f315cea7fd44c5d595d2fc0bf63b92dfff1044f17c6581", // k11
    "534c328d23f234e6e2a413deca25caece4506144037c40314ecbd0b53d9dd262", // k12
    "8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa88c", // k13
    "d35771193d94918a9ca34ccbb7b640dd86cd409542f8487d9fe6b745781eb49b", // k20
    "edadc6f64383dc1df7c4b2d51b54225406d36b641f5e41bbc52a56612a8c6d14", // k21
    "4bda12f684bda12f684bda12f684bda12f684bda12f684bda12f684b8e38e23c", // k30
    "c75e0c32d5cb7c0fa9d0a54b12a0a6d5647ab046d686da6fdffc90fc201d71a3", // k31
    "29a6194691f91a73715209ef6512e576722830a201be2018a765e85a9ecee931", // k32
    "2f684bda12f684bda12f684bda12f684bda12f684bda12f684bda12f38e38d84", // k33
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffff93b", // k40
    "7a06534bb8bdb49fd5e9e6632722c2989467c1bfc8e8d978dfb425d2685c2573", // k41
    "6484aa716545ca2cf3a70c3fa8fe337e0a3d21162f0d6299a7bf8192bfd2a76f"  // k42
};
static const char *K256_ISO_A_HEX = "3f8731abdd661adca08a5558f0f5d272e953d363cb6f0e5d405447c01a444533";
static const unsigned long K256_ISO_B = 1771;

static BIGNUM *bn_hex(const char *hex) {
    BIGNUM *r = NULL;
    CHECK(BN_hex2bn(&r, hex) > 0, "BN_hex2bn");
    return r;
}

// ---------------------------------------------------------------------
// Small polynomial arithmetic over F_p, used only by find_z_sswu
// (Criterion 3: g(x) - Z irreducible <=> the cubic has no root in F_p).
// ---------------------------------------------------------------------

#define PMAX 5
typedef struct { BIGNUM *c[PMAX]; int deg; } poly_t;   // deg = -1 for zero

static void poly_init(poly_t *f) { for (int i = 0; i < PMAX; ++i) { f->c[i] = BN_new(); CHECK(f->c[i], "BN_new"); BN_zero(f->c[i]); } f->deg = -1; }
static void poly_free(poly_t *f) { for (int i = 0; i < PMAX; ++i) BN_free(f->c[i]); }
static void poly_norm(poly_t *f) { f->deg = PMAX - 1; while (f->deg >= 0 && BN_is_zero(f->c[f->deg])) f->deg--; }
static void poly_copy(poly_t *d, const poly_t *s) { for (int i = 0; i < PMAX; ++i) BN_copy(d->c[i], s->c[i]); d->deg = s->deg; }

// r = a mod b (b != 0), over F_p
static void poly_rem(poly_t *r, const poly_t *a, const poly_t *b, const BIGNUM *p, BN_CTX *ctx) {
    poly_t t; poly_init(&t); poly_copy(&t, a);
    BIGNUM *inv = BN_new(), *f = BN_new(), *tmp = BN_new();
    CHECK(inv && f && tmp, "BN_new");
    CHECK(BN_mod_inverse(inv, b->c[b->deg], p, ctx), "inverse lc");
    while (t.deg >= b->deg) {
        int sh = t.deg - b->deg;
        BN_mod_mul(f, t.c[t.deg], inv, p, ctx);
        for (int i = 0; i <= b->deg; ++i) {
            BN_mod_mul(tmp, f, b->c[i], p, ctx);
            BN_mod_sub(t.c[i + sh], t.c[i + sh], tmp, p, ctx);
        }
        poly_norm(&t);
    }
    poly_copy(r, &t);
    poly_free(&t); BN_free(inv); BN_free(f); BN_free(tmp);
}

// r = a * b mod f (deg a, deg b < 3, f monic cubic)
static void poly_mulmod(poly_t *r, const poly_t *a, const poly_t *b, const poly_t *f, const BIGNUM *p, BN_CTX *ctx) {
    poly_t t; poly_init(&t);
    BIGNUM *tmp = BN_new(); CHECK(tmp, "BN_new");
    for (int i = 0; i <= a->deg; ++i)
        for (int j = 0; j <= b->deg; ++j) {
            BN_mod_mul(tmp, a->c[i], b->c[j], p, ctx);
            BN_mod_add(t.c[i + j], t.c[i + j], tmp, p, ctx);
        }
    poly_norm(&t);
    poly_rem(r, &t, f, p, ctx);
    poly_free(&t); BN_free(tmp);
}

// returns 1 if x^3 + A x + B - Z has a root in F_p
static int cubic_has_root(const BIGNUM *A, const BIGNUM *B, const BIGNUM *Z, const BIGNUM *p, BN_CTX *ctx) {
    poly_t f, acc, base, r, g1, g2;
    poly_init(&f); poly_init(&acc); poly_init(&base); poly_init(&r); poly_init(&g1); poly_init(&g2);
    BN_mod_sub(f.c[0], B, Z, p, ctx);
    BN_copy(f.c[1], A);
    BN_one(f.c[3]);
    poly_norm(&f);
    // acc = x^p mod f
    BN_one(acc.c[0]); poly_norm(&acc);
    BN_one(base.c[1]); poly_norm(&base);
    for (int i = BN_num_bits(p) - 1; i >= 0; --i) {
        poly_mulmod(&acc, &acc, &acc, &f, p, ctx);
        if (BN_is_bit_set(p, i)) poly_mulmod(&acc, &acc, &base, &f, p, ctx);
    }
    // r = x^p - x mod f
    poly_copy(&r, &acc);
    BN_mod_sub(r.c[1], r.c[1], BN_value_one(), p, ctx);
    poly_norm(&r);
    int has_root;
    if (r.deg < 0) {
        has_root = 1;                       // x^p - x = 0 mod f: f splits
    } else {
        poly_copy(&g1, &f); poly_copy(&g2, &r);   // gcd(f, r)
        while (g2.deg >= 0) {
            poly_t tmp; poly_init(&tmp);
            poly_rem(&tmp, &g1, &g2, p, ctx);
            poly_copy(&g1, &g2); poly_copy(&g2, &tmp);
            poly_free(&tmp);
        }
        has_root = (g1.deg >= 1);
    }
    poly_free(&f); poly_free(&acc); poly_free(&base); poly_free(&r); poly_free(&g1); poly_free(&g2);
    return has_root;
}

static int is_square_fp(const BIGNUM *v, const BIGNUM *p, BN_CTX *ctx) {
    int k = BN_kronecker(v, p, ctx);
    CHECK(k >= -1, "BN_kronecker");
    return k >= 0;   // 0 counts as a square
}

// g(x) = x^3 + A x + B
static void curve_g(BIGNUM *out, const BIGNUM *x, const BIGNUM *A, const BIGNUM *B, const BIGNUM *p, BN_CTX *ctx) {
    BN_CTX_start(ctx);
    BIGNUM *t = BN_CTX_get(ctx); CHECK(t, "BN_CTX_get");
    BN_mod_sqr(t, x, p, ctx);
    BN_mod_add(t, t, A, p, ctx);
    BN_mod_mul(t, t, x, p, ctx);
    BN_mod_add(out, t, B, p, ctx);
    BN_CTX_end(ctx);
}

// RFC 9380 Appendix H.2
static void find_z_sswu(BIGNUM *Z, const BIGNUM *A, const BIGNUM *B, const BIGNUM *p, BN_CTX *ctx) {
    BIGNUM *ctr = BN_new(), *cand = BN_new(), *minus1 = BN_new(), *t = BN_new(), *gx = BN_new();
    CHECK(ctr && cand && minus1 && t && gx, "BN_new");
    BN_one(ctr);
    BN_sub(minus1, p, BN_value_one());
    for (;;) {
        for (int sgn = 0; sgn < 2; ++sgn) {
            if (sgn == 0) BN_copy(cand, ctr); else BN_sub(cand, p, ctr);
            if (is_square_fp(cand, p, ctx)) continue;                       // criterion 1
            if (BN_cmp(cand, minus1) == 0) continue;                         // criterion 2
            if (cubic_has_root(A, B, cand, p, ctx)) continue;                // criterion 3
            BN_mod_mul(t, cand, A, p, ctx);                                  // criterion 4
            CHECK(BN_mod_inverse(t, t, p, ctx), "inverse");
            BN_mod_mul(t, t, B, p, ctx);
            curve_g(gx, t, A, B, p, ctx);
            if (is_square_fp(gx, p, ctx)) {
                BN_copy(Z, cand);
                BN_free(ctr); BN_free(cand); BN_free(minus1); BN_free(t); BN_free(gx);
                return;
            }
        }
        BN_add_word(ctr, 1);
    }
}

static void pp_init(pp_t *pp, int nid, const char *name, const char *tag, BN_CTX *ctx) {
    memset(pp, 0, sizeof(*pp));
    pp->nid = nid; pp->name = name; pp->tag = tag;
    pp->group = EC_GROUP_new_by_curve_name(nid);
    CHECK(pp->group, "EC_GROUP_new_by_curve_name");
    pp->g = EC_GROUP_get0_generator(pp->group);
    pp->p = BN_new(); pp->a = BN_new(); pp->b = BN_new(); pp->q = BN_new();
    CHECK(pp->p && pp->a && pp->b && pp->q, "BN_new");
    CHECK(EC_GROUP_get_curve(pp->group, pp->p, pp->a, pp->b, ctx), "get_curve");
    CHECK(EC_GROUP_get_order(pp->group, pp->q, ctx), "get_order");
    CHECK(BN_is_one(EC_GROUP_get0_cofactor(pp->group)), "this implementation assumes cofactor 1");
    pp->pbits = BN_num_bits(pp->p);
    pp->qbits = BN_num_bits(pp->q);
    pp->fbytes = (size_t)(pp->pbits + 7) / 8;
    pp->qbytes = (size_t)(pp->qbits + 7) / 8;
    pp->pt_len = 1 + pp->fbytes;

    if (pp->pbits <= 192)      { pp->k_sec = 96;  pp->md = EVP_sha256(); }
    else if (pp->pbits <= 224) { pp->k_sec = 112; pp->md = EVP_sha256(); }
    else if (pp->pbits <= 256) { pp->k_sec = 128; pp->md = EVP_sha256(); }
    else if (pp->pbits <= 384) { pp->k_sec = 192; pp->md = EVP_sha384(); }
    else                       { pp->k_sec = 256; pp->md = EVP_sha512(); }
    pp->L_field  = (size_t)(pp->pbits + pp->k_sec + 7) / 8;
    pp->L_scalar = (size_t)(pp->qbits + pp->k_sec + 7) / 8;

    // SSWU map curve
    pp->mA = BN_new(); pp->mB = BN_new(); pp->Z = BN_new();
    pp->c_negB_over_A = BN_new(); pp->c_B_over_ZA = BN_new();
    CHECK(pp->mA && pp->mB && pp->Z && pp->c_negB_over_A && pp->c_B_over_ZA, "BN_new");
    if (BN_is_zero(pp->a)) {
        CHECK(nid == NID_secp256k1, "A = 0 is supported only for secp256k1");
        pp->use_iso = 1;
        BIGNUM *t = bn_hex(K256_ISO_A_HEX); BN_copy(pp->mA, t); BN_free(t);
        BN_set_word(pp->mB, K256_ISO_B);
        for (int i = 0; i < 13; ++i) pp->iso[i] = bn_hex(K256_ISO_HEX[i]);
    } else {
        CHECK(!BN_is_zero(pp->b), "SSWU requires A != 0 and B != 0");
        BN_copy(pp->mA, pp->a); BN_copy(pp->mB, pp->b);
    }
    find_z_sswu(pp->Z, pp->mA, pp->mB, pp->p, ctx);

    BIGNUM *t = BN_new(); CHECK(t, "BN_new");
    CHECK(BN_mod_inverse(t, pp->mA, pp->p, ctx), "inv A");
    BN_mod_mul(pp->c_negB_over_A, pp->mB, t, pp->p, ctx);
    BN_mod_sub(pp->c_negB_over_A, pp->p, pp->c_negB_over_A, pp->p, ctx);   // -B/A
    BN_mod_mul(t, pp->Z, pp->mA, pp->p, ctx);
    CHECK(BN_mod_inverse(t, t, pp->p, ctx), "inv ZA");
    BN_mod_mul(pp->c_B_over_ZA, pp->mB, t, pp->p, ctx);                    // B/(Z A)
    BN_free(t);

    const char *md_name = (pp->md == EVP_sha256()) ? "SHA-256" : (pp->md == EVP_sha384()) ? "SHA-384" : "SHA-512";
    pp->rfc_suite = (nid == NID_X9_62_prime256v1 || nid == NID_secp384r1 || nid == NID_secp521r1 || nid == NID_secp256k1);
    snprintf(pp->dst_F, sizeof(pp->dst_F), "PBSDVSS-AO-V01-F-with-%s_XMD:%s_SSWU_RO_", tag, md_name);
    snprintf(pp->dst_H, sizeof(pp->dst_H), "PBSDVSS-AO-V01-H-with-%s_XMD:%s", tag, md_name);
    snprintf(pp->dst_D, sizeof(pp->dst_D), "PBSDVSS-AO-V01-D-with-%s_XMD:%s", tag, md_name);
}

static void pp_free(pp_t *pp) {
    BN_free(pp->p); BN_free(pp->a); BN_free(pp->b); BN_free(pp->q);
    BN_free(pp->mA); BN_free(pp->mB); BN_free(pp->Z);
    BN_free(pp->c_negB_over_A); BN_free(pp->c_B_over_ZA);
    for (int i = 0; i < 13; ++i) BN_free(pp->iso[i]);
    EC_GROUP_free(pp->group);
}

// =====================================================================
// RFC 9380: expand_message_xmd, hash_to_field, SSWU, hash_to_curve
// =====================================================================

static void md_parts(const EVP_MD *md, unsigned char *out,
                     const unsigned char *const *parts, const size_t *lens, size_t n) {
    EVP_MD_CTX *c = EVP_MD_CTX_new(); CHECK(c, "EVP_MD_CTX_new");
    CHECK(EVP_DigestInit_ex(c, md, NULL) == 1, "DigestInit");
    for (size_t i = 0; i < n; ++i)
        if (lens[i]) CHECK(EVP_DigestUpdate(c, parts[i], lens[i]) == 1, "DigestUpdate");
    unsigned int ol = 0;
    CHECK(EVP_DigestFinal_ex(c, out, &ol) == 1, "DigestFinal");
    EVP_MD_CTX_free(c);
}

// The message is given as a list of parts that are concatenated.
static void expand_message_xmd(const EVP_MD *md,
                               const unsigned char *const *msg, const size_t *msg_lens, size_t n_msg,
                               const char *dst, unsigned char *out, size_t len) {
    size_t b = (size_t)EVP_MD_get_size(md), s = (size_t)EVP_MD_get_block_size(md);
    size_t dst_len = strlen(dst);
    size_t ell = (len + b - 1) / b;
    CHECK(ell <= 255 && len <= 65535 && dst_len <= 255 && n_msg <= 8, "expand_message_xmd limits");
    unsigned char zpad[256] = {0};
    unsigned char lib[2] = { (unsigned char)(len >> 8), (unsigned char)(len & 0xff) };
    unsigned char zero = 0, dlen = (unsigned char)dst_len, ctr;
    unsigned char b0[64], bi[64], tmp[64];

    const unsigned char *parts[16]; size_t lens[16]; size_t n = 0;
    parts[n] = zpad; lens[n++] = s;
    for (size_t i = 0; i < n_msg; ++i) { parts[n] = msg[i]; lens[n++] = msg_lens[i]; }
    parts[n] = lib; lens[n++] = 2;
    parts[n] = &zero; lens[n++] = 1;
    parts[n] = (const unsigned char *)dst; lens[n++] = dst_len;
    parts[n] = &dlen; lens[n++] = 1;
    md_parts(md, b0, parts, lens, n);

    size_t off = 0;
    for (size_t i = 1; i <= ell; ++i) {
        if (i == 1) memcpy(tmp, b0, b);
        else for (size_t j = 0; j < b; ++j) tmp[j] = b0[j] ^ bi[j];
        ctr = (unsigned char)i;
        const unsigned char *p2[4] = { tmp, &ctr, (const unsigned char *)dst, &dlen };
        size_t l2[4] = { b, 1, dst_len, 1 };
        md_parts(md, bi, p2, l2, 4);
        size_t take = (len - off < b) ? len - off : b;
        memcpy(out + off, bi, take);
        off += take;
    }
}

static void hash_to_field(const pp_t *pp, const unsigned char *const *msg, const size_t *lens, size_t n_msg,
                          const char *dst, const BIGNUM *modulus, size_t L, BIGNUM **out, int count, BN_CTX *ctx) {
    unsigned char buf[2 * 128];
    CHECK((size_t)count * L <= sizeof(buf), "hash_to_field buffer");
    expand_message_xmd(pp->md, msg, lens, n_msg, dst, buf, (size_t)count * L);
    for (int i = 0; i < count; ++i) {
        CHECK(BN_bin2bn(buf + (size_t)i * L, (int)L, out[i]), "BN_bin2bn");
        CHECK(BN_mod(out[i], out[i], modulus, ctx), "BN_mod");
    }
}

// Simplified SWU map (RFC 9380 Section 6.6.2) onto y^2 = x^3 + mA x + mB.
static void map_to_curve_sswu(const pp_t *pp, const BIGNUM *u, BIGNUM *x, BIGNUM *y, BN_CTX *ctx) {
    const BIGNUM *p = pp->p;
    BN_CTX_start(ctx);
    BIGNUM *tv = BN_CTX_get(ctx), *tv2 = BN_CTX_get(ctx), *x1 = BN_CTX_get(ctx), *gx = BN_CTX_get(ctx);
    CHECK(tv2 && tv && x1 && gx, "BN_CTX_get");
    BN_mod_sqr(tv, u, p, ctx);
    BN_mod_mul(tv, tv, pp->Z, p, ctx);              // tv = Z u^2
    BN_mod_sqr(tv2, tv, p, ctx);
    BN_mod_add(tv2, tv2, tv, p, ctx);               // tv2 = Z^2 u^4 + Z u^2
    if (BN_is_zero(tv2)) {
        BN_copy(x1, pp->c_B_over_ZA);
    } else {
        CHECK(BN_mod_inverse(tv2, tv2, p, ctx), "inv");
        BN_add_word(tv2, 1);
        BN_mod_mul(x1, pp->c_negB_over_A, tv2, p, ctx);
    }
    curve_g(gx, x1, pp->mA, pp->mB, p, ctx);
    if (is_square_fp(gx, p, ctx)) {
        BN_copy(x, x1);
    } else {
        BN_mod_mul(x, tv, x1, p, ctx);              // x2 = Z u^2 x1
        curve_g(gx, x, pp->mA, pp->mB, p, ctx);
    }
    CHECK(BN_mod_sqrt(y, gx, p, ctx), "BN_mod_sqrt");
    if (BN_is_odd(u) != BN_is_odd(y) && !BN_is_zero(y)) BN_sub(y, p, y);
    BN_CTX_end(ctx);
}

static void horner(BIGNUM *out, BIGNUM *const *coef, int deg, int monic, const BIGNUM *x, const BIGNUM *p, BN_CTX *ctx) {
    // evaluates sum_i coef[i] x^i (+ x^(deg+1) if monic)
    if (monic) { BN_copy(out, x); BN_mod_add(out, out, coef[deg], p, ctx); }
    else BN_copy(out, coef[deg]);
    for (int i = deg - 1; i >= 0; --i) {
        BN_mod_mul(out, out, x, p, ctx);
        BN_mod_add(out, out, coef[i], p, ctx);
    }
}

// 3-isogeny for secp256k1 (RFC 9380 Appendix E.1)
static void iso_map_k256(const pp_t *pp, BIGNUM *x, BIGNUM *y, BN_CTX *ctx) {
    const BIGNUM *p = pp->p;
    BN_CTX_start(ctx);
    BIGNUM *xn = BN_CTX_get(ctx), *xd = BN_CTX_get(ctx), *yn = BN_CTX_get(ctx), *yd = BN_CTX_get(ctx);
    CHECK(xn && xd && yn && yd, "BN_CTX_get");
    horner(xn, &pp->iso[0], 3, 0, x, p, ctx);    // k13 x^3 + ... + k10
    horner(xd, &pp->iso[4], 1, 1, x, p, ctx);    // x^2 + k21 x + k20
    horner(yn, &pp->iso[6], 3, 0, x, p, ctx);    // k33 x^3 + ... + k30
    horner(yd, &pp->iso[10], 2, 1, x, p, ctx);   // x^3 + k42 x^2 + k41 x + k40
    CHECK(BN_mod_inverse(xd, xd, p, ctx) && BN_mod_inverse(yd, yd, p, ctx), "iso inverse");
    BN_mod_mul(x, xn, xd, p, ctx);
    BN_mod_mul(yn, yn, yd, p, ctx);
    BN_mod_mul(y, y, yn, p, ctx);
    BN_CTX_end(ctx);
}

static void map_to_point(const pp_t *pp, const BIGNUM *u, EC_POINT *P, BN_CTX *ctx) {
    BN_CTX_start(ctx);
    BIGNUM *x = BN_CTX_get(ctx), *y = BN_CTX_get(ctx);
    CHECK(x && y, "BN_CTX_get");
    map_to_curve_sswu(pp, u, x, y, ctx);
    if (pp->use_iso) iso_map_k256(pp, x, y, ctx);
    CHECK(EC_POINT_set_affine_coordinates(pp->group, P, x, y, ctx) == 1, "mapped point not on curve");
    BN_CTX_end(ctx);
}

// hash_to_curve (random-oracle encoding); h_eff = 1 for all supported curves
static void hash_to_curve_dst(const pp_t *pp, const unsigned char *msg, size_t len, const char *dst,
                              EC_POINT *out, BN_CTX *ctx) {
    BN_CTX_start(ctx);
    BIGNUM *u[2] = { BN_CTX_get(ctx), BN_CTX_get(ctx) };
    CHECK(u[0] && u[1], "BN_CTX_get");
    const unsigned char *parts[1] = { msg }; size_t lens[1] = { len };
    hash_to_field(pp, parts, lens, 1, dst, pp->p, pp->L_field, u, 2, ctx);
    EC_POINT *Q1 = EC_POINT_new(pp->group); CHECK(Q1, "EC_POINT_new");
    map_to_point(pp, u[0], out, ctx);
    map_to_point(pp, u[1], Q1, ctx);
    CHECK(EC_POINT_add(pp->group, out, out, Q1, ctx) == 1, "EC_POINT_add");
    EC_POINT_free(Q1);
    BN_CTX_end(ctx);
}

// F(info)
static void hash_F(const pp_t *pp, const unsigned char *info, size_t len, EC_POINT *z, BN_CTX *ctx) {
    hash_to_curve_dst(pp, info, len, pp->dst_F, z, ctx);
}

static void point_enc(const pp_t *pp, const EC_POINT *P, unsigned char *out, BN_CTX *ctx) {
    CHECK(EC_POINT_point2oct(pp->group, P, POINT_CONVERSION_COMPRESSED, out, pp->pt_len, ctx) == pp->pt_len,
          "point2oct");
}

// H(alpha, beta, z, m) in Z_q
static void hash_H(const pp_t *pp, const EC_POINT *alpha, const EC_POINT *beta, const EC_POINT *z,
                   const unsigned char *m, size_t mlen, BIGNUM *out, BN_CTX *ctx) {
    unsigned char pts[3 * 67];
    point_enc(pp, alpha, pts, ctx);
    point_enc(pp, beta, pts + pp->pt_len, ctx);
    point_enc(pp, z, pts + 2 * pp->pt_len, ctx);
    const unsigned char *parts[2] = { pts, m };
    size_t lens[2] = { 3 * pp->pt_len, mlen };
    BIGNUM *o[1] = { out };
    hash_to_field(pp, parts, lens, 2, pp->dst_H, pp->q, pp->L_scalar, o, 1, ctx);
}

// H_D(k, A, R, T1, T2) in Z_q: Fiat--Shamir challenge of the Chaum--Pedersen
// proof that log_g A = log_k R (A = g^r = a y^-c, R = k^r).
static void hash_D(const pp_t *pp, const EC_POINT *k, const EC_POINT *A, const EC_POINT *R,
                   const EC_POINT *T1, const EC_POINT *T2, BIGNUM *out, BN_CTX *ctx) {
    unsigned char pts[5 * 67];
    point_enc(pp, k, pts, ctx);
    point_enc(pp, A, pts + pp->pt_len, ctx);
    point_enc(pp, R, pts + 2 * pp->pt_len, ctx);
    point_enc(pp, T1, pts + 3 * pp->pt_len, ctx);
    point_enc(pp, T2, pts + 4 * pp->pt_len, ctx);
    const unsigned char *parts[1] = { pts };
    size_t lens[1] = { 5 * pp->pt_len };
    BIGNUM *o[1] = { out };
    hash_to_field(pp, parts, lens, 1, pp->dst_D, pp->q, pp->L_scalar, o, 1, ctx);
}

// =====================================================================
// PB-SDVSS: keys, messages, algorithms
// =====================================================================

typedef struct { BIGNUM *x; EC_POINT *y; } signer_key_t;                 // sk_S, pk_S
typedef struct { BIGNUM *s; EC_POINT *k; EC_POINT *ys; } verifier_key_t; // sk_V, pk_V, y^s
typedef struct { BIGNUM *u, *w, *d; } signer_state_t;
typedef struct { EC_POINT *a, *b; } commit_msg_t;
typedef struct { EC_POINT *R; BIGNUM *c, *w, *d; BIGNUM *ch, *sp; } response_msg_t;   // (ch, sp): proof for R
typedef struct { BIGNUM *t1, *t2, *t3, *t4, *e; EC_POINT *alpha; } user_state_t;
typedef struct { EC_POINT *alpha, *K; BIGNUM *omega, *tau, *delta; } signature_t;

static BIGNUM *bn_secret(void) { BIGNUM *b = BN_secure_new(); CHECK(b, "BN_secure_new"); BN_set_flags(b, BN_FLG_CONSTTIME); return b; }
static EC_POINT *pt_new(const pp_t *pp) { EC_POINT *P = EC_POINT_new(pp->group); CHECK(P, "EC_POINT_new"); return P; }
static void rand_scalar(BIGNUM *r, const pp_t *pp) { CHECK(BN_priv_rand_range(r, pp->q) == 1, "BN_priv_rand_range"); }
static void rand_scalar_nonzero(BIGNUM *r, const pp_t *pp) { do rand_scalar(r, pp); while (BN_is_zero(r)); }

// P = n * Q (single-point multiplication; OpenSSL uses its constant-time ladder)
static void pt_mul(const pp_t *pp, EC_POINT *P, const EC_POINT *Q, const BIGNUM *n, BN_CTX *ctx) {
    CHECK(EC_POINT_mul(pp->group, P, NULL, Q, n, ctx) == 1, "EC_POINT_mul");
}
// P = n * g (fixed-base, constant time)
static void pt_mul_g(const pp_t *pp, EC_POINT *P, const BIGNUM *n, BN_CTX *ctx) {
    CHECK(EC_POINT_mul(pp->group, P, n, NULL, NULL, ctx) == 1, "EC_POINT_mul g");
}
// P = n * g + m * Q (double multiplication; variable time, PUBLIC scalars only)
static void pt_mul2_public(const pp_t *pp, EC_POINT *P, const BIGNUM *n, const EC_POINT *Q, const BIGNUM *m, BN_CTX *ctx) {
    CHECK(EC_POINT_mul(pp->group, P, n, Q, m, ctx) == 1, "EC_POINT_mul2");
}

// A received point is valid if it lies on the curve (the group has prime order,
// cofactor 1, so this implies membership in G).
static int pt_valid(const pp_t *pp, const EC_POINT *P, BN_CTX *ctx) {
    return EC_POINT_is_on_curve(pp->group, P, ctx) == 1;
}
// The user checks the long-term public keys once: y and k must be elements of G
// other than the identity. Returns 1 if both are valid.
PB_MAYBE_UNUSED static int user_check_keys(const pp_t *pp, const EC_POINT *y, const EC_POINT *k, BN_CTX *ctx) {
    return pt_valid(pp, y, ctx) && pt_valid(pp, k, ctx) &&
           !EC_POINT_is_at_infinity(pp->group, y) && !EC_POINT_is_at_infinity(pp->group, k);
}

static void signer_keygen(const pp_t *pp, signer_key_t *sk, BN_CTX *ctx) {
    sk->x = bn_secret(); sk->y = pt_new(pp);
    rand_scalar_nonzero(sk->x, pp);
    pt_mul_g(pp, sk->y, sk->x, ctx);
}
static void signer_key_free(signer_key_t *sk) { BN_clear_free(sk->x); EC_POINT_free(sk->y); }

// VerKeyGen, plus the per-signer precomputation y^s
static void verifier_keygen(const pp_t *pp, const EC_POINT *y, verifier_key_t *vk, BN_CTX *ctx) {
    vk->s = bn_secret(); vk->k = pt_new(pp); vk->ys = pt_new(pp);
    rand_scalar_nonzero(vk->s, pp);
    pt_mul_g(pp, vk->k, vk->s, ctx);
    pt_mul(pp, vk->ys, y, vk->s, ctx);
}
static void verifier_key_free(verifier_key_t *vk) { BN_clear_free(vk->s); EC_POINT_free(vk->k); EC_POINT_free(vk->ys); }

static void signer_state_init(signer_state_t *st) { st->u = bn_secret(); st->w = bn_secret(); st->d = bn_secret(); }
static void signer_state_free(signer_state_t *st) { BN_clear_free(st->u); BN_clear_free(st->w); BN_clear_free(st->d); }
static void commit_init(const pp_t *pp, commit_msg_t *c) { c->a = pt_new(pp); c->b = pt_new(pp); }
static void commit_free(commit_msg_t *c) { EC_POINT_free(c->a); EC_POINT_free(c->b); }
static void response_init(const pp_t *pp, response_msg_t *r) {
    r->R = pt_new(pp); r->c = BN_new(); r->w = BN_new(); r->d = BN_new(); r->ch = BN_new(); r->sp = BN_new();
    CHECK(r->c && r->w && r->d && r->ch && r->sp, "BN_new");
}
static void response_free(response_msg_t *r) { EC_POINT_free(r->R); BN_free(r->c); BN_free(r->w); BN_free(r->d); BN_free(r->ch); BN_free(r->sp); }
static void user_state_init(const pp_t *pp, user_state_t *us) {
    us->t1 = bn_secret(); us->t2 = bn_secret(); us->t3 = bn_secret(); us->t4 = bn_secret();
    us->e = BN_new(); CHECK(us->e, "BN_new"); us->alpha = pt_new(pp);
}
static void user_state_free(user_state_t *us) {
    BN_clear_free(us->t1); BN_clear_free(us->t2); BN_clear_free(us->t3); BN_clear_free(us->t4);
    BN_free(us->e); EC_POINT_free(us->alpha);
}
static void sig_init(const pp_t *pp, signature_t *s) {
    s->alpha = pt_new(pp); s->K = pt_new(pp);
    s->omega = BN_new(); s->tau = BN_new(); s->delta = BN_new();
    CHECK(s->omega && s->tau && s->delta, "BN_new");
}
static void sig_free(signature_t *s) { EC_POINT_free(s->alpha); EC_POINT_free(s->K); BN_free(s->omega); BN_free(s->tau); BN_free(s->delta); }

// ---- SignResp, first move: (a, b)
static void signer_commit(const pp_t *pp, const EC_POINT *z, signer_state_t *st, commit_msg_t *out, BN_CTX *ctx) {
    EC_POINT *t = pt_new(pp);
    rand_scalar(st->u, pp); rand_scalar(st->w, pp); rand_scalar(st->d, pp);
    pt_mul_g(pp, out->a, st->u, ctx);                    // a = g^u
    pt_mul_g(pp, out->b, st->w, ctx);                    // g^w
    pt_mul(pp, t, z, st->d, ctx);                        // z^d (d stays secret until the response)
    CHECK(EC_POINT_add(pp->group, out->b, out->b, t, ctx) == 1, "add");   // b = g^w z^d
    EC_POINT_free(t);
}

// ---- SignResp, second move: (R, c, w, d) and the proof (ch, sp) that
//      log_g(a y^-c) = log_k R, i.e., R = k^r with g^r = a y^-c.
static void signer_respond(const pp_t *pp, const signer_key_t *sk, const EC_POINT *k,
                           signer_state_t *st, const BIGNUM *e, response_msg_t *out, BN_CTX *ctx) {
    BIGNUM *r = bn_secret(), *t = bn_secret(), *v = bn_secret();
    EC_POINT *A = pt_new(pp), *T1 = pt_new(pp), *T2 = pt_new(pp);
    CHECK(BN_mod_sub(out->c, e, st->d, pp->q, ctx), "c = e - d");           // c = e - d
    CHECK(BN_mod_mul(t, out->c, sk->x, pp->q, ctx), "c x");
    CHECK(BN_mod_sub(r, st->u, t, pp->q, ctx), "r = u - c x");              // r = u - c x
    pt_mul(pp, out->R, k, r, ctx);                                          // R = k^r
    BN_copy(out->w, st->w);
    BN_copy(out->d, st->d);
    // Chaum--Pedersen proof (Fiat--Shamir): A = g^r, T1 = g^v, T2 = k^v,
    // ch = H_D(k, A, R, T1, T2), sp = v - ch r. All multiplications are constant time.
    pt_mul_g(pp, A, r, ctx);
    rand_scalar(v, pp);
    pt_mul_g(pp, T1, v, ctx);
    pt_mul(pp, T2, k, v, ctx);
    hash_D(pp, k, A, out->R, T1, T2, out->ch, ctx);
    CHECK(BN_mod_mul(t, out->ch, r, pp->q, ctx), "ch r");
    CHECK(BN_mod_sub(out->sp, v, t, pp->q, ctx), "sp = v - ch r");
    BN_clear(st->u); BN_clear(st->w); BN_clear(st->d);                      // one-time state
    BN_clear_free(r); BN_clear_free(t); BN_clear_free(v);
    EC_POINT_free(A); EC_POINT_free(T1); EC_POINT_free(T2);
}

// ---- UserSigReq, first move: e. The keys y, k are checked once with
//      user_check_keys(). Returns 0 (abort) if a or b is not a valid point.
static int user_blind(const pp_t *pp, const EC_POINT *y, const EC_POINT *z, const commit_msg_t *cm,
                      const unsigned char *m, size_t mlen, user_state_t *us, BN_CTX *ctx) {
    if (!pt_valid(pp, cm->a, ctx) || !pt_valid(pp, cm->b, ctx)) return 0;
    EC_POINT *beta = pt_new(pp), *t = pt_new(pp);
    rand_scalar(us->t1, pp); rand_scalar(us->t2, pp); rand_scalar(us->t3, pp); rand_scalar(us->t4, pp);
    // alpha = a g^t1 y^t2
    pt_mul_g(pp, us->alpha, us->t1, ctx);
    pt_mul(pp, t, y, us->t2, ctx);
    EC_POINT_add(pp->group, us->alpha, us->alpha, t, ctx);
    EC_POINT_add(pp->group, us->alpha, us->alpha, cm->a, ctx);
    // beta = b g^t3 z^t4
    pt_mul_g(pp, beta, us->t3, ctx);
    pt_mul(pp, t, z, us->t4, ctx);
    EC_POINT_add(pp->group, beta, beta, t, ctx);
    EC_POINT_add(pp->group, beta, beta, cm->b, ctx);
    // e = H(alpha, beta, z, m) - t2 - t4
    BIGNUM *eps = BN_new(); CHECK(eps, "BN_new");
    hash_H(pp, us->alpha, beta, z, m, mlen, eps, ctx);
    BN_mod_sub(us->e, eps, us->t2, pp->q, ctx);
    BN_mod_sub(us->e, us->e, us->t4, pp->q, ctx);
    BN_free(eps); EC_POINT_free(beta); EC_POINT_free(t);
    return 1;
}

// ---- UserSigReq, second move: checks and unblinding. Returns 1 on success.
//      The user checks c + d = e, b = g^w z^d, and the proof that R = (a y^-c)^s,
//      so that every completed session yields a valid signature.
static int user_unblind(const pp_t *pp, const EC_POINT *y, const EC_POINT *k, const EC_POINT *z,
                        const commit_msg_t *cm, const response_msg_t *rm, user_state_t *us,
                        signature_t *sig, BN_CTX *ctx) {
    int ok = 0;
    BIGNUM *t = BN_new(), *h = BN_new();
    EC_POINT *P = pt_new(pp), *A = pt_new(pp), *T1 = pt_new(pp), *T2 = pt_new(pp);
    CHECK(t && h, "BN_new");
    if (BN_cmp(rm->c, pp->q) >= 0 || BN_cmp(rm->w, pp->q) >= 0 || BN_cmp(rm->d, pp->q) >= 0 ||
        BN_cmp(rm->ch, pp->q) >= 0 || BN_cmp(rm->sp, pp->q) >= 0) goto end;
    if (!pt_valid(pp, rm->R, ctx)) goto end;
    BN_mod_add(t, rm->c, rm->d, pp->q, ctx);
    if (BN_cmp(t, us->e) != 0) goto end;                                    // c + d = e
    pt_mul2_public(pp, P, rm->w, z, rm->d, ctx);                            // g^w z^d (public values)
    if (EC_POINT_cmp(pp->group, P, cm->b, ctx) != 0) goto end;              // = b
    // proof check (all values public to the user): A = a y^-c,
    // T1 = g^sp A^ch, T2 = k^sp R^ch, ch = H_D(k, A, R, T1, T2)
    BN_sub(t, pp->q, rm->c);                                                // -c mod q
    if (BN_is_zero(rm->c)) BN_zero(t);
    CHECK(EC_POINT_mul(pp->group, A, NULL, y, t, ctx) == 1, "y^-c");
    CHECK(EC_POINT_add(pp->group, A, A, cm->a, ctx) == 1, "add");
    pt_mul2_public(pp, T1, rm->sp, A, rm->ch, ctx);
    CHECK(EC_POINT_mul(pp->group, T2, NULL, k, rm->sp, ctx) == 1, "k^sp");
    CHECK(EC_POINT_mul(pp->group, P, NULL, rm->R, rm->ch, ctx) == 1, "R^ch");
    CHECK(EC_POINT_add(pp->group, T2, T2, P, ctx) == 1, "add");
    hash_D(pp, k, A, rm->R, T1, T2, h, ctx);
    if (BN_cmp(h, rm->ch) != 0) goto end;
    BN_mod_add(sig->omega, rm->c, us->t2, pp->q, ctx);                      // omega = c + t2
    BN_mod_add(sig->tau,   rm->w, us->t3, pp->q, ctx);                      // tau   = w + t3
    BN_mod_add(sig->delta, rm->d, us->t4, pp->q, ctx);                      // delta = d + t4
    pt_mul(pp, P, k, us->t1, ctx);
    CHECK(EC_POINT_add(pp->group, sig->K, rm->R, P, ctx) == 1, "add");    // K = R k^t1
    CHECK(EC_POINT_copy(sig->alpha, us->alpha) == 1, "copy");
    ok = 1;
end:
    BN_clear(us->t1); BN_clear(us->t2); BN_clear(us->t3); BN_clear(us->t4);
    BN_free(t); BN_free(h);
    EC_POINT_free(P); EC_POINT_free(A); EC_POINT_free(T1); EC_POINT_free(T2);
    return ok;
}

// ---- Verify (designated verifier). z = F(info) may be cached by the caller.
static int pb_verify(const pp_t *pp, const verifier_key_t *vk, const EC_POINT *z,
                     const unsigned char *m, size_t mlen, const signature_t *sig, BN_CTX *ctx) {
    int ok = 0;
    BIGNUM *h = BN_new(), *t = BN_new();
    EC_POINT *beta = pt_new(pp), *lhs = pt_new(pp), *rhs = pt_new(pp);
    CHECK(h && t, "BN_new");
    if (BN_cmp(sig->omega, pp->q) >= 0 || BN_cmp(sig->tau, pp->q) >= 0 || BN_cmp(sig->delta, pp->q) >= 0) goto end;
    if (EC_POINT_is_at_infinity(pp->group, sig->alpha) || EC_POINT_is_at_infinity(pp->group, sig->K)) goto end;
    pt_mul2_public(pp, beta, sig->tau, z, sig->delta, ctx);                 // beta = g^tau z^delta
    hash_H(pp, sig->alpha, beta, z, m, mlen, h, ctx);
    BN_mod_add(t, sig->omega, sig->delta, pp->q, ctx);
    if (BN_cmp(t, h) != 0) goto end;                                        // omega + delta = H(...)
    pt_mul(pp, lhs, sig->alpha, vk->s, ctx);                                // alpha^s
    pt_mul(pp, rhs, vk->ys, sig->omega, ctx);                               // (y^s)^omega
    CHECK(EC_POINT_add(pp->group, rhs, rhs, sig->K, ctx) == 1, "add");      // K (y^s)^omega
    ok = (EC_POINT_cmp(pp->group, lhs, rhs, ctx) == 0);
end:
    BN_free(h); BN_free(t);
    EC_POINT_free(beta); EC_POINT_free(lhs); EC_POINT_free(rhs);
    return ok;
}

// ---- Simul (designated verifier only)
PB_MAYBE_UNUSED static void pb_simul(const pp_t *pp, const verifier_key_t *vk, const EC_POINT *z,
                     const unsigned char *m, size_t mlen, signature_t *sig, BN_CTX *ctx) {
    BIGNUM *rho = bn_secret(), *h = BN_new();
    EC_POINT *beta = pt_new(pp), *t = pt_new(pp);
    CHECK(h, "BN_new");
    rand_scalar(rho, pp);
    pt_mul_g(pp, sig->alpha, rho, ctx);                                     // alpha = g^rho, uniform in G
    rand_scalar(sig->tau, pp); rand_scalar(sig->delta, pp);
    pt_mul2_public(pp, beta, sig->tau, z, sig->delta, ctx);                 // beta = g^tau z^delta
    hash_H(pp, sig->alpha, beta, z, m, mlen, h, ctx);
    BN_mod_sub(sig->omega, h, sig->delta, pp->q, ctx);                      // omega = H - delta
    // K = (alpha y^-omega)^s = k^rho (y^s)^-omega
    pt_mul(pp, sig->K, vk->k, rho, ctx);
    pt_mul(pp, t, vk->ys, sig->omega, ctx);
    CHECK(EC_POINT_invert(pp->group, t, ctx) == 1, "invert");
    CHECK(EC_POINT_add(pp->group, sig->K, sig->K, t, ctx) == 1, "add");
    BN_clear_free(rho); BN_free(h); EC_POINT_free(beta); EC_POINT_free(t);
}

// ---- Serialization: alpha || K || omega || tau || delta (compressed points)
static size_t sig_len(const pp_t *pp) { return 2 * pp->pt_len + 3 * pp->qbytes; }

PB_MAYBE_UNUSED static void sig_encode(const pp_t *pp, const signature_t *s, unsigned char *out, BN_CTX *ctx) {
    point_enc(pp, s->alpha, out, ctx);
    point_enc(pp, s->K, out + pp->pt_len, ctx);
    unsigned char *o = out + 2 * pp->pt_len;
    CHECK(BN_bn2binpad(s->omega, o, (int)pp->qbytes) == (int)pp->qbytes, "bn2binpad");
    CHECK(BN_bn2binpad(s->tau,   o + pp->qbytes, (int)pp->qbytes) == (int)pp->qbytes, "bn2binpad");
    CHECK(BN_bn2binpad(s->delta, o + 2 * pp->qbytes, (int)pp->qbytes) == (int)pp->qbytes, "bn2binpad");
}

// Returns 1 if the encoding is well formed (points on the curve, scalars < q).
PB_MAYBE_UNUSED static int sig_decode(const pp_t *pp, const unsigned char *in, signature_t *s, BN_CTX *ctx) {
    if (!EC_POINT_oct2point(pp->group, s->alpha, in, pp->pt_len, ctx)) return 0;
    if (!EC_POINT_oct2point(pp->group, s->K, in + pp->pt_len, pp->pt_len, ctx)) return 0;
    const unsigned char *o = in + 2 * pp->pt_len;
    BN_bin2bn(o, (int)pp->qbytes, s->omega);
    BN_bin2bn(o + pp->qbytes, (int)pp->qbytes, s->tau);
    BN_bin2bn(o + 2 * pp->qbytes, (int)pp->qbytes, s->delta);
    return BN_cmp(s->omega, pp->q) < 0 && BN_cmp(s->tau, pp->q) < 0 && BN_cmp(s->delta, pp->q) < 0;
}

// Full issuing session between an honest signer and an honest user.
static int issue(const pp_t *pp, const signer_key_t *sk, const EC_POINT *k, const EC_POINT *z,
                 const unsigned char *m, size_t mlen, signature_t *sig, BN_CTX *ctx) {
    signer_state_t st; commit_msg_t cm; response_msg_t rm; user_state_t us;
    signer_state_init(&st); commit_init(pp, &cm); response_init(pp, &rm); user_state_init(pp, &us);
    signer_commit(pp, z, &st, &cm, ctx);
    int ok = user_blind(pp, sk->y, z, &cm, m, mlen, &us, ctx);
    if (ok) {
        signer_respond(pp, sk, k, &st, us.e, &rm, ctx);
        ok = user_unblind(pp, sk->y, k, z, &cm, &rm, &us, sig, ctx);
    }
    signer_state_free(&st); commit_free(&cm); response_free(&rm); user_state_free(&us);
    return ok;
}

// =====================================================================
// Signer-side session policy for each information string
// =====================================================================
// One-more unforgeability is proven for at most ell completed sessions per info
// (Theorem 3(b)), and concurrent sessions for the same info enable ROS-type
// attacks. The signer (e.g., the TPD of a swarm leader) should therefore keep
// at most max_open sessions open per info (1 = strictly sequential issuance)
// and, optionally, at most max_total completed sessions per info.
// The table is keyed by enc(z), z = F(info). Not thread-safe: the caller must
// serialize access (in a TPD, sessions are processed by a single signer).

#define POLICY_SLOTS 256
typedef struct { unsigned char key[67]; int used, open, total; } policy_slot_t;
typedef struct {
    int max_open, max_total;     // max_total <= 0: no limit
    policy_slot_t slot[POLICY_SLOTS];
} session_policy_t;

PB_MAYBE_UNUSED static void policy_init(session_policy_t *pol, int max_open, int max_total) {
    memset(pol, 0, sizeof(*pol));
    pol->max_open = max_open; pol->max_total = max_total;
}
PB_MAYBE_UNUSED static policy_slot_t *policy_find(session_policy_t *pol, const pp_t *pp, const EC_POINT *z, int create, BN_CTX *ctx) {
    unsigned char key[67] = {0};
    point_enc(pp, z, key, ctx);
    policy_slot_t *freeslot = NULL;
    for (int i = 0; i < POLICY_SLOTS; ++i) {
        if (pol->slot[i].used && !memcmp(pol->slot[i].key, key, pp->pt_len)) return &pol->slot[i];
        if (!pol->slot[i].used && !freeslot) freeslot = &pol->slot[i];
    }
    if (!create || !freeslot) return NULL;
    memcpy(freeslot->key, key, sizeof(key)); freeslot->used = 1;
    return freeslot;
}
// Called before signer_commit. Returns 1 if the session may start.
PB_MAYBE_UNUSED static int policy_open(session_policy_t *pol, const pp_t *pp, const EC_POINT *z, BN_CTX *ctx) {
    policy_slot_t *sl = policy_find(pol, pp, z, 1, ctx);
    if (!sl) return 0;                                                   // table full: refuse
    if (sl->open >= pol->max_open) return 0;
    if (pol->max_total > 0 && sl->open + sl->total >= pol->max_total) return 0;
    sl->open++;
    return 1;
}
// Called when the session ends; completed = 1 if signer_respond was executed.
PB_MAYBE_UNUSED static void policy_close(session_policy_t *pol, const pp_t *pp, const EC_POINT *z, int completed, BN_CTX *ctx) {
    policy_slot_t *sl = policy_find(pol, pp, z, 0, ctx);
    CHECK(sl && sl->open > 0, "policy_close without policy_open");
    sl->open--;
    if (completed) sl->total++;
}

#endif // PBSDVSS_AO_CORE_H
