#define _GNU_SOURCE

// pbsdvss_ao_relic.c
// PB-SDVSS (Abe--Okamoto-based) in RELIC over the active pairing parameters
// (BN-P256 with the default RELIC configuration), using only G1 operations.
// No pairing is evaluated. Port of PBSDVSSRelic/main.c of the original
// repository to the revised scheme; same algorithms as ../pbsdvss_ao_core.h.
//
//   F(info) = ep_map_dst(info, DST_F)   (RELIC's RFC 9380 hash_to_curve; on
//                                         RELIC 0.7.0, ep_map of DST_F || info; the
//                                         map is the one configured in RELIC,
//                                         SSWU by default)
//   H(...)  = OS2IP(expand_message_xmd(enc(alpha)||enc(beta)||enc(z)||m, DST_H, 48)) mod q
//
// Build (adjust the RELIC install prefix):
//   gcc -O3 -Wall -Wextra -D COMPILE_FLAGS='"-O3 -Wall -Wextra"' pbsdvss_ao_relic.c -o pbsdvss_ao_relic
//       -I$RELIC/include -L$RELIC/lib -Wl,-rpath,$RELIC/lib -lrelic -lgmp -lm
// Run:
//   ./pbsdvss_ao_relic --test-only
//   ./pbsdvss_ao_relic --iterations 1000 --warmup 100 --repetitions 10 --pin-core 0 --csv pbsdvss_ao_relic_results.csv

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sched.h>
#include <sys/utsname.h>
#endif

#include <relic/relic.h>

#ifndef COMPILE_FLAGS
#define COMPILE_FLAGS "unknown"
#endif

#define DEFAULT_ITERATIONS    1000
#define DEFAULT_WARMUP        100
#define DEFAULT_REPETITIONS   10
#define DEFAULT_TEST_SESSIONS 50

#define MSG_LEN  200   // VANET-like beacon length
#define INFO_LEN 32    // metadata/info length
#define H_LEN    48    // expand_message_xmd output for H: ceil((256 + 128) / 8)
#define PT_MAX   65

#define CHECK_OK(cond, msg) do { if (!(cond)) { fprintf(stderr, "Error: %s (%s:%d)\n", (msg), __FILE__, __LINE__); exit(EXIT_FAILURE); } } while (0)

static const char DST_F[] = "PBSDVSS-AO-V01-F-with-RELIC-G1_XMD:SHA-256_RO_";
static const char DST_H[] = "PBSDVSS-AO-V01-H-with-RELIC-G1_XMD:SHA-256";
static const char DST_D[] = "PBSDVSS-AO-V01-D-with-RELIC-G1_XMD:SHA-256";

// =============================================================================
// Scalars mod q
// =============================================================================

static bn_t Q;          // group order, set once after pc_param_set_any()
static int PT_LEN;      // compressed G1 point length
static int SC_LEN;      // scalar length

static void sc_add(bn_t r, const bn_t a, const bn_t b) { bn_add(r, a, b); if (bn_cmp(r, Q) != RLC_LT) bn_sub(r, r, Q); }
static void sc_sub(bn_t r, const bn_t a, const bn_t b) { bn_sub(r, a, b); if (bn_sign(r) == RLC_NEG) bn_add(r, r, Q); }
static void sc_mul(bn_t r, const bn_t a, const bn_t b) { bn_mul(r, a, b); bn_mod(r, r, Q); }
static void sc_rand(bn_t r) { bn_rand_mod(r, Q); }
static void sc_rand_nonzero(bn_t r) { do bn_rand_mod(r, Q); while (bn_is_zero(r)); }
static int sc_valid(const bn_t a) { return bn_sign(a) == RLC_POS && bn_cmp(a, Q) == RLC_LT; }

// =============================================================================
// Hash functions
// =============================================================================

static void point_enc(uint8_t *out, const g1_t p) {
    g1_t t; g1_null(t); g1_new(t);
    g1_norm(t, p);
    g1_write_bin(out, (size_t)PT_LEN, t, 1);
    g1_free(t);
}

// F(info). RELIC 0.6.0 and >= 0.8.0 provide ep_map_dst (hash_to_curve with our
// own DST). RELIC 0.7.0 has no ep_map_dst: there ep_map is the same
// construction with RELIC's fixed DST, so we prefix the message with DST_F and
// its length, which keeps F domain-separated from H and H_D.
// Version detection: 0.8.0 defines EP_SSWUM; in 0.6.0, ep_map is not a macro.
#if defined(EP_SSWUM) || !defined(ep_map)
#define F_MODE "ep_map_dst(info, DST_F)"
static void hash_F(g1_t z, const uint8_t *info, size_t len) {
    ep_map_dst(z, info, len, (const uint8_t *)DST_F, sizeof(DST_F) - 1);
}
#else
#define F_MODE "ep_map(len(DST_F) || DST_F || info) [RELIC 0.7.0: no ep_map_dst]"
static void hash_F(g1_t z, const uint8_t *info, size_t len) {
    uint8_t buf[1 + sizeof(DST_F) + 256];
    CHECK_OK(len <= 256, "info too long for hash buffer");
    buf[0] = (uint8_t)(sizeof(DST_F) - 1);
    memcpy(buf + 1, DST_F, sizeof(DST_F) - 1);
    memcpy(buf + sizeof(DST_F), info, len);
    ep_map(z, buf, sizeof(DST_F) + len);
}
#endif

// H(alpha, beta, z, m) in Z_q
static void hash_H(bn_t out, const g1_t alpha, const g1_t beta, const g1_t z, const uint8_t *m, size_t mlen) {
    uint8_t in[3 * PT_MAX + MSG_LEN];
    CHECK_OK(mlen <= MSG_LEN, "message too long for hash buffer");
    point_enc(in, alpha);
    point_enc(in + PT_LEN, beta);
    point_enc(in + 2 * PT_LEN, z);
    memcpy(in + 3 * PT_LEN, m, mlen);
    uint8_t u[H_LEN];
    md_xmd(u, H_LEN, in, 3 * (size_t)PT_LEN + mlen, (const uint8_t *)DST_H, sizeof(DST_H) - 1);
    bn_t t; bn_null(t); bn_new(t);
    bn_read_bin(t, u, H_LEN);
    bn_mod(out, t, Q);
    bn_free(t);
}

// H_D(k, A, R, T1, T2) in Z_q: challenge of the Chaum--Pedersen proof that
// log_g A = log_k R (A = g^r = a y^-c, R = k^r)
static void hash_D(bn_t out, const g1_t k, const g1_t A, const g1_t R, const g1_t T1, const g1_t T2) {
    uint8_t in[5 * PT_MAX];
    point_enc(in, k); point_enc(in + PT_LEN, A); point_enc(in + 2 * PT_LEN, R);
    point_enc(in + 3 * PT_LEN, T1); point_enc(in + 4 * PT_LEN, T2);
    uint8_t u[H_LEN];
    md_xmd(u, H_LEN, in, 5 * (size_t)PT_LEN, (const uint8_t *)DST_D, sizeof(DST_D) - 1);
    bn_t t; bn_null(t); bn_new(t);
    bn_read_bin(t, u, H_LEN);
    bn_mod(out, t, Q);
    bn_free(t);
}

// A received point is valid if it lies on the curve (G1 has prime order here).
static int pt_valid(const g1_t P) { return g1_on_curve(P); }
// The user checks the long-term keys once: y, k in G1 and not the identity.
static int user_check_keys(const g1_t y, const g1_t k) {
    return pt_valid(y) && pt_valid(k) && !g1_is_infty(y) && !g1_is_infty(k);
}

// =============================================================================
// Keys, messages, signatures
// =============================================================================

typedef struct { bn_t x; g1_t y; } signer_key_t;                 // sk_S, pk_S
typedef struct { bn_t s; g1_t k; g1_t ys; } verifier_key_t;      // sk_V, pk_V, y^s
typedef struct { bn_t u, w, d; } signer_state_t;
typedef struct { g1_t a, b; } commit_msg_t;
typedef struct { g1_t R; bn_t c, w, d, ch, sp; } response_msg_t;   // (ch, sp): proof for R
typedef struct { bn_t t1, t2, t3, t4, e; g1_t alpha; } user_state_t;
typedef struct { g1_t alpha, K; bn_t omega, tau, delta; } signature_t;

static void signer_keygen(signer_key_t *sk) {
    bn_null(sk->x); g1_null(sk->y); bn_new(sk->x); g1_new(sk->y);
    sc_rand_nonzero(sk->x);
    g1_mul_gen(sk->y, sk->x); g1_norm(sk->y, sk->y);
}
static void signer_key_free(signer_key_t *sk) { (void)sk; bn_free(sk->x); g1_free(sk->y); }

static void verifier_keygen(verifier_key_t *vk, const g1_t y) {
    bn_null(vk->s); g1_null(vk->k); g1_null(vk->ys);
    bn_new(vk->s); g1_new(vk->k); g1_new(vk->ys);
    sc_rand_nonzero(vk->s);
    g1_mul_gen(vk->k, vk->s); g1_norm(vk->k, vk->k);
    g1_mul(vk->ys, y, vk->s); g1_norm(vk->ys, vk->ys);      // precomputed y^s
}
static void verifier_key_free(verifier_key_t *vk) { (void)vk; bn_free(vk->s); g1_free(vk->k); g1_free(vk->ys); }

static void signer_state_init(signer_state_t *st) { (void)st; bn_null(st->u); bn_null(st->w); bn_null(st->d); bn_new(st->u); bn_new(st->w); bn_new(st->d); }
static void signer_state_free(signer_state_t *st) { (void)st; bn_free(st->u); bn_free(st->w); bn_free(st->d); }
static void commit_init(commit_msg_t *c) { (void)c; g1_null(c->a); g1_null(c->b); g1_new(c->a); g1_new(c->b); }
static void commit_free(commit_msg_t *c) { (void)c; g1_free(c->a); g1_free(c->b); }
static void response_init(response_msg_t *r) { (void)r; 
    g1_null(r->R); bn_null(r->c); bn_null(r->w); bn_null(r->d); bn_null(r->ch); bn_null(r->sp);
    g1_new(r->R); bn_new(r->c); bn_new(r->w); bn_new(r->d); bn_new(r->ch); bn_new(r->sp);
}
static void response_free(response_msg_t *r) { (void)r; g1_free(r->R); bn_free(r->c); bn_free(r->w); bn_free(r->d); bn_free(r->ch); bn_free(r->sp); }
static void user_state_init(user_state_t *us) { (void)us; 
    bn_null(us->t1); bn_null(us->t2); bn_null(us->t3); bn_null(us->t4); bn_null(us->e); g1_null(us->alpha);
    bn_new(us->t1); bn_new(us->t2); bn_new(us->t3); bn_new(us->t4); bn_new(us->e); g1_new(us->alpha);
}
static void user_state_free(user_state_t *us) { (void)us; 
    bn_free(us->t1); bn_free(us->t2); bn_free(us->t3); bn_free(us->t4); bn_free(us->e); g1_free(us->alpha);
}
static void sig_init(signature_t *s) { (void)s; 
    g1_null(s->alpha); g1_null(s->K); bn_null(s->omega); bn_null(s->tau); bn_null(s->delta);
    g1_new(s->alpha); g1_new(s->K); bn_new(s->omega); bn_new(s->tau); bn_new(s->delta);
}
static void sig_free(signature_t *s) { (void)s; g1_free(s->alpha); g1_free(s->K); bn_free(s->omega); bn_free(s->tau); bn_free(s->delta); }

// =============================================================================
// PB-SDVSS algorithms
// =============================================================================

// SignResp, first move: a = g^u, b = g^w z^d
static void signer_commit(const g1_t z, signer_state_t *st, commit_msg_t *out) {
    g1_t t; g1_null(t); g1_new(t);
    sc_rand(st->u); sc_rand(st->w); sc_rand(st->d);
    g1_mul_gen(out->a, st->u);
    g1_mul_gen(out->b, st->w);
    g1_mul(t, z, st->d);
    g1_add(out->b, out->b, t);
    g1_norm(out->a, out->a); g1_norm(out->b, out->b);
    g1_free(t);
}

// SignResp, second move: c = e - d, r = u - c x, R = k^r, and the proof (ch, sp)
// that log_g(a y^-c) = log_k R: A = g^r, T1 = g^v, T2 = k^v, ch = H_D(k, A, R, T1, T2), sp = v - ch r
static void signer_respond(const signer_key_t *sk, const g1_t k, signer_state_t *st, const bn_t e, response_msg_t *out) {
    bn_t r, t, v; bn_null(r); bn_null(t); bn_null(v); bn_new(r); bn_new(t); bn_new(v);
    g1_t A, T1, T2; g1_null(A); g1_null(T1); g1_null(T2); g1_new(A); g1_new(T1); g1_new(T2);
    sc_sub(out->c, e, st->d);
    sc_mul(t, out->c, sk->x);
    sc_sub(r, st->u, t);
    g1_mul(out->R, k, r); g1_norm(out->R, out->R);
    bn_copy(out->w, st->w);
    bn_copy(out->d, st->d);
    g1_mul_gen(A, r); g1_norm(A, A);
    sc_rand(v);
    g1_mul_gen(T1, v); g1_norm(T1, T1);
    g1_mul(T2, k, v); g1_norm(T2, T2);
    hash_D(out->ch, k, A, out->R, T1, T2);
    sc_mul(t, out->ch, r);
    sc_sub(out->sp, v, t);
    bn_zero(st->u); bn_zero(st->w); bn_zero(st->d);
    bn_zero(r); bn_zero(t); bn_zero(v);
    bn_free(r); bn_free(t); bn_free(v); g1_free(A); g1_free(T1); g1_free(T2);
}

// UserSigReq, first move: alpha = a g^t1 y^t2, beta = b g^t3 z^t4, e = H(...) - t2 - t4
// Returns 0 (abort) if a or b is not a valid point.
static int user_blind(const g1_t y, const g1_t z, const commit_msg_t *cm, const uint8_t *m, size_t mlen, user_state_t *us) {
    if (!pt_valid(cm->a) || !pt_valid(cm->b)) return 0;
    g1_t beta, t; g1_null(beta); g1_null(t); g1_new(beta); g1_new(t);
    bn_t eps; bn_null(eps); bn_new(eps);
    sc_rand(us->t1); sc_rand(us->t2); sc_rand(us->t3); sc_rand(us->t4);
    g1_mul_gen(us->alpha, us->t1);
    g1_mul(t, y, us->t2);
    g1_add(us->alpha, us->alpha, t);
    g1_add(us->alpha, us->alpha, cm->a);
    g1_norm(us->alpha, us->alpha);
    g1_mul_gen(beta, us->t3);
    g1_mul(t, z, us->t4);
    g1_add(beta, beta, t);
    g1_add(beta, beta, cm->b);
    g1_norm(beta, beta);
    hash_H(eps, us->alpha, beta, z, m, mlen);
    sc_sub(us->e, eps, us->t2);
    sc_sub(us->e, us->e, us->t4);
    bn_free(eps); g1_free(beta); g1_free(t);
    return 1;
}

// UserSigReq, second move: checks (including the proof for R) and unblinding. Returns 1 on success.
static int user_unblind(const g1_t y, const g1_t k, const g1_t z, const commit_msg_t *cm, const response_msg_t *rm,
                        user_state_t *us, signature_t *sig) {
    int ok = 0;
    bn_t t, h; bn_null(t); bn_null(h); bn_new(t); bn_new(h);
    g1_t P, A, T1, T2; g1_null(P); g1_null(A); g1_null(T1); g1_null(T2);
    g1_new(P); g1_new(A); g1_new(T1); g1_new(T2);
    if (!sc_valid(rm->c) || !sc_valid(rm->w) || !sc_valid(rm->d) || !sc_valid(rm->ch) || !sc_valid(rm->sp)) goto end;
    if (!pt_valid(rm->R)) goto end;
    sc_add(t, rm->c, rm->d);
    if (bn_cmp(t, us->e) != RLC_EQ) goto end;                 // c + d = e
    g1_mul_sim_gen(P, rm->w, z, rm->d);                       // g^w z^d (public values)
    if (g1_cmp(P, cm->b) != RLC_EQ) goto end;                 // = b
    // proof: A = a y^-c, T1 = g^sp A^ch, T2 = k^sp R^ch, ch = H_D(k, A, R, T1, T2)
    g1_mul(A, y, rm->c); g1_sub(A, cm->a, A); g1_norm(A, A);
    g1_mul_sim_gen(T1, rm->sp, A, rm->ch); g1_norm(T1, T1);
    g1_mul_sim(T2, k, rm->sp, rm->R, rm->ch); g1_norm(T2, T2);
    hash_D(h, k, A, rm->R, T1, T2);
    if (bn_cmp(h, rm->ch) != RLC_EQ) goto end;
    sc_add(sig->omega, rm->c, us->t2);
    sc_add(sig->tau, rm->w, us->t3);
    sc_add(sig->delta, rm->d, us->t4);
    g1_mul(P, k, us->t1);
    g1_add(sig->K, rm->R, P); g1_norm(sig->K, sig->K);       // K = R k^t1
    g1_copy(sig->alpha, us->alpha);
    ok = 1;
end:
    bn_zero(us->t1); bn_zero(us->t2); bn_zero(us->t3); bn_zero(us->t4);
    bn_free(t); bn_free(h); g1_free(P); g1_free(A); g1_free(T1); g1_free(T2);
    return ok;
}

// Verify (designated verifier), z = F(info) possibly cached
static int pb_verify(const verifier_key_t *vk, const g1_t z, const uint8_t *m, size_t mlen, const signature_t *sig) {
    int ok = 0;
    bn_t h, t; bn_null(h); bn_null(t); bn_new(h); bn_new(t);
    g1_t beta, lhs, rhs; g1_null(beta); g1_null(lhs); g1_null(rhs); g1_new(beta); g1_new(lhs); g1_new(rhs);
    if (!sc_valid(sig->omega) || !sc_valid(sig->tau) || !sc_valid(sig->delta)) goto end;
    if (g1_is_infty(sig->alpha) || g1_is_infty(sig->K)) goto end;
    g1_mul_sim_gen(beta, sig->tau, z, sig->delta);           // beta = g^tau z^delta
    hash_H(h, sig->alpha, beta, z, m, mlen);
    sc_add(t, sig->omega, sig->delta);
    if (bn_cmp(t, h) != RLC_EQ) goto end;                     // omega + delta = H(...)
    g1_mul(lhs, sig->alpha, vk->s);                           // alpha^s
    g1_mul(rhs, vk->ys, sig->omega);                          // (y^s)^omega
    g1_add(rhs, rhs, sig->K);                                 // K (y^s)^omega
    ok = (g1_cmp(lhs, rhs) == RLC_EQ);
end:
    bn_free(h); bn_free(t); g1_free(beta); g1_free(lhs); g1_free(rhs);
    return ok;
}

// Simul (designated verifier only)
static void pb_simul(const verifier_key_t *vk, const g1_t z, const uint8_t *m, size_t mlen, signature_t *sig) {
    bn_t rho, h; bn_null(rho); bn_null(h); bn_new(rho); bn_new(h);
    g1_t beta, t; g1_null(beta); g1_null(t); g1_new(beta); g1_new(t);
    sc_rand(rho);
    g1_mul_gen(sig->alpha, rho); g1_norm(sig->alpha, sig->alpha);   // alpha uniform in G1
    sc_rand(sig->tau); sc_rand(sig->delta);
    g1_mul_sim_gen(beta, sig->tau, z, sig->delta);
    hash_H(h, sig->alpha, beta, z, m, mlen);
    sc_sub(sig->omega, h, sig->delta);
    g1_mul(sig->K, vk->k, rho);                               // K = k^rho (y^s)^-omega
    g1_mul(t, vk->ys, sig->omega);
    g1_sub(sig->K, sig->K, t); g1_norm(sig->K, sig->K);
    bn_free(rho); bn_free(h); g1_free(beta); g1_free(t);
}

static int issue(const signer_key_t *sk, const g1_t k, const g1_t z, const uint8_t *m, size_t mlen, signature_t *sig) {
    signer_state_t st; commit_msg_t cm; response_msg_t rm; user_state_t us;
    signer_state_init(&st); commit_init(&cm); response_init(&rm); user_state_init(&us);
    signer_commit(z, &st, &cm);
    int ok = user_blind(sk->y, z, &cm, m, mlen, &us);
    if (ok) {
        signer_respond(sk, k, &st, us.e, &rm);
        ok = user_unblind(sk->y, k, z, &cm, &rm, &us, sig);
    }
    signer_state_free(&st); commit_free(&cm); response_free(&rm); user_state_free(&us);
    return ok;
}

static size_t sig_len(void) { return 2 * (size_t)PT_LEN + 3 * (size_t)SC_LEN; }

// =============================================================================
// Self-tests
// =============================================================================

static int tests_failed = 0;
#define TEST(cond, name) do { if (cond) printf("    [ok]   %s\n", name); else { printf("    [FAIL] %s\n", name); tests_failed++; } } while (0)

static void bump(bn_t a) { bn_add_dig(a, a, 1); if (bn_cmp(a, Q) != RLC_LT) bn_sub(a, a, Q); }

static void run_tests(int sessions) {
    printf("Functional tests (%d sessions):\n", sessions);
    signer_key_t sk; signer_keygen(&sk);
    verifier_key_t vk; verifier_keygen(&vk, sk.y);
    verifier_key_t vk2; verifier_keygen(&vk2, sk.y);
    uint8_t m[MSG_LEN], m2[MSG_LEN], iA[INFO_LEN], iB[INFO_LEN];
    g1_t zA, zB, G; g1_null(zA); g1_null(zB); g1_null(G); g1_new(zA); g1_new(zB); g1_new(G);
    g1_get_gen(G);
    signature_t sig, s2; sig_init(&sig); sig_init(&s2);

    int c_issue = 1, c_ver = 1, c_sim = 1, c_m = 1, c_info = 1, c_vk = 1, c_tamper = 1, c_subst = 1, c_subst2 = 1, c_bad = 1, c_map = 1, c_badR = 1, c_badproof = 1;
    for (int it = 0; it < sessions; ++it) {
        rand_bytes(m, MSG_LEN); rand_bytes(m2, MSG_LEN); rand_bytes(iA, INFO_LEN); rand_bytes(iB, INFO_LEN);
        hash_F(zA, iA, INFO_LEN); hash_F(zB, iB, INFO_LEN);
        if (!g1_on_curve(zA) || g1_is_infty(zA)) c_map = 0;
        { g1_t z2; g1_null(z2); g1_new(z2); hash_F(z2, iA, INFO_LEN); if (g1_cmp(z2, zA) != RLC_EQ) c_map = 0; g1_free(z2); }

        if (!issue(&sk, vk.k, zA, m, MSG_LEN, &sig)) c_issue = 0;
        if (!pb_verify(&vk, zA, m, MSG_LEN, &sig)) c_ver = 0;
        if (pb_verify(&vk, zA, m2, MSG_LEN, &sig)) c_m = 0;
        if (pb_verify(&vk, zB, m, MSG_LEN, &sig)) c_info = 0;
        if (pb_verify(&vk2, zA, m, MSG_LEN, &sig)) c_vk = 0;
        for (int f = 0; f < 5; ++f) {
            g1_copy(s2.alpha, sig.alpha); g1_copy(s2.K, sig.K);
            bn_copy(s2.omega, sig.omega); bn_copy(s2.tau, sig.tau); bn_copy(s2.delta, sig.delta);
            switch (f) {
                case 0: g1_add(s2.alpha, s2.alpha, G); g1_norm(s2.alpha, s2.alpha); break;
                case 1: g1_add(s2.K, s2.K, G); g1_norm(s2.K, s2.K); break;
                case 2: bump(s2.omega); break;
                case 3: bump(s2.tau); break;
                case 4: bump(s2.delta); break;
            }
            if (pb_verify(&vk, zA, m, MSG_LEN, &s2)) c_tamper = 0;
        }
        pb_simul(&vk, zA, m, MSG_LEN, &s2);
        if (!pb_verify(&vk, zA, m, MSG_LEN, &s2)) c_sim = 0;

        // info substitution: signer uses info_A, user blinds with F(info_B)
        {
            signer_state_t st; commit_msg_t cm; response_msg_t rm; user_state_t us;
            signer_state_init(&st); commit_init(&cm); response_init(&rm); user_state_init(&us);
            signer_commit(zA, &st, &cm);
            CHECK_OK(user_blind(sk.y, zB, &cm, m, MSG_LEN, &us), "blind");
            signer_respond(&sk, vk.k, &st, us.e, &rm);
            bn_t t1, t2, t3, t4; bn_null(t1); bn_null(t2); bn_null(t3); bn_null(t4);
            bn_new(t1); bn_new(t2); bn_new(t3); bn_new(t4);
            bn_copy(t1, us.t1); bn_copy(t2, us.t2); bn_copy(t3, us.t3); bn_copy(t4, us.t4);
            if (user_unblind(sk.y, vk.k, zB, &cm, &rm, &us, &s2)) c_subst = 0;   // honest check fails
            sc_add(s2.omega, rm.c, t2); sc_add(s2.tau, rm.w, t3); sc_add(s2.delta, rm.d, t4);
            g1_t P; g1_null(P); g1_new(P); g1_mul(P, vk.k, t1); g1_add(s2.K, rm.R, P); g1_norm(s2.K, s2.K);
            g1_copy(s2.alpha, us.alpha);
            if (pb_verify(&vk, zB, m, MSG_LEN, &s2)) c_subst2 = 0;          // forged signature rejected
            g1_free(P); bn_free(t1); bn_free(t2); bn_free(t3); bn_free(t4);
            signer_state_free(&st); commit_free(&cm); response_free(&rm); user_state_free(&us);
        }
        // inconsistent signer response
        {
            signer_state_t st; commit_msg_t cm; response_msg_t rm; user_state_t us;
            signer_state_init(&st); commit_init(&cm); response_init(&rm); user_state_init(&us);
            signer_commit(zA, &st, &cm);
            CHECK_OK(user_blind(sk.y, zA, &cm, m, MSG_LEN, &us), "blind");
            signer_respond(&sk, vk.k, &st, us.e, &rm);
            bump(rm.d);
            if (user_unblind(sk.y, vk.k, zA, &cm, &rm, &us, &s2)) c_bad = 0;
            signer_state_free(&st); commit_free(&cm); response_free(&rm); user_state_free(&us);
        }
        // incorrect R (selective failure) and modified proofs are rejected by the user
        for (int f = 0; f < 4; ++f) {
            signer_state_t st; commit_msg_t cm; response_msg_t rm; user_state_t us;
            signer_state_init(&st); commit_init(&cm); response_init(&rm); user_state_init(&us);
            signer_commit(zA, &st, &cm);
            CHECK_OK(user_blind(sk.y, zA, &cm, m, MSG_LEN, &us), "blind");
            signer_respond(&sk, vk.k, &st, us.e, &rm);
            if (f == 0) { g1_add(rm.R, rm.R, G); g1_norm(rm.R, rm.R); }
            else if (f == 1) {                                   // R = k^r' with an honest proof for r'
                bn_t rp, v, t; bn_null(rp); bn_null(v); bn_null(t); bn_new(rp); bn_new(v); bn_new(t);
                g1_t A, T1, T2; g1_null(A); g1_null(T1); g1_null(T2); g1_new(A); g1_new(T1); g1_new(T2);
                sc_rand(rp); sc_rand(v);
                g1_mul(rm.R, vk.k, rp); g1_norm(rm.R, rm.R);
                g1_mul_gen(A, rp); g1_norm(A, A); g1_mul_gen(T1, v); g1_norm(T1, T1); g1_mul(T2, vk.k, v); g1_norm(T2, T2);
                hash_D(rm.ch, vk.k, A, rm.R, T1, T2);
                sc_mul(t, rm.ch, rp); sc_sub(rm.sp, v, t);
                bn_free(rp); bn_free(v); bn_free(t); g1_free(A); g1_free(T1); g1_free(T2);
            }
            else if (f == 2) bump(rm.sp);
            else bump(rm.ch);
            if (user_unblind(sk.y, vk.k, zA, &cm, &rm, &us, &s2)) { if (f < 2) c_badR = 0; else c_badproof = 0; }
            signer_state_free(&st); commit_free(&cm); response_free(&rm); user_state_free(&us);
        }
    }
    TEST(c_map, "F(info) is deterministic and lands on the curve");
    TEST(c_issue, "honest issuing completes (user checks pass)");
    TEST(c_ver, "honest signatures verify");
    TEST(c_sim, "Simul outputs verify");
    TEST(c_m, "reject: different message");
    TEST(c_info, "reject: different info");
    TEST(c_vk, "reject: different designated verifier");
    TEST(c_tamper, "reject: each of alpha, K, omega, tau, delta modified");
    TEST(c_subst, "info substitution: honest user check fails");
    TEST(c_subst2, "info substitution: forged signature for info_B rejected");
    TEST(c_bad, "user rejects inconsistent signer response");
    TEST(c_badR, "user rejects an incorrect R (selective failure), also with a proof for another r");
    TEST(c_badproof, "user rejects a modified proof (ch or sp)");
    {
        g1_t inf; g1_null(inf); g1_new(inf); g1_set_infty(inf);
        TEST(user_check_keys(sk.y, vk.k) && !user_check_keys(inf, vk.k) && !user_check_keys(sk.y, inf),
             "user accepts valid keys and rejects the identity as y or k");
        g1_free(inf);
    }

    sig_free(&sig); sig_free(&s2);
    g1_free(zA); g1_free(zB); g1_free(G);
    verifier_key_free(&vk); verifier_key_free(&vk2); signer_key_free(&sk);
}

// =============================================================================
// Benchmark infrastructure (as in the original RELIC benchmark)
// =============================================================================

typedef struct {
    int iterations, warmup, repetitions, test_sessions;
    int pin_requested, pin_core, test_only, skip_tests;
    const char *csv_path;
} bench_config_t;

static double now_seconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { perror("clock_gettime"); exit(EXIT_FAILURE); }
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int parse_int(const char *s, const char *name, long min) {
    char *end = NULL; errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || !s[0] || *end != '\0' || v < min || v > INT_MAX) { fprintf(stderr, "Invalid %s: %s\n", name, s); exit(EXIT_FAILURE); }
    return (int)v;
}

static void usage(const char *prog) {
    printf("Usage: %s [options]\n", prog);
    printf("  --iterations N      Timed iterations per repeated run, default %d\n", DEFAULT_ITERATIONS);
    printf("  --warmup W          Untimed warm-up iterations, default %d\n", DEFAULT_WARMUP);
    printf("  --repetitions R     Number of repeated timed runs, default %d\n", DEFAULT_REPETITIONS);
    printf("  --test-sessions T   Sessions in the functional tests, default %d\n", DEFAULT_TEST_SESSIONS);
    printf("  --pin-core C        Pin process to CPU core C\n");
    printf("  --csv PATH          Write machine-readable CSV results\n");
    printf("  --test-only         Run the self-tests and exit\n");
    printf("  --skip-tests        Skip the self-tests\n");
}

static bench_config_t parse_args(int argc, char **argv) {
    bench_config_t c;
    memset(&c, 0, sizeof c);
    c.iterations = DEFAULT_ITERATIONS; c.warmup = DEFAULT_WARMUP; c.repetitions = DEFAULT_REPETITIONS;
    c.test_sessions = DEFAULT_TEST_SESSIONS; c.pin_core = -1;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--iterations") && i + 1 < argc) c.iterations = parse_int(argv[++i], "iterations", 1);
        else if (!strcmp(argv[i], "--warmup") && i + 1 < argc) c.warmup = parse_int(argv[++i], "warmup", 0);
        else if (!strcmp(argv[i], "--repetitions") && i + 1 < argc) c.repetitions = parse_int(argv[++i], "repetitions", 1);
        else if (!strcmp(argv[i], "--test-sessions") && i + 1 < argc) c.test_sessions = parse_int(argv[++i], "test-sessions", 1);
        else if (!strcmp(argv[i], "--pin-core") && i + 1 < argc) { c.pin_core = parse_int(argv[++i], "pin-core", 0); c.pin_requested = 1; }
        else if (!strcmp(argv[i], "--csv") && i + 1 < argc) c.csv_path = argv[++i];
        else if (!strcmp(argv[i], "--test-only")) c.test_only = 1;
        else if (!strcmp(argv[i], "--skip-tests")) c.skip_tests = 1;
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { usage(argv[0]); exit(EXIT_SUCCESS); }
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); usage(argv[0]); exit(EXIT_FAILURE); }
    }
    return c;
}

static void maybe_pin_core(const bench_config_t *cfg) {
    if (!cfg->pin_requested) return;
#ifdef __linux__
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(cfg->pin_core, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) fprintf(stderr, "Warning: could not pin to core %d: %s\n", cfg->pin_core, strerror(errno));
#else
    fprintf(stderr, "Warning: CPU pinning is only implemented for Linux.\n");
#endif
}

static void print_metadata(const bench_config_t *cfg) {
    printf("PB-SDVSS (Abe--Okamoto-based) RELIC benchmark metadata\n");
    printf("============================================================\n");
    if (cfg->pin_requested) printf("Benchmark mode: single-threaded process, requested core %d\n", cfg->pin_core);
    else printf("Benchmark mode: single-threaded process, no core pinning requested\n");
    printf("Timing method: clock_gettime(CLOCK_MONOTONIC), wall-clock\n");
    printf("Message length: %d bytes, info length: %d bytes\n", MSG_LEN, INFO_LEN);
    printf("Iterations per repeated run: %d, warm-up: %d, repetitions: %d\n", cfg->iterations, cfg->warmup, cfg->repetitions);
    printf("Timed regions: each algorithm separately; message/info generation excluded.\n");
    printf("  'cached z' variants exclude F(info) (computed once per info, e.g., per epoch).\n");
    printf("Compiler flags recorded: %s\n", COMPILE_FLAGS);
#if defined(__GNUC__)
    printf("Compiler: GCC-compatible %d.%d.%d\n", __GNUC__, __GNUC_MINOR__, __GNUC_PATCHLEVEL__);
#endif
    printf("RELIC: version %s, FP_PRIME=%d, EP_METHD=\"%s\", MD_METHD=\"%s\"\n", RLC_VERSION, FP_PRIME, EP_METHD, MD_METHD);
    printf("F(info): %s\n", F_MODE);
#ifdef __linux__
    long cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (cores > 0) printf("CPU online cores: %ld\n", cores);
    struct utsname uts;
    if (uname(&uts) == 0) printf("System: %s %s %s %s\n", uts.sysname, uts.release, uts.machine, uts.nodename);
    for (long i = 0; i < cores && i < 8; i++) {
        char path[256]; snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%ld/cpufreq/scaling_governor", i);
        FILE *fp = fopen(path, "r"); if (!fp) continue;
        char buf[128]; if (fgets(buf, sizeof(buf), fp)) { buf[strcspn(buf, "\r\n")] = '\0'; printf("CPU governor cpu%ld: %s\n", i, buf); }
        fclose(fp);
    }
#endif
    printf("RELIC parameter set selected by pc_param_set_any(); details printed below.\n");
    printf("============================================================\n\n");
}

static int cmp_double(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }

typedef struct { double mean_us, median_us, stddev_us, throughput_ops_s; } stats_t;

static stats_t compute_stats(const double *v, int n) {
    stats_t st = {0, 0, 0, 0};
    for (int i = 0; i < n; i++) st.mean_us += v[i];
    st.mean_us /= n;
    double *c = malloc((size_t)n * sizeof(double)); CHECK_OK(c, "malloc");
    memcpy(c, v, (size_t)n * sizeof(double)); qsort(c, (size_t)n, sizeof(double), cmp_double);
    st.median_us = (n % 2) ? c[n / 2] : 0.5 * (c[n / 2 - 1] + c[n / 2]);
    free(c);
    if (n > 1) { double a = 0; for (int i = 0; i < n; i++) a += (v[i] - st.mean_us) * (v[i] - st.mean_us); st.stddev_us = sqrt(a / (n - 1)); }
    st.throughput_ops_s = 1e6 / st.mean_us;
    return st;
}

enum { OP_F, OP_SIGNER, OP_USER, OP_ISSUE, OP_VERIFY, OP_VERIFY_F, OP_SIMUL, OP_COUNT };
static const char *OP_NAMES[OP_COUNT] = {
    "F(info) hash-to-curve", "Signer (SignResp, cached z)", "User (UserSigReq, cached z)",
    "Issuing total = signer + user (cached z)", "Verify (cached z)", "Verify incl. F(info)", "Simul (cached z)",
};
static const char *OP_CSV[OP_COUNT] = { "hash_to_curve", "signer", "user", "issue_total", "verify", "verify_with_F", "simul" };

static void benchmark(const bench_config_t *cfg, FILE *csv) {
    signer_key_t sk; signer_keygen(&sk);
    verifier_key_t vk; verifier_keygen(&vk, sk.y);
    int n = cfg->iterations;
    uint8_t *msgs = malloc((size_t)n * MSG_LEN), *infos = malloc((size_t)n * INFO_LEN);
    g1_t *zs = malloc((size_t)n * sizeof(g1_t));
    signature_t *sigs = malloc((size_t)n * sizeof(signature_t));
    CHECK_OK(msgs && infos && zs && sigs, "malloc");
    for (int i = 0; i < n; i++) { g1_null(zs[i]); g1_new(zs[i]); sig_init(&sigs[i]); }

    signer_state_t st; commit_msg_t cm; response_msg_t rm; user_state_t us; signature_t tmp;
    signer_state_init(&st); commit_init(&cm); response_init(&rm); user_state_init(&us); sig_init(&tmp);

    for (int i = 0; i < cfg->warmup; i++) {
        int j = i % n;
        rand_bytes(msgs + (size_t)j * MSG_LEN, MSG_LEN); rand_bytes(infos + (size_t)j * INFO_LEN, INFO_LEN);
        hash_F(zs[j], infos + (size_t)j * INFO_LEN, INFO_LEN);
        CHECK_OK(issue(&sk, vk.k, zs[j], msgs + (size_t)j * MSG_LEN, MSG_LEN, &tmp), "warm-up issue");
        CHECK_OK(pb_verify(&vk, zs[j], msgs + (size_t)j * MSG_LEN, MSG_LEN, &tmp), "warm-up verify");
    }

    double *res[OP_COUNT];
    for (int o = 0; o < OP_COUNT; o++) { res[o] = malloc((size_t)cfg->repetitions * sizeof(double)); CHECK_OK(res[o], "malloc"); }

    for (int r = 0; r < cfg->repetitions; r++) {
        rand_bytes(msgs, (size_t)n * MSG_LEN);
        rand_bytes(infos, (size_t)n * INFO_LEN);

        double t0 = now_seconds();
        for (int i = 0; i < n; i++) hash_F(zs[i], infos + (size_t)i * INFO_LEN, INFO_LEN);
        res[OP_F][r] = (now_seconds() - t0) / n * 1e6;

        double ts = 0, tu = 0;
        for (int i = 0; i < n; i++) {
            const uint8_t *m = msgs + (size_t)i * MSG_LEN;
            double a0 = now_seconds();
            signer_commit(zs[i], &st, &cm);
            double a1 = now_seconds();
            CHECK_OK(user_blind(sk.y, zs[i], &cm, m, MSG_LEN, &us), "timed blind");
            double a2 = now_seconds();
            signer_respond(&sk, vk.k, &st, us.e, &rm);
            double a3 = now_seconds();
            CHECK_OK(user_unblind(sk.y, vk.k, zs[i], &cm, &rm, &us, &sigs[i]), "timed issue");
            double a4 = now_seconds();
            ts += (a1 - a0) + (a3 - a2);
            tu += (a2 - a1) + (a4 - a3);
        }
        res[OP_SIGNER][r] = ts / n * 1e6;
        res[OP_USER][r] = tu / n * 1e6;
        res[OP_ISSUE][r] = (ts + tu) / n * 1e6;

        t0 = now_seconds();
        for (int i = 0; i < n; i++) CHECK_OK(pb_verify(&vk, zs[i], msgs + (size_t)i * MSG_LEN, MSG_LEN, &sigs[i]), "timed verify");
        res[OP_VERIFY][r] = (now_seconds() - t0) / n * 1e6;

        t0 = now_seconds();
        for (int i = 0; i < n; i++) {
            hash_F(zs[i], infos + (size_t)i * INFO_LEN, INFO_LEN);
            CHECK_OK(pb_verify(&vk, zs[i], msgs + (size_t)i * MSG_LEN, MSG_LEN, &sigs[i]), "timed verify+F");
        }
        res[OP_VERIFY_F][r] = (now_seconds() - t0) / n * 1e6;

        t0 = now_seconds();
        for (int i = 0; i < n; i++) pb_simul(&vk, zs[i], msgs + (size_t)i * MSG_LEN, MSG_LEN, &tmp);
        res[OP_SIMUL][r] = (now_seconds() - t0) / n * 1e6;
    }

    printf("  Sizes (compressed G1 points):\n");
    printf("    scalar: %d bytes, G1 point: %d bytes\n", SC_LEN, PT_LEN);
    printf("    signature (alpha, K, omega, tau, delta): %zu bytes (%zu bits)\n", sig_len(), 8 * sig_len());
    printf("    issuing traffic: S->U (a,b) %d B, U->S e %d B, S->U (R,c,w,d,ch,sp) %d B, total %d B\n", 2 * PT_LEN, SC_LEN, PT_LEN + 5 * SC_LEN, 3 * PT_LEN + 6 * SC_LEN);
    printf("\n--- RELIC pairing parameters ---\n");
    pc_param_print();
    printf("--------------------------------\n\n");

    printf("  %-42s %12s %12s %10s %12s\n", "Operation (single-threaded)", "mean us", "median us", "sd us", "ops/s");
    for (int o = 0; o < OP_COUNT; o++) {
        stats_t s = compute_stats(res[o], cfg->repetitions);
        printf("  %-42s %12.3f %12.3f %10.3f %12.2f\n", OP_NAMES[o], s.mean_us, s.median_us, s.stddev_us, s.throughput_ops_s);
        if (csv)
            fprintf(csv, "PB-SDVSS-AO-RELIC,pc_param_set_any_G1_only,%s,%d,%d,%d,%.6f,%.6f,%.6f,%.6f,%d,%d,%zu\n",
                    OP_CSV[o], cfg->iterations, cfg->warmup, cfg->repetitions, s.mean_us, s.median_us, s.stddev_us,
                    s.throughput_ops_s, MSG_LEN, INFO_LEN, sig_len());
        free(res[o]);
    }
    printf("\n");

    signer_state_free(&st); commit_free(&cm); response_free(&rm); user_state_free(&us); sig_free(&tmp);
    for (int i = 0; i < n; i++) { g1_free(zs[i]); sig_free(&sigs[i]); }
    free(zs); free(sigs); free(msgs); free(infos);
    verifier_key_free(&vk); signer_key_free(&sk);
}

int main(int argc, char **argv) {
    bench_config_t cfg = parse_args(argc, argv);
    maybe_pin_core(&cfg);
    if (core_init() != RLC_OK) { core_clean(); fprintf(stderr, "RELIC core_init failed\n"); return EXIT_FAILURE; }
    if (pc_param_set_any() != RLC_OK) { fprintf(stderr, "RELIC pc_param_set_any failed\n"); core_clean(); return EXIT_FAILURE; }

    bn_null(Q); bn_new(Q);
    g1_get_ord(Q);
    SC_LEN = (int)bn_size_bin(Q);
    { g1_t G; g1_null(G); g1_new(G); g1_get_gen(G); PT_LEN = (int)g1_size_bin(G, 1); g1_free(G); }
    CHECK_OK(PT_LEN <= PT_MAX, "unexpected point size");

    if (!cfg.skip_tests) {
        printf("============================================================\nSelf-tests (RELIC G1)\n============================================================\n");
        run_tests(cfg.test_sessions);
        printf("Self-tests: %s (%d failure%s)\n\n", tests_failed ? "FAILED" : "all passed", tests_failed, tests_failed == 1 ? "" : "s");
        if (tests_failed || cfg.test_only) { bn_free(Q); core_clean(); return tests_failed ? EXIT_FAILURE : EXIT_SUCCESS; }
    }

    print_metadata(&cfg);
    printf("=== PB-SDVSS (Abe--Okamoto-based) over RELIC G1, active pairing parameters, no pairings ===\n");
    FILE *csv = NULL;
    if (cfg.csv_path) {
        csv = fopen(cfg.csv_path, "w");
        if (!csv) { fprintf(stderr, "Could not open CSV file '%s': %s\n", cfg.csv_path, strerror(errno)); core_clean(); return EXIT_FAILURE; }
        fprintf(csv, "implementation,parameter_set,operation,iterations,warmup,repetitions,mean_us,median_us,stddev_us,throughput_ops_s,msg_len,info_len,signature_bytes\n");
    }
    benchmark(&cfg, csv);
    if (csv) { fclose(csv); printf("CSV results written to: %s\n", cfg.csv_path); }
    bn_free(Q);
    core_clean();
    return EXIT_SUCCESS;
}
