// pbsdvss_ao.c
// PB-SDVSS (Abe--Okamoto-based revision): implementation, self-tests and
// reproducible benchmark in C using OpenSSL EC.
//
// Scheme (see Fig. 1 of the paper):
//   pp = (G, q, g, H, F), H: {0,1}* -> Z_q, F: {0,1}* -> G (hash-to-curve)
//   Signer:   sk_S = x, pk_S = y = g^x
//   Verifier: sk_V = s, pk_V = k = g^s
//   Issuing (z = F(info)):
//     S: u,w,d <-$ Z_q; a = g^u, b = g^w z^d                    -> (a, b)
//     U: t1..t4 <-$ Z_q; alpha = a g^t1 y^t2, beta = b g^t3 z^t4
//        eps = H(alpha, beta, z, m); e = eps - t2 - t4           -> e
//     S: c = e - d; r = u - c x; R = k^r; proof pi = (ch, sp) that
//        log_g(a y^-c) = log_k R (Chaum--Pedersen, Fiat--Shamir with H_D)  -> (R, c, w, d, ch, sp)
//     U: check c + d = e, b = g^w z^d and pi;
//        omega = c + t2, tau = w + t3, delta = d + t4, K = R k^t1
//        sigma = (alpha, K, omega, tau, delta)
//   Verify (by V): beta = g^tau z^delta; accept iff
//        omega + delta = H(alpha, beta, z, m) and alpha^s = K (y^s)^omega
//   Simul (by V): alpha <-$ G, tau, delta <-$ Z_q, beta = g^tau z^delta,
//        omega = H(alpha, beta, z, m) - delta, K = (alpha y^-omega)^s
//
// F is the hash_to_curve construction of RFC 9380 (expand_message_xmd,
// hash_to_field, simplified SWU, random-oracle encoding):
//   * NIST P-256/P-384/P-521 and secp256k1 use the RFC 9380 suites
//     P256_XMD:SHA-256_SSWU_RO_, P384_XMD:SHA-384_SSWU_RO_,
//     P521_XMD:SHA-512_SSWU_RO_ and secp256k1_XMD:SHA-256_SSWU_RO_
//     (3-isogeny), and are checked against the RFC test vectors.
//   * P-192, P-224 and the Brainpool curves have no RFC suite; they use the
//     same construction with Z chosen by the RFC 9380 Appendix H.2 procedure,
//     which is also checked to reproduce the RFC values for the four curves
//     above.
// H is hash_to_field over Z_q (expand_message_xmd, L = ceil((log2 q + k)/8))
// applied to enc(alpha) || enc(beta) || enc(z) || m, with compressed points.
//
// Build:
//   gcc -O3 -Wall -Wextra -D COMPILE_FLAGS='"-O3 -Wall -Wextra"' pbsdvss_ao.c -o pbsdvss_ao -lcrypto -lm
// Run:
//   ./pbsdvss_ao --test-only
//   ./pbsdvss_ao --iterations 1000 --warmup 100 --repetitions 10 --pin-core 0 --csv pbsdvss_ao_results.csv

#define _GNU_SOURCE

#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __linux__
#include <sched.h>
#include <unistd.h>
#endif

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include "h2c_vectors.h"
#include "pbsdvss_ao_core.h"

#ifndef COMPILE_FLAGS
#define COMPILE_FLAGS "not recorded; compile with -DCOMPILE_FLAGS='\"-O3 -Wall -Wextra\"'"
#endif

#define DEFAULT_ITERATIONS  1000
#define DEFAULT_WARMUP      100
#define DEFAULT_REPETITIONS 10
#define DEFAULT_TEST_SESSIONS 50

#define MSG_LEN  200   // VANET-like beacon length
#define INFO_LEN 32    // metadata/info length

#define CHECK(c, msg) do { if (!(c)) { fprintf(stderr, "Error: %s (%s:%d)\n", msg, __FILE__, __LINE__); exit(EXIT_FAILURE); } } while (0)

static double now_seconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { perror("clock_gettime"); exit(EXIT_FAILURE); }
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void random_bytes(unsigned char *buf, size_t len) {
    CHECK(len <= INT32_MAX, "random_bytes length");
    CHECK(RAND_bytes(buf, (int)len) == 1, "RAND_bytes");
}

// =====================================================================
// Self-tests
// =====================================================================

static int tests_failed = 0;
#define TEST(cond, name) do { if (cond) { printf("    [ok]   %s\n", name); } else { printf("    [FAIL] %s\n", name); tests_failed++; } } while (0)

static void test_h2c_vectors(BN_CTX *ctx) {
    struct { int nid; const char *name; const char *tag; const char *dst; const h2c_vector_t *v; size_t n; const char *Zrfc; } suites[] = {
        { NID_X9_62_prime256v1, "P-256", "P256", H2C_DST_P256, H2C_VEC_P256, sizeof(H2C_VEC_P256) / sizeof(H2C_VEC_P256[0]), "-10" },
        { NID_secp384r1,        "P-384", "P384", H2C_DST_P384, H2C_VEC_P384, sizeof(H2C_VEC_P384) / sizeof(H2C_VEC_P384[0]), "-12" },
        { NID_secp521r1,        "P-521", "P521", H2C_DST_P521, H2C_VEC_P521, sizeof(H2C_VEC_P521) / sizeof(H2C_VEC_P521[0]), "-4" },
        { NID_secp256k1,        "secp256k1", "secp256k1", H2C_DST_K256, H2C_VEC_K256, sizeof(H2C_VEC_K256) / sizeof(H2C_VEC_K256[0]), "-11" },
    };
    printf("RFC 9380 hash_to_curve test vectors (Appendix J) and Z (Appendix H.2):\n");
    for (size_t s = 0; s < sizeof(suites) / sizeof(suites[0]); ++s) {
        pp_t pp; pp_init(&pp, suites[s].nid, suites[s].name, suites[s].tag, ctx);
        BIGNUM *zr = NULL; CHECK(BN_dec2bn(&zr, suites[s].Zrfc + 1), "dec2bn");
        BN_sub(zr, pp.p, zr);
        char label[128];
        snprintf(label, sizeof(label), "%s: find_z_sswu gives Z = %s", suites[s].name, suites[s].Zrfc);
        TEST(BN_cmp(zr, pp.Z) == 0, label);
        BN_free(zr);
        int all = 1;
        EC_POINT *P = pt_new(&pp);
        BIGNUM *x = BN_new(), *y = BN_new(), *ex = NULL, *ey = NULL;
        for (size_t i = 0; i < suites[s].n; ++i) {
            const h2c_vector_t *v = &suites[s].v[i];
            hash_to_curve_dst(&pp, (const unsigned char *)v->msg, strlen(v->msg), suites[s].dst, P, ctx);
            EC_POINT_get_affine_coordinates(pp.group, P, x, y, ctx);
            BN_hex2bn(&ex, v->px); BN_hex2bn(&ey, v->py);
            if (BN_cmp(x, ex) != 0 || BN_cmp(y, ey) != 0) all = 0;
        }
        snprintf(label, sizeof(label), "%s: %zu/%zu RFC 9380 vectors match", suites[s].name, all ? suites[s].n : 0, suites[s].n);
        TEST(all, label);
        BN_free(x); BN_free(y); BN_free(ex); BN_free(ey); EC_POINT_free(P);
        pp_free(&pp);
    }
}

static void tamper_scalar(BIGNUM *b, const pp_t *pp, BN_CTX *ctx) { BN_mod_add(b, b, BN_value_one(), pp->q, ctx); }

static void test_scheme(const pp_t *pp, int sessions, BN_CTX *ctx) {
    printf("  Functional tests (%d sessions):\n", sessions);
    signer_key_t sk; signer_keygen(pp, &sk, ctx);
    verifier_key_t vk; verifier_keygen(pp, sk.y, &vk, ctx);
    verifier_key_t vk2; verifier_keygen(pp, sk.y, &vk2, ctx);   // another verifier

    unsigned char m[MSG_LEN], m2[MSG_LEN], infoA[INFO_LEN], infoB[INFO_LEN];
    EC_POINT *zA = pt_new(pp), *zB = pt_new(pp);
    signature_t sig, sig2; sig_init(pp, &sig); sig_init(pp, &sig2);
    unsigned char *enc = malloc(sig_len(pp)); CHECK(enc, "malloc");

    int c_issue = 1, c_ver = 1, c_rt = 1, c_sim = 1, c_m = 1, c_info = 1, c_vk = 1, c_tamper = 1;
    int c_subst_check = 1, c_subst_nocheck = 1, c_badresp = 1, c_fwd = 1, c_badR = 1, c_badproof = 1;
    for (int it = 0; it < sessions; ++it) {
        random_bytes(m, sizeof m); random_bytes(m2, sizeof m2);
        random_bytes(infoA, sizeof infoA); random_bytes(infoB, sizeof infoB);
        hash_F(pp, infoA, sizeof infoA, zA, ctx);
        hash_F(pp, infoB, sizeof infoB, zB, ctx);

        // honest issuing + verification
        if (!issue(pp, &sk, vk.k, zA, m, sizeof m, &sig, ctx)) c_issue = 0;
        if (!pb_verify(pp, &vk, zA, m, sizeof m, &sig, ctx)) c_ver = 0;
        sig_encode(pp, &sig, enc, ctx);
        if (!sig_decode(pp, enc, &sig2, ctx) || !pb_verify(pp, &vk, zA, m, sizeof m, &sig2, ctx)) c_rt = 0;

        // rejection: other message, other info, other verifier
        if (pb_verify(pp, &vk, zA, m2, sizeof m2, &sig, ctx)) c_m = 0;
        if (pb_verify(pp, &vk, zB, m, sizeof m, &sig, ctx)) c_info = 0;
        if (pb_verify(pp, &vk2, zA, m, sizeof m, &sig, ctx)) c_vk = 0;

        // rejection: each component modified
        for (int f = 0; f < 5; ++f) {
            CHECK(sig_decode(pp, enc, &sig2, ctx), "decode");
            switch (f) {
                case 0: EC_POINT_add(pp->group, sig2.alpha, sig2.alpha, pp->g, ctx); break;
                case 1: EC_POINT_add(pp->group, sig2.K, sig2.K, pp->g, ctx); break;
                case 2: tamper_scalar(sig2.omega, pp, ctx); break;
                case 3: tamper_scalar(sig2.tau, pp, ctx); break;
                case 4: tamper_scalar(sig2.delta, pp, ctx); break;
            }
            if (pb_verify(pp, &vk, zA, m, sizeof m, &sig2, ctx)) c_tamper = 0;
        }

        // Simul output verifies
        pb_simul(pp, &vk, zA, m, sizeof m, &sig2, ctx);
        if (!pb_verify(pp, &vk, zA, m, sizeof m, &sig2, ctx)) c_sim = 0;

        // Non-transferability sanity check: signature for vk does not verify for vk2 (above)
        // and a signature issued for vk2 does not verify for vk.
        if (!issue(pp, &sk, vk2.k, zA, m, sizeof m, &sig2, ctx) || pb_verify(pp, &vk, zA, m, sizeof m, &sig2, ctx)) c_fwd = 0;

        // Info substitution (Reviewer 1, point 2): the signer runs the session for info_A,
        // the user blinds with z_B = F(info_B) and tries to obtain a signature for info_B.
        {
            signer_state_t st; commit_msg_t cm; response_msg_t rm; user_state_t us;
            signer_state_init(&st); commit_init(pp, &cm); response_init(pp, &rm); user_state_init(pp, &us);
            signer_commit(pp, zA, &st, &cm, ctx);                 // signer uses info_A
            CHECK(user_blind(pp, sk.y, zB, &cm, m, sizeof m, &us, ctx), "blind");  // user uses info_B
            signer_respond(pp, &sk, vk.k, &st, us.e, &rm, ctx);
            BIGNUM *t1 = BN_dup(us.t1), *t2 = BN_dup(us.t2), *t3 = BN_dup(us.t3), *t4 = BN_dup(us.t4);
            // (i) the honest user's check b = g^w z_B^d fails
            if (user_unblind(pp, sk.y, vk.k, zB, &cm, &rm, &us, &sig2, ctx)) c_subst_check = 0;
            // (ii) a malicious user that skips the checks gets a signature that is rejected for info_B
            BN_mod_add(sig2.omega, rm.c, t2, pp->q, ctx);
            BN_mod_add(sig2.tau, rm.w, t3, pp->q, ctx);
            BN_mod_add(sig2.delta, rm.d, t4, pp->q, ctx);
            EC_POINT *P = pt_new(pp); pt_mul(pp, P, vk.k, t1, ctx);
            EC_POINT_add(pp->group, sig2.K, rm.R, P, ctx);
            EC_POINT_copy(sig2.alpha, us.alpha);
            if (pb_verify(pp, &vk, zB, m, sizeof m, &sig2, ctx)) c_subst_nocheck = 0;
            EC_POINT_free(P); BN_free(t1); BN_free(t2); BN_free(t3); BN_free(t4);
            signer_state_free(&st); commit_free(&cm); response_free(&rm); user_state_free(&us);
        }

        // A signer response with an inconsistent d is rejected by the user
        {
            signer_state_t st; commit_msg_t cm; response_msg_t rm; user_state_t us;
            signer_state_init(&st); commit_init(pp, &cm); response_init(pp, &rm); user_state_init(pp, &us);
            signer_commit(pp, zA, &st, &cm, ctx);
            CHECK(user_blind(pp, sk.y, zA, &cm, m, sizeof m, &us, ctx), "blind");
            signer_respond(pp, &sk, vk.k, &st, us.e, &rm, ctx);
            tamper_scalar(rm.d, pp, ctx);
            if (user_unblind(pp, sk.y, vk.k, zA, &cm, &rm, &us, &sig2, ctx)) c_badresp = 0;
            signer_state_free(&st); commit_free(&cm); response_free(&rm); user_state_free(&us);
        }

        // Selective failure: a malicious signer that sends an incorrect R (to make one
        // session's signature fail at the verifier) is detected by the user.
        for (int f = 0; f < 4; ++f) {
            signer_state_t st; commit_msg_t cm; response_msg_t rm; user_state_t us;
            signer_state_init(&st); commit_init(pp, &cm); response_init(pp, &rm); user_state_init(pp, &us);
            signer_commit(pp, zA, &st, &cm, ctx);
            CHECK(user_blind(pp, sk.y, zA, &cm, m, sizeof m, &us, ctx), "blind");
            signer_respond(pp, &sk, vk.k, &st, us.e, &rm, ctx);
            if (f == 0) {                                   // R multiplied by g, proof kept
                EC_POINT_add(pp->group, rm.R, rm.R, pp->g, ctx);
            } else if (f == 1) {                            // R = k^r' with an honest proof for r'
                BIGNUM *rp = BN_new(), *v = BN_new(), *t = BN_new();
                EC_POINT *A = pt_new(pp), *T1 = pt_new(pp), *T2 = pt_new(pp);
                rand_scalar(rp, pp); rand_scalar(v, pp);
                pt_mul(pp, rm.R, vk.k, rp, ctx);
                pt_mul_g(pp, A, rp, ctx); pt_mul_g(pp, T1, v, ctx); pt_mul(pp, T2, vk.k, v, ctx);
                hash_D(pp, vk.k, A, rm.R, T1, T2, rm.ch, ctx);
                BN_mod_mul(t, rm.ch, rp, pp->q, ctx); BN_mod_sub(rm.sp, v, t, pp->q, ctx);
                BN_free(rp); BN_free(v); BN_free(t); EC_POINT_free(A); EC_POINT_free(T1); EC_POINT_free(T2);
            } else if (f == 2) {
                tamper_scalar(rm.sp, pp, ctx);
            } else {
                tamper_scalar(rm.ch, pp, ctx);
            }
            if (user_unblind(pp, sk.y, vk.k, zA, &cm, &rm, &us, &sig2, ctx)) { if (f < 2) c_badR = 0; else c_badproof = 0; }
            signer_state_free(&st); commit_free(&cm); response_free(&rm); user_state_free(&us);
        }
    }
    TEST(c_issue, "honest issuing completes (user checks pass)");
    TEST(c_ver, "honest signatures verify");
    TEST(c_rt, "encode/decode round trip verifies");
    TEST(c_sim, "Simul outputs verify");
    TEST(c_m, "reject: different message");
    TEST(c_info, "reject: different info");
    TEST(c_vk, "reject: different designated verifier");
    TEST(c_fwd, "reject: signature issued for another verifier");
    TEST(c_tamper, "reject: each of alpha, K, omega, tau, delta modified");
    TEST(c_subst_check, "info substitution: honest user check fails");
    TEST(c_subst_nocheck, "info substitution: forged signature for info_B rejected");
    TEST(c_badresp, "user rejects inconsistent signer response");
    TEST(c_badR, "user rejects an incorrect R (selective failure), also with a proof for another r");
    TEST(c_badproof, "user rejects a modified proof (ch or sp)");

    // Key validation: the user rejects the identity as y or k
    {
        EC_POINT *inf = pt_new(pp); EC_POINT_set_to_infinity(pp->group, inf);
        TEST(user_check_keys(pp, sk.y, vk.k, ctx) && !user_check_keys(pp, inf, vk.k, ctx) && !user_check_keys(pp, sk.y, inf, ctx),
             "user accepts valid keys and rejects the identity as y or k");
        EC_POINT_free(inf);
    }

    // Session policy: sequential issuance per info and a cap on completed sessions
    {
        session_policy_t *pol = malloc(sizeof *pol); CHECK(pol, "malloc");
        policy_init(pol, 1, 3);
        int ok = 1;
        ok &= policy_open(pol, pp, zA, ctx);            // first session for info_A
        ok &= !policy_open(pol, pp, zA, ctx);           // concurrent second session refused
        ok &= policy_open(pol, pp, zB, ctx);            // another info is independent
        policy_close(pol, pp, zA, 1, ctx);
        ok &= policy_open(pol, pp, zA, ctx);            // sequential session allowed
        policy_close(pol, pp, zA, 1, ctx);
        ok &= policy_open(pol, pp, zA, ctx);
        policy_close(pol, pp, zA, 0, ctx);              // aborted: does not count
        ok &= policy_open(pol, pp, zA, ctx);
        policy_close(pol, pp, zA, 1, ctx);              // 3 completed for info_A
        ok &= !policy_open(pol, pp, zA, ctx);           // cap reached
        policy_close(pol, pp, zB, 1, ctx);
        TEST(ok, "session policy: one open session per info, cap on completed sessions");
        free(pol);
    }

    free(enc);
    sig_free(&sig); sig_free(&sig2);
    EC_POINT_free(zA); EC_POINT_free(zB);
    verifier_key_free(&vk); verifier_key_free(&vk2); signer_key_free(&sk);
}

// =====================================================================
// Reproducible benchmark infrastructure (as in the original repository)
// =====================================================================

typedef struct {
    int iterations, warmup, repetitions, test_sessions;
    int pin_core, pin_requested;
    int test_only, skip_tests;
    const char *csv_path;
    FILE *csv;
} bench_config_t;

static void usage(const char *prog) {
    printf("Usage: %s [options]\n", prog);
    printf("Options:\n");
    printf("  --iterations N     Timed iterations per repeated run [default: %d]\n", DEFAULT_ITERATIONS);
    printf("  --warmup W         Untimed warm-up iterations [default: %d]\n", DEFAULT_WARMUP);
    printf("  --repetitions R    Number of repeated timed runs [default: %d]\n", DEFAULT_REPETITIONS);
    printf("  --test-sessions T  Sessions per curve in the functional tests [default: %d]\n", DEFAULT_TEST_SESSIONS);
    printf("  --pin-core C       Pin the process to CPU core C\n");
    printf("  --csv FILE         Also write machine-readable CSV results\n");
    printf("  --test-only        Run the self-tests and exit\n");
    printf("  --skip-tests       Skip the self-tests\n");
    printf("  --help             Show this message\n");
}

static int parse_positive_int(const char *s, const char *name) {
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (!s[0] || *end != '\0' || v <= 0 || v > INT32_MAX) { fprintf(stderr, "Invalid %s: %s\n", name, s); exit(EXIT_FAILURE); }
    return (int)v;
}

static void parse_args(int argc, char **argv, bench_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->iterations = DEFAULT_ITERATIONS; cfg->warmup = DEFAULT_WARMUP;
    cfg->repetitions = DEFAULT_REPETITIONS; cfg->test_sessions = DEFAULT_TEST_SESSIONS;
    cfg->pin_core = -1;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--iterations") && i + 1 < argc) cfg->iterations = parse_positive_int(argv[++i], "iterations");
        else if (!strcmp(argv[i], "--warmup") && i + 1 < argc) cfg->warmup = parse_positive_int(argv[++i], "warmup");
        else if (!strcmp(argv[i], "--repetitions") && i + 1 < argc) cfg->repetitions = parse_positive_int(argv[++i], "repetitions");
        else if (!strcmp(argv[i], "--test-sessions") && i + 1 < argc) cfg->test_sessions = parse_positive_int(argv[++i], "test-sessions");
        else if (!strcmp(argv[i], "--pin-core") && i + 1 < argc) {
            char *end = NULL; const char *arg = argv[++i];
            long core = strtol(arg, &end, 10);
            if (!arg[0] || *end != '\0' || core < 0 || core > INT32_MAX) { fprintf(stderr, "Invalid pin-core: %s\n", arg); exit(EXIT_FAILURE); }
            cfg->pin_core = (int)core; cfg->pin_requested = 1;
        }
        else if (!strcmp(argv[i], "--csv") && i + 1 < argc) cfg->csv_path = argv[++i];
        else if (!strcmp(argv[i], "--test-only")) cfg->test_only = 1;
        else if (!strcmp(argv[i], "--skip-tests")) cfg->skip_tests = 1;
        else if (!strcmp(argv[i], "--help")) { usage(argv[0]); exit(EXIT_SUCCESS); }
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); usage(argv[0]); exit(EXIT_FAILURE); }
    }
}

static void maybe_pin_to_core(const bench_config_t *cfg) {
#ifdef __linux__
    if (!cfg->pin_requested) return;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(cfg->pin_core, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) fprintf(stderr, "Warning: could not pin to core %d: %s\n", cfg->pin_core, strerror(errno));
    else printf("CPU affinity: pinned to core %d\n", cfg->pin_core);
#else
    (void)cfg; fprintf(stderr, "Warning: CPU pinning is only implemented on Linux.\n");
#endif
}

static void print_text_file_first_line(const char *label, const char *path) {
    FILE *fp = fopen(path, "r"); if (!fp) return;
    char line[512];
    if (fgets(line, sizeof(line), fp)) { line[strcspn(line, "\r\n")] = '\0'; if (line[0]) printf("%s: %s\n", label, line); }
    fclose(fp);
}

static void print_cpu_governors(void) {
#ifdef __linux__
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) return;
    printf("CPU online cores: %ld\n", ncpu);
    for (long i = 0; i < ncpu && i < 8; ++i) {
        char path[256];
        snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%ld/cpufreq/scaling_governor", i);
        FILE *fp = fopen(path, "r"); if (!fp) continue;
        char gov[128];
        if (fgets(gov, sizeof(gov), fp)) { gov[strcspn(gov, "\r\n")] = '\0'; printf("CPU governor cpu%ld: %s\n", i, gov); }
        fclose(fp);
    }
#endif
}

static void print_environment(const bench_config_t *cfg) {
    printf("============================================================\n");
    printf("PB-SDVSS (Abe--Okamoto-based) OpenSSL benchmark metadata\n");
    printf("============================================================\n");
    printf("Benchmark mode: single-threaded process");
    if (cfg->pin_requested) printf(", requested core %d", cfg->pin_core);
    printf("\nTiming method: clock_gettime(CLOCK_MONOTONIC), wall-clock\n");
    printf("Message length: %d bytes, info length: %d bytes\n", MSG_LEN, INFO_LEN);
    printf("Iterations per repeated run: %d, warm-up: %d, repetitions: %d\n", cfg->iterations, cfg->warmup, cfg->repetitions);
    printf("Timed regions: each algorithm separately; message/info generation excluded.\n");
    printf("  'cached z' variants exclude F(info) (computed once per info, e.g., per epoch).\n");
    printf("Compiler flags recorded: %s\n", COMPILE_FLAGS);
    printf("OpenSSL: %s\n", OpenSSL_version(OPENSSL_VERSION));
#ifdef __GNUC__
    printf("Compiler: GCC-compatible %s\n", __VERSION__);
#endif
    print_text_file_first_line("Raspberry/Pi model", "/proc/device-tree/model");
    print_cpu_governors();
    printf("============================================================\n\n");
}

static int compare_double(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static double mean(const double *x, int n) { double s = 0; for (int i = 0; i < n; ++i) s += x[i]; return s / n; }
static double stddev_sample(const double *x, int n) {
    if (n < 2) return 0.0;
    double m = mean(x, n), ss = 0;
    for (int i = 0; i < n; ++i) ss += (x[i] - m) * (x[i] - m);
    return sqrt(ss / (n - 1));
}
static double median(double *tmp, const double *x, int n) {
    memcpy(tmp, x, (size_t)n * sizeof(double));
    qsort(tmp, (size_t)n, sizeof(double), compare_double);
    return (n % 2) ? tmp[n / 2] : 0.5 * (tmp[n / 2 - 1] + tmp[n / 2]);
}

enum { OP_F, OP_SIGNER, OP_USER, OP_ISSUE, OP_VERIFY, OP_VERIFY_F, OP_SIMUL, OP_COUNT };
static const char *OP_NAMES[OP_COUNT] = {
    "F(info) hash-to-curve",
    "Signer (SignResp, cached z)",
    "User (UserSigReq, cached z)",
    "Issuing total = signer + user (cached z)",
    "Verify (cached z)",
    "Verify incl. F(info)",
    "Simul (cached z)",
};
static const char *OP_CSV[OP_COUNT] = { "hash_to_curve", "signer", "user", "issue_total", "verify", "verify_with_F", "simul" };

static void print_sizes(const pp_t *pp) {
    printf("  Sizes (compressed points):\n");
    printf("    scalar (Z_q): %zu bytes, point: %zu bytes\n", pp->qbytes, pp->pt_len);
    printf("    sk_S = x: %zu B, pk_S = y: %zu B, sk_V = s: %zu B, pk_V = k: %zu B\n", pp->qbytes, pp->pt_len, pp->qbytes, pp->pt_len);
    printf("    signature (alpha, K, omega, tau, delta): %zu bytes (%zu bits)\n", sig_len(pp), 8 * sig_len(pp));
    printf("    issuing traffic: S->U (a,b) %zu B, U->S e %zu B, S->U (R,c,w,d,ch,sp) %zu B, total %zu B\n",
           2 * pp->pt_len, pp->qbytes, pp->pt_len + 5 * pp->qbytes, 3 * pp->pt_len + 6 * pp->qbytes);
    printf("    hash-to-curve: %s, DST \"%s\"\n", pp->rfc_suite ? "RFC 9380 suite" : "RFC 9380 construction, Z from App. H.2", pp->dst_F);
}

static void benchmark_curve(const pp_t *pp, bench_config_t *cfg, BN_CTX *ctx) {
    signer_key_t sk; signer_keygen(pp, &sk, ctx);
    verifier_key_t vk; verifier_keygen(pp, sk.y, &vk, ctx);
    int n = cfg->iterations;

    unsigned char *msgs = malloc((size_t)n * MSG_LEN), *infos = malloc((size_t)n * INFO_LEN);
    EC_POINT **zs = calloc((size_t)n, sizeof(EC_POINT *));
    signature_t *sigs = calloc((size_t)n, sizeof(signature_t));
    CHECK(msgs && infos && zs && sigs, "alloc");
    for (int i = 0; i < n; ++i) { zs[i] = pt_new(pp); sig_init(pp, &sigs[i]); }

    signer_state_t st; commit_msg_t cm; response_msg_t rm; user_state_t us;
    signer_state_init(&st); commit_init(pp, &cm); response_init(pp, &rm); user_state_init(pp, &us);
    signature_t tmp_sig; sig_init(pp, &tmp_sig);

    // warm-up
    for (int i = 0; i < cfg->warmup; ++i) {
        int j = i % n;
        random_bytes(msgs + (size_t)j * MSG_LEN, MSG_LEN); random_bytes(infos + (size_t)j * INFO_LEN, INFO_LEN);
        hash_F(pp, infos + (size_t)j * INFO_LEN, INFO_LEN, zs[j], ctx);
        CHECK(issue(pp, &sk, vk.k, zs[j], msgs + (size_t)j * MSG_LEN, MSG_LEN, &tmp_sig, ctx), "warm issue");
        CHECK(pb_verify(pp, &vk, zs[j], msgs + (size_t)j * MSG_LEN, MSG_LEN, &tmp_sig, ctx), "warm verify");
    }

    double *res[OP_COUNT], *tmp = calloc((size_t)cfg->repetitions, sizeof(double));
    CHECK(tmp, "alloc");
    for (int o = 0; o < OP_COUNT; ++o) { res[o] = calloc((size_t)cfg->repetitions, sizeof(double)); CHECK(res[o], "alloc"); }

    for (int r = 0; r < cfg->repetitions; ++r) {
        random_bytes(msgs, (size_t)n * MSG_LEN);
        random_bytes(infos, (size_t)n * INFO_LEN);

        // F(info)
        double t0 = now_seconds();
        for (int i = 0; i < n; ++i) hash_F(pp, infos + (size_t)i * INFO_LEN, INFO_LEN, zs[i], ctx);
        res[OP_F][r] = (now_seconds() - t0) / n * 1e6;

        // issuing, with signer and user time measured separately
        double ts = 0, tu = 0;
        for (int i = 0; i < n; ++i) {
            const unsigned char *m = msgs + (size_t)i * MSG_LEN;
            double a0 = now_seconds();
            signer_commit(pp, zs[i], &st, &cm, ctx);
            double a1 = now_seconds();
            CHECK(user_blind(pp, sk.y, zs[i], &cm, m, MSG_LEN, &us, ctx), "timed blind");
            double a2 = now_seconds();
            signer_respond(pp, &sk, vk.k, &st, us.e, &rm, ctx);
            double a3 = now_seconds();
            CHECK(user_unblind(pp, sk.y, vk.k, zs[i], &cm, &rm, &us, &sigs[i], ctx), "timed issue");
            double a4 = now_seconds();
            ts += (a1 - a0) + (a3 - a2);
            tu += (a2 - a1) + (a4 - a3);
        }
        res[OP_SIGNER][r] = ts / n * 1e6;
        res[OP_USER][r] = tu / n * 1e6;
        res[OP_ISSUE][r] = (ts + tu) / n * 1e6;

        // Verify with cached z
        t0 = now_seconds();
        for (int i = 0; i < n; ++i)
            CHECK(pb_verify(pp, &vk, zs[i], msgs + (size_t)i * MSG_LEN, MSG_LEN, &sigs[i], ctx), "timed verify");
        res[OP_VERIFY][r] = (now_seconds() - t0) / n * 1e6;

        // Verify including F(info)
        t0 = now_seconds();
        for (int i = 0; i < n; ++i) {
            hash_F(pp, infos + (size_t)i * INFO_LEN, INFO_LEN, zs[i], ctx);
            CHECK(pb_verify(pp, &vk, zs[i], msgs + (size_t)i * MSG_LEN, MSG_LEN, &sigs[i], ctx), "timed verify+F");
        }
        res[OP_VERIFY_F][r] = (now_seconds() - t0) / n * 1e6;

        // Simul
        t0 = now_seconds();
        for (int i = 0; i < n; ++i) pb_simul(pp, &vk, zs[i], msgs + (size_t)i * MSG_LEN, MSG_LEN, &tmp_sig, ctx);
        res[OP_SIMUL][r] = (now_seconds() - t0) / n * 1e6;
    }

    print_sizes(pp);
    printf("\n  %-42s %12s %12s %10s %12s\n", "Operation (single-threaded)", "mean us", "median us", "sd us", "ops/s");
    for (int o = 0; o < OP_COUNT; ++o) {
        double mu = mean(res[o], cfg->repetitions), md = median(tmp, res[o], cfg->repetitions), sd = stddev_sample(res[o], cfg->repetitions);
        printf("  %-42s %12.3f %12.3f %10.3f %12.2f\n", OP_NAMES[o], mu, md, sd, 1e6 / mu);
        if (cfg->csv)
            fprintf(cfg->csv, "single,%s,%d,%d,%d,%s,%.6f,%.6f,%.6f,%.6f,%zu\n", pp->name, cfg->iterations, cfg->warmup,
                    cfg->repetitions, OP_CSV[o], mu, md, sd, 1e6 / mu, sig_len(pp));
    }
    printf("\n");
    if (cfg->csv) fflush(cfg->csv);

    for (int o = 0; o < OP_COUNT; ++o) free(res[o]);
    free(tmp);
    signer_state_free(&st); commit_free(&cm); response_free(&rm); user_state_free(&us); sig_free(&tmp_sig);
    for (int i = 0; i < n; ++i) { EC_POINT_free(zs[i]); sig_free(&sigs[i]); }
    free(zs); free(sigs); free(msgs); free(infos);
    verifier_key_free(&vk); signer_key_free(&sk);
}

int main(int argc, char **argv) {
    bench_config_t cfg;
    parse_args(argc, argv, &cfg);
    maybe_pin_to_core(&cfg);
    BN_CTX *ctx = BN_CTX_secure_new(); CHECK(ctx, "BN_CTX_new");

    struct { int nid; const char *name; const char *tag; } curves[] = {
        { NID_X9_62_prime192v1, "prime192v1 (NIST P-192)", "P192" },
        { NID_secp224r1,        "secp224r1 (NIST P-224)",  "P224" },
        { NID_X9_62_prime256v1, "prime256v1 (NIST P-256)", "P256" },
        { NID_secp256k1,        "secp256k1 (Bitcoin)",     "secp256k1" },
        { NID_secp384r1,        "secp384r1 (NIST P-384)",  "P384" },
        { NID_secp521r1,        "secp521r1 (NIST P-521)",  "P521" },
        { NID_brainpoolP256r1,  "brainpoolP256r1",         "brainpoolP256r1" },
        { NID_brainpoolP384r1,  "brainpoolP384r1",         "brainpoolP384r1" },
    };
    int ncurves = (int)(sizeof(curves) / sizeof(curves[0]));

    if (!cfg.skip_tests) {
        printf("============================================================\nSelf-tests\n============================================================\n");
        test_h2c_vectors(ctx);
        for (int i = 0; i < ncurves; ++i) {
            pp_t pp; pp_init(&pp, curves[i].nid, curves[i].name, curves[i].tag, ctx);
            printf("Curve %s:\n", pp.name);
            test_scheme(&pp, cfg.test_sessions, ctx);
            pp_free(&pp);
        }
        printf("Self-tests: %s (%d failure%s)\n\n", tests_failed ? "FAILED" : "all passed", tests_failed, tests_failed == 1 ? "" : "s");
        if (tests_failed) { BN_CTX_free(ctx); return EXIT_FAILURE; }
        if (cfg.test_only) { BN_CTX_free(ctx); return EXIT_SUCCESS; }
    }

    if (cfg.csv_path) {
        cfg.csv = fopen(cfg.csv_path, "w"); CHECK(cfg.csv, "open CSV");
        fprintf(cfg.csv, "mode,curve,iterations,warmup,repetitions,operation,mean_us,median_us,stddev_us,throughput_ops_s,signature_bytes\n");
    }
    print_environment(&cfg);
    for (int i = 0; i < ncurves; ++i) {
        pp_t pp; pp_init(&pp, curves[i].nid, curves[i].name, curves[i].tag, ctx);
        printf("=== Curve: %s (NID=%d) ===\n", pp.name, pp.nid);
        benchmark_curve(&pp, &cfg, ctx);
        pp_free(&pp);
    }
    if (cfg.csv) fclose(cfg.csv);
    BN_CTX_free(ctx);
    return 0;
}
