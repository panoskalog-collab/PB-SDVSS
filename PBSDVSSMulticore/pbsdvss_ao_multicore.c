// pbsdvss_ao_multicore.c
// PB-SDVSS (Abe--Okamoto-based) OpenSSL EC multi-core benchmark (OpenMP).
// Port of PBSDVSSMulticore/main.c of the original repository to the revised
// scheme; the algorithms are those of pbsdvss_ao_core.h.
//
// Build:
//   gcc -O3 -Wall -Wextra -fopenmp -D COMPILE_FLAGS='"-O3 -Wall -Wextra -fopenmp"' pbsdvss_ao_multicore.c -o pbsdvss_ao_multicore -lcrypto -lm
// Run:
//   ./pbsdvss_ao_multicore --iterations 5000 --warmup 500 --repetitions 10 --threads 4 --curve all --pin-cores 0-3 --csv pbsdvss_ao_multicore_results.csv
//
// Timed operations (each over a pre-generated dataset, wall-clock, all threads):
//   * F(info)            hash-to-curve
//   * Issue              complete issuing session (signer + user), cached z
//   * Verify A/B/C       designated verification with cached z on
//       A: valid signatures,
//       B: hard-invalid signatures (K replaced by K*g: the hash check passes,
//          so the full elliptic-curve verification equation is evaluated),
//       C: 50/50 mix of A and B
//   * Verify+F (A)       verification including F(info)
// us/op = elapsed wall-clock time / number of operations (i.e., 1 / throughput).

#define _GNU_SOURCE

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/utsname.h>

#ifdef __linux__
#include <sched.h>
#endif

#ifdef _OPENMP
#include <omp.h>
#endif

#include "pbsdvss_ao_core.h"

#ifndef COMPILE_FLAGS
#define COMPILE_FLAGS "unknown"
#endif

#define DEFAULT_ITERATIONS  10000
#define DEFAULT_WARMUP      1000
#define DEFAULT_REPETITIONS 10
#define MSG_LEN  200
#define INFO_LEN 32

typedef struct {
    size_t iterations, warmup;
    int repetitions, threads;
    const char *curve_tag, *csv_path, *pin_cores;
} bench_config_t;

static double now_seconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { perror("clock_gettime"); exit(EXIT_FAILURE); }
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int cmp_double(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
static double mean_double(const double *x, int n) { double s = 0; for (int i = 0; i < n; ++i) s += x[i]; return s / n; }
static double median_double(const double *x, int n) {
    double *t = malloc((size_t)n * sizeof(double)); CHECK(t, "malloc");
    memcpy(t, x, (size_t)n * sizeof(double)); qsort(t, (size_t)n, sizeof(double), cmp_double);
    double m = (n % 2) ? t[n / 2] : 0.5 * (t[n / 2 - 1] + t[n / 2]);
    free(t); return m;
}
static double stddev_double(const double *x, int n) {
    if (n < 2) return 0.0;
    double m = mean_double(x, n), s = 0;
    for (int i = 0; i < n; ++i) s += (x[i] - m) * (x[i] - m);
    return sqrt(s / (n - 1));
}

static long parse_long_strict(const char *s, const char *name, long min_value) {
    char *end = NULL; errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || !s[0] || *end != '\0' || v < min_value || v > INT_MAX) { fprintf(stderr, "Invalid %s: %s\n", name, s); exit(EXIT_FAILURE); }
    return v;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --iterations N       Dataset size / timed operations per run. Default: %d\n"
            "  --warmup W           Untimed warm-up operations per benchmark. Default: %d\n"
            "  --repetitions R      Repeated timed runs. Default: %d\n"
            "  --threads T          OpenMP worker threads. Default: OpenMP max or 1\n"
            "  --curve TAG          p192|p224|p256|k256|p384|p521|bp256|bp384|all. Default: p256\n"
            "  --pin-cores LIST     CPU affinity, e.g., 0-3 or 0,1,2,3\n"
            "  --csv FILE           Write CSV results\n",
            prog, DEFAULT_ITERATIONS, DEFAULT_WARMUP, DEFAULT_REPETITIONS);
}

static bench_config_t parse_args(int argc, char **argv) {
    bench_config_t cfg;
#ifdef _OPENMP
    cfg.threads = omp_get_max_threads();
#else
    cfg.threads = 1;
#endif
    cfg.iterations = DEFAULT_ITERATIONS; cfg.warmup = DEFAULT_WARMUP; cfg.repetitions = DEFAULT_REPETITIONS;
    cfg.curve_tag = "p256"; cfg.csv_path = NULL; cfg.pin_cores = NULL;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--iterations") && i + 1 < argc) cfg.iterations = (size_t)parse_long_strict(argv[++i], "iterations", 1);
        else if (!strcmp(argv[i], "--warmup") && i + 1 < argc) cfg.warmup = (size_t)parse_long_strict(argv[++i], "warmup", 0);
        else if (!strcmp(argv[i], "--repetitions") && i + 1 < argc) cfg.repetitions = (int)parse_long_strict(argv[++i], "repetitions", 1);
        else if (!strcmp(argv[i], "--threads") && i + 1 < argc) cfg.threads = (int)parse_long_strict(argv[++i], "threads", 1);
        else if (!strcmp(argv[i], "--curve") && i + 1 < argc) cfg.curve_tag = argv[++i];
        else if (!strcmp(argv[i], "--pin-cores") && i + 1 < argc) cfg.pin_cores = argv[++i];
        else if (!strcmp(argv[i], "--csv") && i + 1 < argc) cfg.csv_path = argv[++i];
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { usage(argv[0]); exit(EXIT_SUCCESS); }
        else { fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]); usage(argv[0]); exit(EXIT_FAILURE); }
    }
#ifndef _OPENMP
    if (cfg.threads != 1) { fprintf(stderr, "Warning: compiled without OpenMP; forcing --threads 1.\n"); cfg.threads = 1; }
#endif
    return cfg;
}

#ifdef __linux__
static void apply_affinity_if_requested(const char *spec) {
    if (!spec) return;
    cpu_set_t set; CPU_ZERO(&set);
    char *copy = strdup(spec); CHECK(copy, "strdup");
    for (char *tok = strtok(copy, ","); tok; tok = strtok(NULL, ",")) {
        char *dash = strchr(tok, '-');
        long a, b;
        if (dash) { *dash = '\0'; a = parse_long_strict(tok, "pin-cores", 0); b = parse_long_strict(dash + 1, "pin-cores", 0); }
        else a = b = parse_long_strict(tok, "pin-cores", 0);
        for (long c = a; c <= b; ++c) CPU_SET((int)c, &set);
    }
    free(copy);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) fprintf(stderr, "Warning: sched_setaffinity failed: %s\n", strerror(errno));
}
#else
static void apply_affinity_if_requested(const char *spec) { if (spec) fprintf(stderr, "Warning: affinity only on Linux.\n"); }
#endif

static void set_thread_count(int threads) {
#ifdef _OPENMP
    omp_set_dynamic(0);
    omp_set_num_threads(threads);
#else
    (void)threads;
#endif
}

static int actual_threads_used(int requested) {
    set_thread_count(requested);
    int actual = 1;
#ifdef _OPENMP
#pragma omp parallel
    {
#pragma omp master
        actual = omp_get_num_threads();
    }
#endif
    return actual;
}

static void print_file_first_line(const char *label, const char *path) {
    FILE *fp = fopen(path, "r"); if (!fp) return;
    char line[512];
    if (fgets(line, sizeof(line), fp)) { line[strcspn(line, "\r\n")] = '\0'; if (line[0]) printf("%s: %s\n", label, line); }
    fclose(fp);
}

static void print_metadata(const bench_config_t *cfg) {
    printf("PB-SDVSS (Abe--Okamoto-based) OpenSSL multi-core benchmark metadata\n");
    printf("============================================================\n");
#ifdef _OPENMP
    printf("Benchmark mode: OpenMP multi-threaded process, _OPENMP=%d\n", _OPENMP);
#else
    printf("OpenMP: not enabled; running single-threaded\n");
#endif
    printf("Requested threads: %d, actual observed: %d\n", cfg->threads, actual_threads_used(cfg->threads));
    printf("Requested CPU affinity: %s\n", cfg->pin_cores ? cfg->pin_cores : "not set");
    printf("Timing method: clock_gettime(CLOCK_MONOTONIC), wall-clock; us/op = elapsed / operations\n");
    printf("Message length: %d bytes, info length: %d bytes\n", MSG_LEN, INFO_LEN);
    printf("Iterations per run: %zu, warm-up: %zu, repetitions: %d\n", cfg->iterations, cfg->warmup, cfg->repetitions);
    printf("Issue: complete signer+user session with cached z = F(info)\n");
    printf("Verify datasets: A valid; B hard-invalid (K corrupted, full EC check); C mixed 50/50\n");
    printf("Compiler flags recorded: %s\n", COMPILE_FLAGS);
    printf("OpenSSL: %s\n", OpenSSL_version(OPENSSL_VERSION));
#ifdef __GNUC__
    printf("Compiler: GCC-compatible %d.%d.%d\n", __GNUC__, __GNUC_MINOR__, __GNUC_PATCHLEVEL__);
#endif
    long cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (cores > 0) printf("CPU online cores: %ld\n", cores);
    struct utsname uts;
    if (uname(&uts) == 0) printf("System: %s %s %s %s\n", uts.sysname, uts.release, uts.machine, uts.nodename);
    print_file_first_line("Raspberry/Pi model", "/proc/device-tree/model");
    for (long i = 0; i < cores && i < 8; ++i) {
        char path[256], label[64];
        snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%ld/cpufreq/scaling_governor", i);
        snprintf(label, sizeof(label), "CPU governor cpu%ld", i);
        print_file_first_line(label, path);
    }
    printf("============================================================\n\n");
}

// ---------------------------------------------------------------------
// Datasets
// ---------------------------------------------------------------------

typedef struct {
    unsigned char msg[MSG_LEN];
    unsigned char info[INFO_LEN];
    EC_POINT *z;            // cached F(info)
    signature_t sig;
    int expected_valid;
} bench_item_t;

static bench_item_t *dataset_alloc(const pp_t *pp, size_t n) {
    bench_item_t *it = calloc(n, sizeof(*it)); CHECK(it, "calloc dataset");
    for (size_t i = 0; i < n; ++i) { it[i].z = pt_new(pp); sig_init(pp, &it[i].sig); }
    return it;
}

static void dataset_free(bench_item_t *it, size_t n) {
    if (!it) return;
    for (size_t i = 0; i < n; ++i) { EC_POINT_free(it[i].z); sig_free(&it[i].sig); }
    free(it);
}

static void sig_copy(const pp_t *pp, signature_t *d, const signature_t *s) {
    CHECK(EC_POINT_copy(d->alpha, s->alpha) && EC_POINT_copy(d->K, s->K), "copy points");
    CHECK(BN_copy(d->omega, s->omega) && BN_copy(d->tau, s->tau) && BN_copy(d->delta, s->delta), "copy scalars");
    (void)pp;
}

static void item_copy(const pp_t *pp, bench_item_t *d, const bench_item_t *s) {
    memcpy(d->msg, s->msg, MSG_LEN); memcpy(d->info, s->info, INFO_LEN);
    CHECK(EC_POINT_copy(d->z, s->z), "copy z");
    sig_copy(pp, &d->sig, &s->sig);
}

static void build_datasets(const pp_t *pp, size_t n, const signer_key_t *sk, const verifier_key_t *vk,
                           bench_item_t *A, bench_item_t *B, bench_item_t *C, BN_CTX *ctx) {
    printf("  Building datasets A/B/C outside timed region...\n");
    for (size_t i = 0; i < n; ++i) {
        CHECK(RAND_bytes(A[i].msg, MSG_LEN) == 1 && RAND_bytes(A[i].info, INFO_LEN) == 1, "RAND_bytes");
        hash_F(pp, A[i].info, INFO_LEN, A[i].z, ctx);
        CHECK(issue(pp, sk, vk->k, A[i].z, A[i].msg, MSG_LEN, &A[i].sig, ctx), "dataset issue");
        CHECK(pb_verify(pp, vk, A[i].z, A[i].msg, MSG_LEN, &A[i].sig, ctx), "dataset verify valid");
        A[i].expected_valid = 1;

        item_copy(pp, &B[i], &A[i]);
        CHECK(EC_POINT_add(pp->group, B[i].sig.K, B[i].sig.K, pp->g, ctx), "corrupt K");
        B[i].expected_valid = 0;
        CHECK(!pb_verify(pp, vk, B[i].z, B[i].msg, MSG_LEN, &B[i].sig, ctx), "invalid signature unexpectedly verified");

        item_copy(pp, &C[i], (i % 2 == 0) ? &A[i] : &B[i]);
        C[i].expected_valid = (i % 2 == 0);
    }
    printf("    A: %zu valid signatures\n", n);
    printf("    B: %zu hard-invalid signatures (K corrupted)\n", n);
    printf("    C: %zu mixed signatures, 50%% valid / 50%% hard-invalid\n", n);
}

// ---------------------------------------------------------------------
// Timed parallel runs
// ---------------------------------------------------------------------

typedef struct { double elapsed; long failures, accepted, rejected, mismatches; } run_result_t;
enum { RUN_F, RUN_ISSUE, RUN_VERIFY, RUN_VERIFY_F };

// Runs `count` operations of the given kind over the dataset (index i % n).
static run_result_t parallel_run(int kind, size_t count, size_t n, int threads, const pp_t *pp,
                                 const signer_key_t *sk, const verifier_key_t *vk, const bench_item_t *items) {
    set_thread_count(threads);
    long failures = 0, accepted = 0, rejected = 0, mismatches = 0;
    double t0 = now_seconds();
#ifdef _OPENMP
#pragma omp parallel reduction(+:failures,accepted,rejected,mismatches)
#endif
    {
        BN_CTX *lctx = BN_CTX_secure_new(); CHECK(lctx, "thread BN_CTX");
        EC_POINT *zl = pt_new(pp);
        signature_t sl; sig_init(pp, &sl);
#ifdef _OPENMP
#pragma omp for schedule(static)
#endif
        for (size_t c = 0; c < count; ++c) {
            const bench_item_t *it = &items[c % n];
            int ok;
            switch (kind) {
                case RUN_F:
                    hash_F(pp, it->info, INFO_LEN, zl, lctx);
                    break;
                case RUN_ISSUE:
                    if (!issue(pp, sk, vk->k, it->z, it->msg, MSG_LEN, &sl, lctx)) failures += 1;
                    break;
                case RUN_VERIFY:
                case RUN_VERIFY_F:
                    if (kind == RUN_VERIFY_F) hash_F(pp, it->info, INFO_LEN, zl, lctx);
                    ok = pb_verify(pp, vk, kind == RUN_VERIFY_F ? zl : it->z, it->msg, MSG_LEN, &it->sig, lctx);
                    if (ok) accepted += 1; else rejected += 1;
                    if (ok != it->expected_valid) mismatches += 1;
                    break;
            }
        }
        sig_free(&sl); EC_POINT_free(zl); BN_CTX_free(lctx);
    }
    run_result_t r;
    r.elapsed = now_seconds() - t0;
    if (r.elapsed <= 0.0) r.elapsed = 1e-9;
    r.failures = failures; r.accepted = accepted; r.rejected = rejected; r.mismatches = mismatches;
    return r;
}

typedef struct {
    const char *operation, *dataset;
    double mean_us, median_us, stddev_us, throughput;
    long failures, accepted, rejected, mismatches;
} summary_t;

static summary_t summarize(const char *op, const char *ds, const run_result_t *runs, int reps, size_t n) {
    double *us = malloc((size_t)reps * sizeof(double)); CHECK(us, "malloc");
    for (int r = 0; r < reps; ++r) us[r] = runs[r].elapsed * 1e6 / (double)n;
    summary_t s;
    s.operation = op; s.dataset = ds;
    s.mean_us = mean_double(us, reps); s.median_us = median_double(us, reps); s.stddev_us = stddev_double(us, reps);
    s.throughput = 1e6 / s.mean_us;
    s.failures = runs[reps - 1].failures; s.accepted = runs[reps - 1].accepted;
    s.rejected = runs[reps - 1].rejected; s.mismatches = runs[reps - 1].mismatches;
    free(us);
    return s;
}

static void print_summary(const summary_t *s, int threads, size_t n, int reps) {
    printf("  %s%s%s, multi-threaded:\n", s->operation, s->dataset[0] ? " dataset " : "", s->dataset);
    printf("    threads: %d, operations: %zu per run\n", threads, n);
    printf("    mean:       %.3f us/op\n", s->mean_us);
    printf("    median:     %.3f us/op\n", s->median_us);
    printf("    std. dev.:  %.3f us/op over %d repeated runs\n", s->stddev_us, reps);
    printf("    throughput: %.2f ops/sec, based on mean\n", s->throughput);
    if (!strncmp(s->operation, "PB-SDVSS.Verify", 15))
        printf("    accepted: %ld, rejected: %ld, mismatches: %ld\n\n", s->accepted, s->rejected, s->mismatches);
    else if (!strcmp(s->operation, "PB-SDVSS.Issue"))
        printf("    failures: %ld\n\n", s->failures);
    else printf("\n");
}

static void csv_write_summary(FILE *csv, const char *tag, const char *name, const bench_config_t *cfg, const summary_t *s, size_t sigbytes) {
    if (!csv) return;
    fprintf(csv, "PB-SDVSS-AO-OpenSSL-OpenMP,%s,%s,%d,%zu,%zu,%d,%s,%s,%.6f,%.6f,%.6f,%.6f,%ld,%ld,%ld,%ld,%zu\n",
            tag, name, cfg->threads, cfg->iterations, cfg->warmup, cfg->repetitions, s->operation, s->dataset,
            s->mean_us, s->median_us, s->stddev_us, s->throughput, s->failures, s->accepted, s->rejected, s->mismatches, sigbytes);
}

typedef struct { const char *tag, *name; int nid; const char *dst_tag; } curve_def_t;
static const curve_def_t CURVES[] = {
    {"p192",  "prime192v1 (NIST P-192)", NID_X9_62_prime192v1, "P192"},
    {"p224",  "secp224r1 (NIST P-224)",  NID_secp224r1,        "P224"},
    {"p256",  "prime256v1 (NIST P-256)", NID_X9_62_prime256v1, "P256"},
    {"k256",  "secp256k1 (Bitcoin)",     NID_secp256k1,        "secp256k1"},
    {"p384",  "secp384r1 (NIST P-384)",  NID_secp384r1,        "P384"},
    {"p521",  "secp521r1 (NIST P-521)",  NID_secp521r1,        "P521"},
    {"bp256", "brainpoolP256r1",         NID_brainpoolP256r1,  "brainpoolP256r1"},
    {"bp384", "brainpoolP384r1",         NID_brainpoolP384r1,  "brainpoolP384r1"},
};
#define NCURVES (sizeof(CURVES) / sizeof(CURVES[0]))

static void benchmark_curve(const curve_def_t *cv, const bench_config_t *cfg, FILE *csv) {
    printf("============================================================\n");
    printf("Curve: %s [%s], NID=%d\n", cv->name, cv->tag, cv->nid);
    printf("Requested OpenMP threads: %d; actual observed: %d\n", cfg->threads, actual_threads_used(cfg->threads));
    printf("Dataset size / timed operations: %zu\n", cfg->iterations);
    printf("============================================================\n");

    BN_CTX *ctx = BN_CTX_secure_new(); CHECK(ctx, "BN_CTX");
    pp_t pp; pp_init(&pp, cv->nid, cv->name, cv->dst_tag, ctx);
    signer_key_t sk; signer_keygen(&pp, &sk, ctx);
    verifier_key_t vk; verifier_keygen(&pp, sk.y, &vk, ctx);
    size_t n = cfg->iterations;

    bench_item_t *A = dataset_alloc(&pp, n), *B = dataset_alloc(&pp, n), *C = dataset_alloc(&pp, n);
    build_datasets(&pp, n, &sk, &vk, A, B, C, ctx);
    printf("  Signature: %zu bytes (compressed points); hash-to-curve DST \"%s\"\n\n", sig_len(&pp), pp.dst_F);

    run_result_t *runs = malloc((size_t)cfg->repetitions * sizeof(run_result_t)); CHECK(runs, "malloc");
    struct { int kind; const char *op; const char *ds; const bench_item_t *items; } plan[] = {
        { RUN_F,        "F(info)",           "",        A },
        { RUN_ISSUE,    "PB-SDVSS.Issue",    "",        A },
        { RUN_VERIFY,   "PB-SDVSS.Verify",   "A-valid", A },
        { RUN_VERIFY,   "PB-SDVSS.Verify",   "B-invalid", B },
        { RUN_VERIFY,   "PB-SDVSS.Verify",   "C-mixed", C },
        { RUN_VERIFY_F, "PB-SDVSS.Verify+F", "A-valid", A },
    };
    for (size_t p = 0; p < sizeof(plan) / sizeof(plan[0]); ++p) {
        if (cfg->warmup) (void)parallel_run(plan[p].kind, cfg->warmup, n, cfg->threads, &pp, &sk, &vk, plan[p].items);
        for (int r = 0; r < cfg->repetitions; ++r)
            runs[r] = parallel_run(plan[p].kind, n, n, cfg->threads, &pp, &sk, &vk, plan[p].items);
        summary_t s = summarize(plan[p].op, plan[p].ds, runs, cfg->repetitions, n);
        print_summary(&s, cfg->threads, n, cfg->repetitions);
        csv_write_summary(csv, cv->tag, cv->name, cfg, &s, sig_len(&pp));
        CHECK(s.failures == 0 && s.mismatches == 0, "unexpected failures or verification mismatches");
    }
    if (csv) fflush(csv);

    free(runs);
    dataset_free(A, n); dataset_free(B, n); dataset_free(C, n);
    verifier_key_free(&vk); signer_key_free(&sk);
    pp_free(&pp);
    BN_CTX_free(ctx);
}

int main(int argc, char **argv) {
    bench_config_t cfg = parse_args(argc, argv);
    apply_affinity_if_requested(cfg.pin_cores);
    set_thread_count(cfg.threads);
    print_metadata(&cfg);

    FILE *csv = NULL;
    if (cfg.csv_path) {
        csv = fopen(cfg.csv_path, "w");
        if (!csv) { perror("fopen csv"); return EXIT_FAILURE; }
        fprintf(csv, "implementation,curve_tag,curve_name,threads,iterations,warmup,repetitions,operation,dataset,"
                     "mean_us_op,median_us_op,stddev_us_op,throughput_ops_s,failures,accepted,rejected,mismatches,signature_bytes\n");
    }
    int found = 0;
    for (size_t i = 0; i < NCURVES; ++i)
        if (!strcmp(cfg.curve_tag, "all") || !strcmp(cfg.curve_tag, CURVES[i].tag)) { benchmark_curve(&CURVES[i], &cfg, csv); found = 1; }
    if (!found) { usage(argv[0]); if (csv) fclose(csv); return EXIT_FAILURE; }
    if (csv) { fclose(csv); printf("CSV results written to: %s\n", cfg.csv_path); }
    return EXIT_SUCCESS;
}
