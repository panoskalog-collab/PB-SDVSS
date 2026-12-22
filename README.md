# PB-SDVSS

OpenSSL and RELIC implementations, self-tests and Raspberry Pi 4 benchmarks of PB-SDVSS, a pairing-free
partially blind strong designated-verifier signature scheme (Abe–Okamoto-based), with RELIC
implementations of three pairing-based schemes for comparison.

> **Revised version (December 2026).** The three `PBSDVSS*` folders contain the revised scheme and new
> measurements. They replace the July 2026 version, which remains in the Git history. Signatures and
> timings of the two versions are not comparable (for example, 162-byte instead of 130-byte signatures
> on P-256).

## Contents

| Folder | Content |
|---|---|
| `PBSDVSS/` | OpenSSL version: scheme (`pbsdvss_ao_core.h`), self-tests and single-core benchmark on 8 curves (`pbsdvss_ao.c`), RFC 9380 test vectors (`h2c_vectors.h`) |
| `PBSDVSSMulticore/` | OpenMP benchmark (`pbsdvss_ao_multicore.c`); uses `PBSDVSS/pbsdvss_ao_core.h` |
| `PBSDVSSRelic/` | RELIC version in G1 of BN-P256, no pairings (`pbsdvss_ao_relic.c`) |
| `CAO/`, `SHARMA/`, `ZHANG/` | Pairing-based comparison schemes over RELIC |

Each folder also holds its Raspberry Pi results (`.csv`) and program output (`.txt`).

## Build and run

Requires OpenSSL >= 3.0 (`libssl-dev`). The RELIC programs also need GMP (`libgmp-dev`) and RELIC built
as a shared library with `FP_PRIME=256` (the default), which selects BN-P256 in `pc_param_set_any()`.
Run from the top folder:

```
make                                           # OpenSSL single-core + multicore
make test                                      # OpenSSL self-tests
make RELIC=/path/to/relic_install relic test-relic
make RELIC=/path/to/relic_install baselines    # CAO, SHARMA, ZHANG
make bench                                     # benchmark runs (overwrite the result files)
make bench-multicore
make RELIC=/path/to/relic_install bench-relic
make asan                                      # self-tests and a short benchmark under ASan/UBSan
```

Single-core options: `--iterations N --warmup W --repetitions R --pin-core C --csv FILE
--test-only --skip-tests --test-sessions T`. Multicore: `--threads T --curve TAG|all
--pin-cores 0-3` in addition.

### What is timed

* Single-core (OpenSSL and RELIC): F(info), signer (both moves), user (both
  moves), issuing total, Verify with cached z, Verify including F(info), Simul.
  The signer and user times are measured separately inside each session.
* Multicore: F(info), complete issuing sessions, and Verify on dataset A
  (valid), B (hard-invalid: K corrupted, so the hash check passes and the full
  elliptic-curve equation is evaluated) and C (50/50), plus Verify+F on A.
  us/op = wall-clock / operations (inverse throughput), as in the original.

## Scheme

```
Signer:   sk_S = x, pk_S = y = g^x          Verifier: sk_V = s, pk_V = k = g^s
Issuing, z = F(info):
  S: u,w,d <-$ Z_q; a = g^u, b = g^w z^d                       -> (a, b)
  U: t1..t4 <-$ Z_q; alpha = a g^t1 y^t2, beta = b g^t3 z^t4
     e = H(alpha, beta, z, m) - t2 - t4                        -> e
  S: c = e - d; r = u - c x; R = k^r
     proof that log_g(a y^-c) = log_k R (Chaum-Pedersen, Fiat-Shamir):
     v <-$ Z_q; e_D = H_D(k, g^r, R, g^v, k^v); s_D = v - e_D r -> (R, c, w, d, e_D, s_D)
  U: check c + d = e and b = g^w z^d;
     A = a y^-c; check e_D = H_D(k, A, R, g^s_D A^e_D, k^s_D R^e_D)
     sigma = (alpha, K = R k^t1, omega = c + t2, tau = w + t3, delta = d + t4)
Verify: beta = g^tau z^delta; omega + delta = H(alpha, beta, z, m) and alpha^s = K (y^s)^omega
Simul:  alpha <-$ G; tau, delta <-$ Z_q; omega = H(alpha, g^tau z^delta, z, m) - delta;
        K = (alpha y^-omega)^s
```

The user checks once that `y` and `k` are valid points other than the
identity, and checks that every received point lies on the curve.

The proof `(e_D, s_D)` lets the user detect an incorrect `R` during issuing.
Without it, a signer could make one chosen session's signature fail at the
verifier and, if it learns the verifier's decision, link that session to that
signature (selective failure). It costs the signer 3 and the user 5 extra
scalar multiplications and adds two scalars to the signer's response.

The signature is `alpha || K || omega || tau || delta` with compressed points:
162 bytes on P-256 (122 on P-192, 242 on P-384, 332 on P-521). The proof is not
part of the signature. Issuing traffic on P-256: (a, b) 66 B, e 32 B,
(R, c, w, d, e_D, s_D) 193 B, 291 B in total.

### Session policy (sequential issuance per info)

Concurrent sessions for the same `info` enable ROS-type one-more forgeries
(polynomial time beyond log2 q concurrent sessions; see Remark "Number of
sessions per information string and ROS attacks" in the paper).
`pbsdvss_ao_core.h` provides a signer-side policy (`policy_init`,
`policy_open`, `policy_close`) that allows at most `max_open` open sessions per
`info` (1 = sequential) and, optionally, at most `max_total` completed sessions
per `info`. The signer calls `policy_open` before `signer_commit` and
`policy_close` when the session ends. The table is not thread-safe; the signer
(e.g., the leader's TPD) serializes access. The benchmarks do not use the
policy, since its cost is negligible and the multicore benchmark deliberately
runs independent sessions in parallel.

## Hash functions

* **F (hash-to-curve)** follows RFC 9380 (`expand_message_xmd`, `hash_to_field`,
  simplified SWU, random-oracle encoding `hash_to_curve`).
  * P-256, P-384, P-521 and secp256k1 use the RFC suites
    `P256_XMD:SHA-256_SSWU_RO_`, `P384_XMD:SHA-384_SSWU_RO_`,
    `P521_XMD:SHA-512_SSWU_RO_` and `secp256k1_XMD:SHA-256_SSWU_RO_`
    (with the 3-isogeny of Appendix E.1). The self-tests check all 20 test
    vectors of RFC 9380 Appendix J for these suites (`h2c_vectors.h`, extracted
    from the RFC text).
  * P-192, P-224 and the Brainpool curves have no RFC suite. They use the same
    construction with Z computed by the procedure of RFC 9380 Appendix H.2; the
    self-tests check that this procedure reproduces the RFC values of Z for the
    four curves above (−10, −12, −4, −11).
  * The scheme uses the domain-separation tag
    `PBSDVSS-AO-V01-F-with-<curve>_XMD:<hash>_SSWU_RO_`.
  * Since `info` is public, F does not need to run in constant time. `z = F(info)`
    can be cached per `info` (e.g., per epoch); the benchmark reports both cases.
* **H_D** (challenge of the proof) is `hash_to_field` over Z_q on
  `enc(k) || enc(A) || enc(R) || enc(T1) || enc(T2)` with DST
  `PBSDVSS-AO-V01-D-with-<curve>_XMD:<hash>`.
* **H** is `hash_to_field` over Z_q (L = ceil((log2 q + k)/8) bytes, so the
  output is statistically close to uniform also for P-384/P-521) on
  `enc(alpha) || enc(beta) || enc(z) || m`, with compressed points and DST
  `PBSDVSS-AO-V01-H-with-<curve>_XMD:<hash>`.

## Self-tests

For every curve, `--test-sessions` (default 50) random sessions check that:
honest issuing completes and verifies; encoding round-trips; Simul outputs
verify; signatures are rejected for another message, another `info`, another
designated verifier, and when any of the five components is modified; a user
rejects an inconsistent signer response, an incorrect `R` (also with a valid
proof for another exponent) and a modified proof; the user rejects the identity
as a key; the session policy refuses a second concurrent session for the same
`info` and enforces the cap; and the **info-substitution attack**
(signer runs the session for `info_A`, user blinds with `F(info_B)`) fails both
at the user's check and, if the user skips the checks, at verification.

## Side-channel notes

* Every multiplication with a secret scalar (`u, w, d, r, v, x, s, t1..t4, rho`)
  is a single-point `EC_POINT_mul`, for which OpenSSL uses its constant-time
  ladder / fixed-base code. The double multiplication `g^n Q^m` (variable time)
  is used only with public scalars: the user's check `b = g^w z^d`, the user's
  proof check (`c`, `e_D`, `s_D` are public to the user) and the verifier's
  `beta = g^tau z^delta`.
* In particular the signer computes `b = g^w · z^d` with two constant-time
  multiplications, so `d` does not leak before the response, and
  `R = k^r` with `r = u - c x` is constant time (leaking `r` would leak `x`).
* Secret scalars use `BN_FLG_CONSTTIME`; one-time signer and user state is
  cleared after use.

## RELIC version

* Same algorithms, messages and checks; G1 of the active pairing parameters
  (BN-P256), no pairings.
* F uses RELIC's `ep_map_dst` (RFC 9380 hash_to_curve with the map configured
  in RELIC, SSWU by default) with DST `PBSDVSS-AO-V01-F-with-RELIC-G1_XMD:SHA-256_RO_`;
  RELIC 0.7.0 has no `ep_map_dst`, so there F is `ep_map` applied to
  `len(DST_F) || DST_F || info`. The program detects this when it is compiled and
  prints the variant it uses. The published results use RELIC 0.7.0;
  H uses RELIC's `md_xmd` (expand_message_xmd, SHA-256, 48 bytes) mod q.
* Scalar multiplications use `g1_mul`, `g1_mul_gen` and `g1_mul_sim_gen` (as in
  the original RELIC benchmark and the pairing-based baselines), so the
  comparison is like for like. These are not the constant-time variants
  (`g1_mul_sec`); the RELIC version is meant for benchmarking.
* Same proof `(e_D, s_D)` (H_D with `md_xmd`, DST
  `PBSDVSS-AO-V01-D-with-RELIC-G1_XMD:SHA-256`) and point checks as the OpenSSL
  version.
* Self-tests: deterministic F, honest issuing/verification, Simul, rejection of
  modified message/info/verifier/components, info substitution, inconsistent
  signer response, incorrect `R`, modified proof, identity as a key.

## Raspberry Pi 4 results

Raspberry Pi 4 Model B Rev 1.4, OpenSSL 3.5.6, RELIC 0.7.0, GCC 14.2.0, `ondemand` CPU governor,
200-byte messages, 32-byte `info`. Means over 10 repeated runs:

| | Issuing | Verify (cached `z`) |
|---|---|---|
| OpenSSL, P-256, one core | 2.893 ms | 0.722 ms |
| OpenSSL, P-256, four cores | 1356 ops/s | 5473 ops/s |
| RELIC, BN-P256, one core | 9.526 ms | 2.259 ms |

The multicore P-384 rows in `pbsdvss_ao_multicore_all_curves_raspberry.csv` come from a separate
re-run (`pbsdvss_ao_multicore_p384_rerun_raspberry.csv`); the `.txt` output shows the earlier P-384 run.

## License

MIT, see `LICENSE`.
