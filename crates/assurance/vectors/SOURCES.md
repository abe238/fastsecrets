# Vector sources

Every file here is the upstream file byte for byte, fetched on 2026-12-07 from a fixed
commit. None was trimmed: the two ACVP files also hold ML-KEM-512 and ML-KEM-1024 groups,
which the test counts as skipped with that reason. `tests/known_answers.rs` checks each
SHA-256 below before it reads the file. The Git blob hash of each download matched the one
GitHub lists for that path at that commit.

| File here | Upstream URL | Commit | Bytes | SHA-256 |
|---|---|---|---|---|
| `acvp/ML-KEM-keyGen-FIPS203/internalProjection.json` | https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | 558841 | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json` | https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | 1466549 | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `wycheproof/mlkem_768_keygen_seed_test.json` | https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/mlkem_768_keygen_seed_test.json | `c0cfeee0654850a5f407628a00381e6e685227cd` | 750288 | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `wycheproof/mlkem_768_test.json` | https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/mlkem_768_test.json | `c0cfeee0654850a5f407628a00381e6e685227cd` | 935838 | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |
| `wycheproof/mlkem_768_encaps_test.json` | https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/mlkem_768_encaps_test.json | `c0cfeee0654850a5f407628a00381e6e685227cd` | 987465 | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `wycheproof/mlkem_768_semi_expanded_decaps_test.json` | https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/mlkem_768_semi_expanded_decaps_test.json | `c0cfeee0654850a5f407628a00381e6e685227cd` | 88008 | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` |

Raw download form: `https://raw.githubusercontent.com/<owner>/<repo>/<commit>/<path>`.

## Why `internalProjection.json`

ACVP splits each vector set into `prompt.json` (inputs), `expectedResults.json` (outputs)
and `internalProjection.json` (both, in one file). The test uses the last so each case reads
from one place. For the decapsulation group, `expectedResults.json` at the same commit was
read once to confirm that `k` is the required output for every case, the modified
ciphertexts included (there it is the implicit-rejection key). That file is not committed.

## What runs from each file (ML-KEM-768 only)

| File | Cases run | Skipped (reason) |
|---|---|---|
| ACVP keyGen | 25 | 50 (ML-KEM-512 and ML-KEM-1024, not used by age) |
| ACVP encapDecap | 55: 25 encapsulation, 10 decapsulation, 10 decapsulation key check, 10 encapsulation key check | 110 (same reason) |
| Wycheproof keygen_seed | 100 | 0 |
| Wycheproof test (seed, decapsulate) | 201 | 0 |
| Wycheproof encaps | 265 | 0 |
| Wycheproof semi_expanded_decaps | 9 | 0 |
