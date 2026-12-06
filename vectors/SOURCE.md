# Wycheproof ML-DSA verify vectors

Source: https://github.com/C2SP/wycheproof, commit `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29, "README: add wolfSSL to the downstream projects list, sorted"). Wycheproof is licensed Apache-2.0.

Downloaded files:

| File | URL | sha256 of the download | Tests in source | Tests kept |
| --- | --- | --- | --- | --- |
| `mldsa_44_verify_test.json` | https://raw.githubusercontent.com/C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/mldsa_44_verify_test.json | `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e` | 180 | 50 |
| `mldsa_65_verify_test.json` | https://raw.githubusercontent.com/C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/mldsa_65_verify_test.json | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` | 210 | 50 |
| `mldsa_87_verify_test.json` | https://raw.githubusercontent.com/C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/mldsa_87_verify_test.json | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` | 241 | 52 |

The files here are a subset made by `tools/wycheproof-subset.py`: the first 4 tests (by `tcId`) of every distinct set of `flags`, so every flag in a source file is still covered. Test records are unchanged; groups without a kept test are dropped and `numberOfTests` is updated.

Regenerate:

```sh
python -I tools/wycheproof-subset.py <dir with the downloaded files> vectors
```
