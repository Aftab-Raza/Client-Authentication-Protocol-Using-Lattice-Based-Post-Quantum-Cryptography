# Recorded validation

Package assembled: 2026-09-24T13:59:13.357647+00:00

- Python 3.14.3 on Windows 11.
- Official LightSaber reference commit: `f7f39e4db2f3e22a21e1dd635e0601caae2b4510`.
- 36 tests passed in 21.070 seconds, including 100 official decapsulation vectors.
- 11/11 supervisor-demo checks passed using actual loopback TCP.
- The separate-process test created a server database, registered a card, launched the server, authenticated a client, rejected a wrong password, disabled the account and rejected another login.
- The only modification to vendored upstream sources is LightSaber parameter selection in `SABER_params.h`.
- The C wrapper uses OS randomness; the upstream deterministic test RNG is not linked.

See [test output](test-results.txt), [demo evidence](verified-demo.json), and [build metadata](../native/build-info.json).

This is executed evidence for the included scenarios, not a general cryptographic security proof or an FPGA performance measurement. The official known-answer fixture contains public test keys, not live credentials. No runtime account database or card is included in the ZIP.
