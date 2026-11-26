# SKEBA-CA: user–server authentication research prototype

This project implements your SKEBA-CA (SKEBA with **Client Authentication**) proposal from registration through mutual authentication and session-key establishment. It includes a demonstration, separate client/server commands, reproducible tests, and an evidence report.

**The key research idea:** public-key encapsulation establishes a secret with the server, but does not establish a registered client's identity. SKEBA-CA requires a client proof that depends on both the KEM secret `K` and a separately provisioned per-user secret `x_i`.

The implementation uses **real LightSaber**, compiled from the official Saber reference code. It does not substitute RSA, ECDH, random bytes, or a simulated KEM. Python's standard library supplies scrypt, SHA-256, HMAC, SQLite, and TCP; no pip packages are required.

## 1. Run the demo

Open PowerShell in this project directory:

```powershell
python skeba.py demo --step
```

Alternatively, double-click `run_demo.bat`. Press Enter between experiments. The four handshake messages run together without pauses so the server challenge does not expire while you explain the result.

For an uninterrupted run:

```powershell
python skeba.py demo --report evidence/latest-demo.json
```

The package includes a Windows executable built and tested on this machine. Python **3.10 or newer**, with OpenSSL-backed `hashlib.scrypt`, is required. Python 3.14.3 was used for the recorded validation.

If the native executable is missing, or you use another operating system, build it first with GCC/MinGW-w64 or Clang:

```powershell
python build_native.py
# Optional: choose the compiler explicitly.
python build_native.py --cc C:\mingw32\bin\gcc.exe
```

The Windows helper is a statically linked 32-bit MinGW executable and works with 64-bit Python because communication uses binary pipes, not a DLL. On Linux/macOS, the build script creates `native/lightsaber` using an installed C compiler; those platforms have not been executed in this delivery. A build failure stops the program; there is no fallback to fake cryptography.

The automated demo creates fresh temporary accounts and keys, runs actual loopback TCP exchanges, and removes its private temporary state when finished. The report retains only public messages, outcomes, and diagnostic key fingerprints. New runs produce different pseudonyms, nonces, ciphertexts and keys.

## 2. What you can tell your supervisor

> “My implementation keeps Saber key establishment and adds explicit proof of a registered client secret. First I show a legitimate client and server independently deriving the same session key. Then an attacker uses the public server key and a known pseudonym to create a valid encapsulation. The attacker knows its own KEM secret, but its authentication attempt fails because it does not know the registered secret x_i. I also demonstrate rejection of wrong passwords, altered messages, replayed transcripts and disabled accounts.”

Suggested presentation sequence:

| Experiment | What to explain | Expected result |
|---|---|---|
| Registration | Separate server record and password-protected card record | Account provisioned |
| Honest login | Four messages, two proofs, independently derived session key | Both accept; fingerprints match |
| Wrong password | Wrong local recovery of `x_i` gives the wrong client tag | Server rejects |
| KEM-only control | Anyone can encapsulate to the server public key | KEM secrets match; identity remains unproved |
| Client impersonation | Attacker knows public `PID`, `pk_S` and its own `K`, but guesses `x_i` | Server rejects |
| HMAC using only K | Omitting the registered secret is not sufficient | Server rejects |
| Ciphertext alteration | Change one ciphertext byte after client proof construction | Server rejects |
| Client-tag alteration | Change one HMAC byte | Server rejects |
| Replay | Replay a valid old `M1` and `M3` on a new connection | New server challenge causes rejection |
| Server-tag alteration | Change `M4` before client verification | Client rejects |
| Disabled account | Revoke an account locally | Server rejects |

The control experiment is deliberately an **unauthenticated KEM-only exchange**. It is not a full implementation or unconditional exploit of the original SKEBA paper, whose server-side `gamma_i` verification is ambiguous. The tampering experiments inject changes at the sender/receiver boundary; they are controlled adversarial tests rather than a separate packet-sniffing tool.

Use this research statement:

> “Under the assumption of an uncompromised registered secret, an authentic provisioned server public key, and secure underlying primitives, this prototype demonstrates mutual authentication and matching session-key establishment in honest executions. It rejects the tested client-impersonation attempts based only on public-key encapsulation, as well as the tested replay and tampering cases.”

An implementation and finite tests provide **experimental evidence**, not a general cryptographic proof. This project makes that distinction explicit.

## 3. Separate client and server: persistent demonstration

This mode leaves your own account and simulated smart-card files in the project. Run these commands from the project directory.

### Set up and register once

```powershell
python skeba.py init --db runtime/server.db
python skeba.py register --db runtime/server.db --user doctor --card runtime/doctor-card.json
```

The registration command prompts privately for a new password and confirmation. No password argument is accepted on the command line. Keep that password for later login. Initialization and card creation refuse to overwrite existing files. To repeat setup from scratch, choose a new database and card path.

Registration is a **trusted local administrator ceremony**, representing the proposal's secure provisioning channel. It is deliberately not an unauthenticated network endpoint. The administrator binds an account name to a server-assigned random pseudonym and provisions the correct server public key to the card.

### Terminal A: server

```powershell
python skeba.py server --db runtime/server.db --port 8765
```

Leave it running. It binds only to `127.0.0.1` for a local research demonstration. Press Ctrl+C to stop.

### Terminal B: client

```powershell
python skeba.py login --card runtime/doctor-card.json --port 8765 --trace
```

Enter the registered password. `--trace` displays the **public** protocol messages. The client prints `ACCEPTED` only after verifying the server tag. Compare its session-key fingerprint with the server's `server_accepted` log entry.

Try the same command with the wrong password. It exits with code 1 and prints `REJECTED`. Disable and re-enable the account:

```powershell
python skeba.py account --db runtime/server.db --user doctor --status disabled
python skeba.py login --card runtime/doctor-card.json --port 8765
python skeba.py account --db runtime/server.db --user doctor --status active
```

Account changes are read by the running server; restarting is unnecessary. Multiple registered clients and concurrent connections are supported. `--ttl 30` on the server sets the challenge lifetime, in seconds; 30 is the default.

## 4. Registration and local card protection

The server first generates the LightSaber key pair `(pk_S, sk_S)`. Each registration generates:

| Value | Size | Purpose |
|---|---:|---|
| `PID_i` | 16 bytes | Public random account pseudonym |
| `x_i` | 32 bytes | Independent random client-authentication secret |
| `s_i` | 16 bytes | Password salt |

The implementation profile resolves the proposal's unspecified password mask as follows:

```text
P   = scrypt(UTF8(password), salt=s_i, N=32768, r=8, p=1, dkLen=32)
M_i = HKDF-SHA256(P, salt=zero32,
                 info="card-mask-v1" || PID_i || SHA256(pk_S), L=32)
B_i = x_i XOR M_i
```

Password text is UTF-8 encoded without Unicode normalization. The scrypt working memory is approximately 32 MiB; the implementation sets a 64 MiB library memory cap. These are concrete demonstration parameters, not measured choices for a particular smart-card chip.

The server stores `(PID_i, account_name, x_i, active)` in SQLite, alongside its own KEM key pair. The simulated card JSON stores `(profile, PID_i, s_i, B_i, pk_S)`. Neither record stores the plaintext password. The card does not store plaintext `x_i`.

At login, the client recomputes `M_i*` from the entered password and obtains `x_i* = B_i XOR M_i*`. There is no local password verifier: a wrong password produces a wrong candidate secret and the server rejects its proof. The server sees evidence of possession of `x_i`; it does not directly verify that a human typed the password. The password protects the local card representation.

The JSON file models card storage. It is **not** a hardware smart card, secure element, or proof of stolen-card resistance. Server secrets are stored unencrypted in this research database. Unix files are created with mode 0600; Windows files inherit directory ACLs. Keep the database in a private user directory and keep it separate from the client's card in a real deployment.

## 5. Login and mutual authentication: exact implementation profile

The four messages match your proposal. Each connection holds exactly one handshake, so the connection itself associates `M3` with its pending challenge. No extra session-identifier field or fifth handshake message is silently added.

```text
Client / simulated card                             Server
-----------------------                             ------
Recover candidate x_i* locally
Generate N_U
       M1: PID_i, N_U -----------------------------> Check active account
                                                     Generate N_S, store deadline
       <-------------------------------- M2: N_S

(ct,K) = LightSaber.Encaps(pk_S)
C = PID_i || N_U || N_S || ct
K_auth = HKDF(K || x_i*, "client-auth" || C)
A_U = HMAC(K_auth, "USER" || C)
       M3: ct, A_U --------------------------------> K = LightSaber.Decaps(sk_S,ct)
                                                     Recheck active account/deadline
                                                     Derive K_auth with stored x_i
                                                     Verify A_U in constant time
                                                     Reject mismatch; one attempt
                                                     Compute A_S and session key
       <-------------------------------- M4: A_S
Verify A_S in constant time
Accept and derive session key
```

More precisely:

```text
C      = PID_i || N_U || N_S || ct
K_auth = HKDF-SHA256(K || x_i, salt=zero32,
                    info="client-auth" || C, L=32)
A_U    = HMAC-SHA256(K_auth, "USER" || C)
A_S    = HMAC-SHA256(K_auth, "SERVER" || C || A_U)
SK     = HKDF-SHA256(K_auth, salt=zero32,
                    info="SESSION" || C || A_U || A_S, L=32)
```

HKDF performs both Extract and Expand, as specified in RFC 5869. Labels are the ASCII bytes shown, without quotes or terminators. All lengths are fixed: `PID_i=16`, `N_U=32`, `N_S=32`, `ct=736`, so `C` is an unambiguous 816-byte string. `K`, `x_i`, `K_auth`, both HMACs and `SK` are 32 bytes each. Authentication and session-key purposes are separated by their labels. USER and SERVER distinguish proof directions, although both proofs use the same `K_auth` as in your proposal.

Saber itself uses its upstream SHA3/SHAKE operations. The protocol layer's HKDF/HMAC uses SHA-256; these are separate layers. The KEM processes its internal random message, not the user identity. `PID_i` and the nonces are bound through the authentication context.

LightSaber sizes are: public key **672 bytes**, complete KEM private key **1568 bytes**, ciphertext **736 bytes**, shared secret **32 bytes**. The smaller 832-byte figure is the underlying PKE secret vector, not the complete KEM private key used here.

### Server acceptance rule

The server must have an active registered account, a pending unexpired challenge on the current connection, a correctly parsed `M3`, and a matching client HMAC. A challenge is usable for one proof attempt. Success consumes it; failure discards the connection and pending state. Challenges also expire, and disconnected sessions cannot be resumed. Expiry uses a monotonic clock, so client/server clock synchronization is unnecessary.

For correctly sized malformed KEM ciphertexts, LightSaber uses **implicit rejection** and returns a fallback key. The application does not expose a separate KEM-validity flag. The HMAC check then fails. Incorrect lengths are rejected before the C helper runs.

The client accepts only after verifying `A_S`. The server accepts after verifying `A_U` and forming `M4`; it cannot know whether the client received `M4`. This is the completion limit of this four-message exchange, not evidence that a fifth acknowledgement exists.

### Wire encoding

Frames are newline-terminated ASCII JSON, maximum 4096 bytes including the newline. Binary values use fixed-length lowercase hexadecimal. Duplicate keys, extra/missing fields, wrong message order and wrong lengths are rejected.

| Message | Exact JSON keys | Raw cryptographic payload |
|---|---|---:|
| M1 | `type="M1"`, `pid`, `nu` | 48 bytes |
| M2 | `type="M2"`, `ns` | 32 bytes |
| M3 | `type="M3"`, `ct`, `au` | 768 bytes |
| M4 | `type="M4"`, `as` | 32 bytes |

The four raw payloads total **880 bytes**, excluding JSON, hexadecimal expansion, framing, and TCP/IP overhead. Neither `K`, `x_i`, `K_auth`, `SK` nor the password is transmitted in the login messages.

Network errors use a generic `authentication_failed` response; local server logs explain rejection for the demonstration. Different rejection timing/stages can still disclose account status. The profile retains your original context fields without adding a server identity or version inside `C`. Provisioned keys and local profile files identify this implementation; multi-server/version negotiation is outside scope.

## 6. Why the added client proof matters

An attacker who knows `pk_S` can call `Encaps(pk_S)` and obtain `(ct_A,K_A)`. A server can decapsulate `ct_A` to the same `K_A`. This is normal public-key KEM behavior, not a break of Saber.

The attacker can also compute an HMAC under a key derived **only** from `K_A`. That would not prove a registered identity. Your construction derives `K_auth` from `K_A || x_i`, with the pseudonym, nonces and ciphertext bound into its context. The server uses the registered `x_i`, so a tag created with a guessed secret or only `K_A` fails in the experiments.

The fresh server nonce blocks reuse of a previously valid transcript. Changing the pseudonym, either nonce, ciphertext or proof changes the authenticated input. The server response proves knowledge of the corresponding authentication key, allowing the client to verify its peer before accepting.

This explanation assumes `x_i` stays secret and the underlying primitives and their composition are secure. A finite set of attack tests cannot establish all possible adversarial behaviors.

## 7. Tests and recorded evidence

```powershell
python -m unittest discover -s tests -v
python skeba.py demo --report evidence/latest-demo.json
```

The suite covers:

- All **100 official LightSaber decapsulation known-answer vectors** from the pinned upstream repository; these do not test deterministic key generation/encapsulation against the vector seed.
- Fresh real KEM round trips, randomness checks and implicit rejection for altered ciphertexts.
- HKDF and HMAC against published RFC 5869 and RFC 4231 vectors.
- Registration, correct and wrong passwords, exact session-key equality and fresh-session separation.
- Public-key-only impersonation, K-only HMAC, ciphertext/tag/nonce/identity changes, reflection and replay.
- Single-use challenges, expiry, revocation during login, unknown/disabled users and malformed frames.
- Lost `M4`, substituted server proofs and client rejection before releasing a key.
- Concurrent TCP sessions and a persistent CLI workflow with the server and client in separate OS processes.

`evidence/verified-demo.json` records the executed demonstration. `evidence/test-results.txt` contains the executed suite output. Diagnostic fingerprints are the first 24 hex characters of SHA-256 of the session key; they are used only to show matching outputs. They are not proof messages or acceptance criteria. Unit tests compare the complete 32-byte keys directly.

Elapsed demo time includes subprocess launch, database access and, in step mode, human pauses. It is not a cryptographic benchmark, energy measurement, FPGA result or comparison with the paper's reported performance.

## 8. Scope and remaining research work

Implemented: trusted local registration, password-masked card storage, real Saber establishment, explicit client proof, server proof, independent session-key derivation, account revocation, freshness/state checks and the described experiments.

Not implemented: remote secure enrollment, hardware card protection, an IoT device-access phase, application-data AEAD, password changes, card recovery, secret rotation, network deployment hardening or production key storage. This program stops after authenticated key establishment; it does not encrypt patient data.

Further security analysis is needed for compromised cards, offline password guessing, compromised servers, side channels, denial of service, concurrency under adversarial load and the full computational post-quantum model. Static pseudonyms permit session linking. No forward-secrecy claim is made: compromise of the long-term server KEM private key together with a user's `x_i` allows recorded sessions to be reconstructed. Python and the helper do not guarantee complete secret-memory erasure. The threaded server has no production rate limiter or connection cap.

The original SKEBA healthcare architecture puts the principal Saber work on the user and server and assumes a protected server–device link. This package implements only that user–server authentication boundary. Integrating it with an IoT device requires a separate authorization decision and a specified method for delivering/deriving a device-session key. Do not automatically treat this user–server `SK` as a user–device key.

## 9. Files and provenance

```text
skeba.py                  Commands for setup, registration, login, server and demo
run_demo.bat              Windows guided-demo launcher
build_native.py           Explicit, reproducible C source build
skeba_ca/crypto.py        Native KEM adapter, scrypt, HKDF, HMAC, key derivation
skeba_ca/protocol.py      Independent client/server state machines
skeba_ca/storage.py       Trusted provisioning and private server database
skeba_ca/network.py       Bounded TCP JSON framing and connection association
skeba_ca/demo.py          Guided experiments and evidence export
native/kem_cli.c          Binary-pipe adapter and operating-system CSPRNG
native/lightsaber.exe     Built Windows helper
native/build-info.json   Compiler, source revision and executable SHA-256
vendor/saber/            Official reference sources and upstream license
tests/                   Protocol, primitive, network and separate-process tests
evidence/                Recorded validation outputs
```

Upstream: [KULeuven-COSIC/SABER](https://github.com/KULeuven-COSIC/SABER), pinned commit [`f7f39e4db2f3e22a21e1dd635e0601caae2b4510`](https://github.com/KULeuven-COSIC/SABER/tree/f7f39e4db2f3e22a21e1dd635e0601caae2b4510). The upstream license is preserved in `vendor/saber/LICENSE`.

The only upstream source modification is selecting `SABER_L=2` in `SABER_params.h`. The upstream test RNG `rng.c` is retained for provenance but **excluded from the build**. The new adapter supplies `randombytes` from Windows `BCryptGenRandom`, or `/dev/urandom` on POSIX. `build_native.py` enumerates exactly the linked sources. Do not compile all vendor `.c` files with a wildcard: some are included by other source files, and the test RNG must not be linked.

Protocol formulas and four-message flow follow your supplied SKEBA-CA design. Implementation choices filling its open details are explicitly documented above: LightSaber parameter selection, hash suite, HKDF salts/output lengths, password KDF/mask, field lengths, framing, TCP-based challenge association, expiry and one-attempt policy. The code is a research implementation profile, not a claim that all these choices were specified by the original paper.

References:

- Adeli et al., [A Post-Quantum Compliant Authentication Scheme for IoT Healthcare Systems](https://doi.org/10.1109/JIOT.2023.3309931), IEEE Internet of Things Journal, 2024 issue.
- [Official Saber reference implementation and known-answer tests](https://github.com/KULeuven-COSIC/SABER).
- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869).
- [RFC 4231: HMAC-SHA test vectors](https://www.rfc-editor.org/rfc/rfc4231).
- [Python hashlib and scrypt documentation](https://docs.python.org/3/library/hashlib.html).

## 10. Troubleshooting

| Problem | Action |
|---|---|
| `python` not found | Install Python 3.10+ and reopen PowerShell; `py` can replace `python` if available |
| Native helper missing | Run `python build_native.py` with GCC/Clang installed |
| `hashlib.scrypt` unavailable | Use an OpenSSL-enabled Python build; this project does not silently weaken the password KDF |
| Database/card already exists | Reuse it or choose a new path; setup will not overwrite it |
| Connection refused | Start the server in Terminal A and check that both commands use the same port |
| Address already in use | Choose another port in both terminals |
| Authentication rejected | Check the card/password, account status and server log; keys/cards from different databases do not match |
| Step demo appears to wait | Press Enter at the experiment prompt |

For a clean first presentation, start with the automated demo; use the two-terminal mode when you want to type registration details and passwords yourself.
