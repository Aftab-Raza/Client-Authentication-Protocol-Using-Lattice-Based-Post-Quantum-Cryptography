# Client Authentication Protocol Using Lattice-Based Post-Quantum Cryptography

This repository contains the implementation of **SKEBA-CA**, a research project focused on client authentication using lattice-based post-quantum cryptography. It extends the SKEBA authentication approach by adding an explicit proof of a registered client secret.

The prototype demonstrates user registration, mutual authentication, and session-key establishment between a client and a server.

## Research Details

- **Researcher:** Aftab Raza
- **Programme:** M.Tech in Cybersecurity
- **Institution:** National Institute of Technology Patna
- **Supervisor:** [Supervisor Name]

## Overview

A key encapsulation mechanism establishes a shared secret, but does not by itself verify the identity of a registered client.

SKEBA-CA combines the shared secret established through LightSaber with a separately provisioned client secret to generate authentication proofs. The client and server verify these proofs before accepting the authentication exchange and deriving a session key.

## Features

- Trusted local user registration.
- LightSaber-based key establishment.
- Password-protected storage of the client secret.
- Client and server authentication proofs.
- Session-key derivation.
- Fresh challenges and single-use authentication attempts.
- Account activation and revocation.
- Tests for incorrect passwords, impersonation attempts, replay, and message tampering.

## Technologies Used

- **Python:** Protocol implementation and command-line interface.
- **C:** Native LightSaber implementation.
- **LightSaber KEM:** Lattice-based post-quantum key encapsulation.
- **HKDF-SHA256:** Key derivation.
- **HMAC-SHA256:** Authentication proofs.
- **scrypt:** Password-based protection of the client secret.
- **SQLite:** Server-side account storage.
- **TCP:** Communication between the client and server.

The LightSaber implementation is based on the official Saber reference code.

## Requirements

- Python 3.10 or newer with `hashlib.scrypt` support.
- GCC, MinGW-w64, or Clang if the native LightSaber helper needs to be built.

No additional Python packages are required.

## Getting Started

### Clone the Repository

```bash
git clone https://github.com/Aftab-Raza/Client-Authentication-Protocol-Using-Lattice-Based-Post-Quantum-Cryptography.git
cd Client-Authentication-Protocol-Using-Lattice-Based-Post-Quantum-Cryptography
```

### Build the Native Helper

If the native helper is not available for your platform, run:

```bash
python build_native.py
```

### Run the Demo

```bash
python skeba.py demo --step
```

The demo walks through registration, successful authentication, and selected rejection scenarios.

To run without pauses and save a report:

```bash
python skeba.py demo --report evidence/latest-demo.json
```

On Windows, the guided demo can also be started using `run_demo.bat`.

## Run the Client and Server Separately

### Initialize the Server Database

```bash
python skeba.py init --db runtime/server.db
```

### Register a User

```bash
python skeba.py register --db runtime/server.db --user doctor --card runtime/doctor-card.json
```

The command prompts for a password and creates a simulated card file. Registration is performed locally through a trusted administrator.

### Start the Server

Run the following command in one terminal:

```bash
python skeba.py server --db runtime/server.db --port 8765
```

### Authenticate the Client

Open another terminal and run:

```bash
python skeba.py login --card runtime/doctor-card.json --port 8765 --trace
```

Enter the password used during registration. The client accepts the exchange only after verifying the server’s authentication proof.

The server binds to `127.0.0.1` for local demonstration.

## Authentication Flow

1. The client recovers its registered secret using the entered password.
2. The client sends its pseudonym and a fresh nonce.
3. The server checks the account and returns a fresh challenge.
4. The client performs LightSaber encapsulation and generates an authentication proof.
5. The server decapsulates the ciphertext and verifies the client proof using the registered secret.
6. The server returns its authentication proof.
7. The client verifies the server proof, and both parties independently derive the session key.

The exchange uses four protocol messages.

## Testing

Run the test suite:

```bash
python -m unittest discover -s tests -v
```

The tests cover cryptographic operations, successful authentication, session-key agreement, incorrect passwords, replay attempts, altered messages, expired challenges, and disabled accounts.

Recorded validation outputs are available in the `evidence/` directory.

## Project Structure

```text
skeba.py              Main command-line interface
build_native.py       Build script for the LightSaber helper
run_demo.bat          Windows demo launcher
skeba_ca/             Protocol, cryptography, storage, and networking
native/               Native LightSaber adapter
vendor/saber/         Saber reference implementation
tests/                Automated tests
evidence/             Validation reports and test outputs
```

## Research Scope

This project is a research prototype for user–server authentication and session-key establishment. The client card is represented by a local JSON file; hardware smart-card protection and IoT device integration are outside the current implementation.

The security evaluation provides evidence for the tested scenarios under the stated assumptions. It does not constitute a general cryptographic proof or establish production readiness, forward secrecy, or resistance to all attacks.

## Acknowledgement

This work is carried out as part of M.Tech research at the **National Institute of Technology Patna**, under the supervision of **[Supervisor Name]**.

The project uses the official Saber reference implementation. Its upstream license is retained in `vendor/saber/LICENSE`.

## References

- [Saber Reference Implementation](https://github.com/KULeuven-COSIC/SABER)
- [A Post-Quantum Compliant Authentication Scheme for IoT Healthcare Systems](https://doi.org/10.1109/JIOT.2023.3309931)
- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [RFC 4231: HMAC-SHA Test Vectors](https://www.rfc-editor.org/rfc/rfc4231)
