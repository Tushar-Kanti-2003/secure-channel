# neutro-ascon-channel

An end-to-end secure channel in Python. Two parties prove who they are with **neutrosophic RSA** signatures, agree on a key with **Diffie–Hellman**, and exchange messages under **Ascon-AEAD128**, the lightweight cipher standardised in NIST SP 800-232 [2]. Ascon and neutrosophic RSA are implemented from scratch.

It joins two pieces of coursework (IIT Delhi, SIL7159), each with a hole that the other fills:

- The Ascon assignment encrypted messages correctly but had to assume that nobody tampers with the key exchange. Anyone who does can read and rewrite everything.
- The neutrosophic RSA assignment could expose a man in the middle but had no message encryption behind it.

Here the signatures protect the key exchange, and the key exchange feeds the cipher.

## Quick start

Needs Python 3.10 or newer.

### In VS Code

1. **File > Open Folder**, and pick the folder that has `channel.py` directly inside it. Trust the folder when asked, and install Microsoft's Python extension if it is missing.
2. Press `Ctrl+Shift+P`, run **Python: Create Environment**, choose **Venv** and a Python version, and tick `requirements.txt`.
3. Press `Ctrl+Shift+D`, choose **Demo** or **Attack** at the top, and press `F5`. The Testing panel (the beaker icon) runs the tests.

### In a terminal

```powershell
# Windows
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

```bash
# Linux, macOS, WSL
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Then, on either (on Windows, write `.venv\Scripts\python` wherever this README says `python`):

```bash
python channel.py demo       # a handshake, then an encrypted exchange
python channel.py attack     # 14 attempts to break it, and what stops each one
python -m unittest           # 67 tests, about half a minute
```

## Architecture

```mermaid
flowchart TB
    IN1(["From the network (Eve):<br/>g^a, g^b, signatures"]):::eve
    PIN["Peer's public key,<br/>pinned over a trusted channel"]
    G1{{"Gate 1: signature check<br/>neutrosophic RSA"}}:::gate
    G2{{"Gate 2: group check<br/>valid MODP-14 value?"}}:::gate
    DH["Diffie-Hellman<br/>S = g^ab mod p"]
    KDF["SHA-256 KDF<br/>one Ascon key per direction"]
    IN2(["From the network (Eve):<br/>encrypted records"]):::eve
    G3{{"Gate 3: tag check<br/>Ascon-AEAD128"}}:::gate
    OUT["Plaintext"]
    STOP1["Rejected:<br/>no secret was computed"]:::stop
    STOP2["Rejected:<br/>no plaintext released"]:::stop

    IN1 --> G1
    PIN --> G1
    G1 -- "valid" --> G2
    G2 -- "valid" --> DH
    DH --> KDF
    KDF --> G3
    IN2 --> G3
    G3 -- "valid" --> OUT
    G1 -- "swapped, altered, replayed" --> STOP1
    G2 -- "0, 1, p - 1" --> STOP1
    G3 -- "altered, replayed, reordered" --> STOP2

    classDef eve fill:#fef3c7,stroke:#b45309,color:#111111
    classDef gate fill:#dbeafe,stroke:#1d4ed8,color:#111111
    classDef stop fill:#fee2e2,stroke:#b91c1c,color:#111111
```

Both endpoints run this same stack. A handshake message has to pass gates 1 and 2 before any secret is computed, and every record has to pass gate 3 before any plaintext is released.

## The handshake

```mermaid
sequenceDiagram
    participant A as Alice (initiator)
    participant B as Bob (responder)
    Note over A,B: public keys were exchanged beforehand
    A->>B: 1. g^a
    B->>A: 2. g^b, and Bob's signature over both values and both identities
    Note over A: gate 1, gate 2,<br/>then S = (g^b)^a
    A->>B: 3. Alice's signature over both values and both identities
    Note over B: gate 1, gate 2,<br/>then S = (g^a)^b
    Note over A,B: one key per direction = SHA-256(1, S, protocol,<br/>direction, hash of messages 1 to 3)
    A->>B: Ascon records 0, 1, 2, ...
    B->>A: Ascon records 0, 1, 2, ...
```

Each signature covers more than the signer's own DH value, and every part is there for a reason:

| Signed | What it stops |
|---|---|
| Both DH values | Swapping or altering either one. Both are new every session, so an old signature cannot be replayed either. |
| Both parties' key fingerprints | Identity misbinding: Eve passes Alice's g^a to Bob as her own, and Bob credits Alice's messages to Eve. |
| The signer's role | Echoing a party's own signature back at it. |
| Protocol name and version | Reusing a signature that was made for something else. |

This is the signed Diffie–Hellman pattern of ISO/IEC 9798-3, which Canetti and Krawczyk proved secure [4]. Their proof covers the pattern, not this code. Krawczyk's SIGMA paper [5] walks through what breaks when parts of it are left out.

## What each layer provides

| Layer | Code | Provides | Cannot do alone |
|---|---|---|---|
| Neutrosophic RSA signatures | `neutrosophic.py`, `identity.py` | Authentication: this DH value, in this session, came from the holder of the pinned key | Hide anything |
| Diffie–Hellman, MODP group 14 [3] | `dh.py`, `handshake.py` | A shared secret that never crosses the network, and forward secrecy: an RSA key stolen later does not open old sessions | Tell who is at the other end |
| SHA-256 KDF, SP 800-56C one-step [7] | `handshake.py` | One 128-bit key per direction, tied to this exact handshake | Repair a secret agreed with the wrong person |
| Ascon-AEAD128 records | `ascon_aead.py`, `session.py` | Confidentiality and integrity of every message; replayed, reordered and missing records are noticed | Tell who holds the key |

The channel as a whole offers about 112 bits of security by NIST's estimate (SP 800-57). That is set by the 2048-bit RSA and DH moduli, not by Ascon's 128-bit key.

## Threat model

**The attacker.** Eve controls the network. She can read, change, drop, replay, reorder and inject messages, run many sessions at once, and she has a valid key pair of her own.

**What is trusted.** Both endpoints, their random number generators, and one exchange: each side got the other's public key, or checked its fingerprint, over a channel Eve does not control. The assumption "no man in the middle" has not disappeared. It has shrunk from every session to that single exchange.

**What is promised.** Messages stay confidential, any change to them is noticed, each side knows whose key is at the other end, and recorded sessions stay closed if an RSA key is stolen later.

### Which attacks stop, and where

| Attack | Stops at | Because |
|---|---|---|
| Listening in | Diffie–Hellman | Eve sees g^a and g^b but never g^ab, so she has no Ascon key |
| **Swapping g^a or g^b for her own (the classic MITM)** | **Gate 1, signature** | The signature covers the original values |
| Altering a single bit of g^a or g^b | Gate 1, signature | Same reason |
| Sending a new value signed with Eve's key | Gate 1, signature | Alice checks against Bob's pinned key |
| Posing as Alice to Bob | Gate 1, signature | Message 3 needs Alice's private key |
| Replaying Bob's signed reply from an old session | Gate 1, signature | It covers that session's g^a, and this one is new |
| Identity misbinding | Gate 1, signature | Both key fingerprints are signed |
| Echoing a device's own signature back to it | Gate 1, signature | The signer's role is signed |
| A dishonest peer correctly signing 0, 1 or p − 1 | Gate 2, group check | Such a value would force a guessable secret |
| Changing a ciphertext, tag or header | Gate 3, Ascon tag | The header is associated data |
| Replaying, reordering or dropping a record | Gate 3, Ascon tag | The nonce is the receiver's own record count |
| Sending a record back to its sender | Gate 3, Ascon tag | Each direction has its own key |
| Cutting the line to hide the last messages | End of stream | A real ending is an encrypted goodbye; anything else is reported as a cut |
| Stealing an RSA key after the session | Diffie–Hellman | The exponents were dropped after one use |

### What it does not stop

| Threat | Why |
|---|---|
| A fake public key in the very first exchange | Everything rests on the pinned key. Compare fingerprints in person or by phone. |
| Malware on either endpoint | It sees the plaintext. |
| Flooding Bob, or cutting the line | Each hello costs him an exponentiation and a signature before he knows who is calling. |
| Traffic analysis | Record sizes, timing and addresses are visible. |
| Side channels | Python's big-integer arithmetic is not constant-time. |
| A large quantum computer | It would break both RSA and Diffie–Hellman, including for recorded sessions. |

## The attack demo

`python channel.py attack` first shows the gap, then runs Eve against the real protocol code:

```text
The gap: Diffie-Hellman and Ascon with nobody signing (the Assignment 3 setting)
  Alice sends    Pay 100 to Carol
  Eve reads      Pay 100 to Carol
  Bob accepts    Pay 900 to Eve      valid Ascon tag, nothing looks wrong

The same network against the signed handshake
                                                            noticed by  stopped at        shared secret
  Eve swaps Bob's g^b for her own and keeps his signature   alice       signature check   never computed
  Eve swaps Alice's g^a for her own on its way to Bob       alice       signature check   never computed
  Eve flips a single bit of g^b                             alice       signature check   never computed
  Eve sends her own g^e with a signature made by her key    alice       signature check   never computed
  ...
14 of 14 attempts stopped where they should be.
```

"Never computed" is measured, not assumed: the demo counts calls to the function that computes the secret.

"Stopped" only means something if the attack would otherwise work. `TestControls` in `tests/test_channel.py` takes one protection away at a time and checks that the attack it exists for then succeeds.

### Live, in three terminals

```bash
python channel.py keygen alice
python channel.py keygen bob

# terminal 1: Bob waits on port 7159
python channel.py listen --key keys/bob.key --peer keys/alice.pub

# terminal 2: Eve waits on port 7160 and passes traffic on to Bob
python channel.py mitm --tamper swap-b

# terminal 3: Alice connects, through Eve
python channel.py connect --key keys/alice.key --peer keys/bob.pub --port 7160
```

Alice stops with `REJECTED: signature check failed: bob did not sign this exchange`, and Eve reports `I got nothing`. With `--tamper none` Eve only relays, the chat works, and all she sees is ciphertext. Type `/quit` to end a chat. Without Eve, leave out terminal 2 and `--port 7160`.

## Design decisions

- **Check first, compute second.** `authenticate_then_agree()` is the only function that computes the channel's shared secret, and the signature check is its first line. A test records the order of the calls.
- **Two Ascon keys, not one.** Both sides number their records from 0. Under one shared key the first message in each direction would use the same nonce, which breaks Ascon's guarantees. So the KDF makes a separate key for each direction.
- **Counters as nonces, never sent.** A counter cannot repeat, and a receiver that counts for itself turns replay, reordering and loss into plain tag failures.
- **Signatures hash to the full modulus.** The coursework version signed a bare 256-bit hash. Small values are what multiplicative forgeries on RSA signatures need, so the hash is stretched to cover the whole modulus (RSA-FDH [6]).
- **2048 bits in each coordinate.** The strength of neutrosophic RSA is set by each coordinate separately (next section). The coursework's 256-bit primes give 512-bit moduli, which could already be factored in under four hours for $75 in 2015 [8].
- **No hash of the shared secret on screen.** The demo compares SHA-256 of the derived keys. Printing SHA-256(S) looks just as harmless, but where the key is the first half of SHA-256(S), as in the original assignment, that "fingerprint" is the key.

## What "neutrosophic" adds

The map φ(a + bI) = (a, a + b) is a ring isomorphism from Z(I) to Z × Z. Under it, one neutrosophic RSA signature is exactly two ordinary RSA signatures made with independent keys, and a test checks this.

Forging one means breaking both moduli. That is twice the work of breaking one, or about one extra bit of security, for double the key and signature size. So it should be read as RSA-2048, not RSA-4096. It is used here because it is the scheme from [1] that the coursework builds; a production design would use Ed25519 or RSA-PSS.

The coursework's neutrosophic Diffie–Hellman is left out for the same reason: it is two ordinary exchanges side by side, and one standard group does the job.

## Files

Start with `handshake.py`; everything else hangs off it.

| File | What it holds | Origin |
|---|---|---|
| `channel.py` | The command line | New |
| `securechannel/neutrosophic.py` | Arithmetic in Z(I) and neutrosophic RSA | Assignment 2; signature hash widened, DH helpers removed |
| `securechannel/ascon_aead.py` | The Ascon permutation and Ascon-AEAD128 | Assignment 3, unchanged |
| `securechannel/dh.py` | MODP group 14 and its checks | Assignment 3, unchanged |
| `securechannel/identity.py` | Key pairs, key files, fingerprints | New |
| `securechannel/handshake.py` | The three messages and the KDF | New |
| `securechannel/session.py` | Encrypted records | New |
| `securechannel/wire.py` | Message framing | New |
| `securechannel/attacks.py` | Eve | New |
| `.vscode/` | Run, debug and test settings for VS Code | New |
| `tests/` | 67 tests | Unit tests from both assignments, plus the integration tests |

Library code is used only for SHA-256 (`hashlib`), secure randomness (`secrets`), primality testing (`gmpy2`) and Python's built-in big integers. The Ascon code is checked against all 1,089 official test vectors, in a file taken from the designers' [ascon-c](https://github.com/ascon/ascon-c) repository (CC0).

## Limits

- This is a study project and has not been audited. Do not protect real data with it.
- Python cannot reliably erase memory, so exponents and keys that were dropped may linger for a while.
- Alice learns that Bob accepted her signature only when his first record arrives.
- Private key files are protected by file permissions, not by a passphrase.
- It is pure Python: on a small cloud machine a handshake takes about a quarter of a second for both sides together, and Ascon runs at about 0.8 MB/s.

## References

1. M. Merkepci, M. Abobala, A. Allouf. *The Applications of Fusion Neutrosophic Number Theory in Public Key Cryptography and the Improvement of RSA Algorithm.* Fusion: Practice and Applications 10(2), 2023. [PDF](https://fs.unm.edu/NeutrosophicCryptography2.pdf)
2. NIST SP 800-232, *Ascon-Based Lightweight Cryptography Standards for Constrained Devices*, 2025. [doi](https://doi.org/10.6028/NIST.SP.800-232)
3. RFC 3526, *More Modular Exponential (MODP) Diffie-Hellman groups for IKE*, 2003. [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc3526)
4. R. Canetti, H. Krawczyk. *Analysis of Key-Exchange Protocols and Their Use for Building Secure Channels.* EUROCRYPT 2001. [ePrint 2001/040](https://eprint.iacr.org/2001/040)
5. H. Krawczyk. *SIGMA: The "SIGn-and-MAc" Approach to Authenticated Diffie-Hellman and Its Use in the IKE Protocols.* CRYPTO 2003. [PDF](https://www.iacr.org/archive/crypto2003/27290399/27290399.pdf)
6. M. Bellare, P. Rogaway. *The Exact Security of Digital Signatures: How to Sign with RSA and Rabin.* EUROCRYPT 1996.
7. NIST SP 800-56C Rev. 2, *Recommendation for Key-Derivation Methods in Key-Establishment Schemes*, 2020. [doi](https://doi.org/10.6028/NIST.SP.800-56Cr2)
8. L. Valenta, S. Cohney, A. Liao, J. Fried, S. Bodduluri, N. Heninger. *Factoring as a Service.* Financial Cryptography 2016. [doi](https://doi.org/10.1007/978-3-662-54970-4_19)
