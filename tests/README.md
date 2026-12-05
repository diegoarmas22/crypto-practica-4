# Practice 4 — Hash Functions and Password Storage

**Student:** Diego Armas
**Satus**: Individual submission

## 1. How to Run Everything

My project is organized into modular components across RSA (`rsa.py`), Diffie–Hellman and active Man In the Middle (MITM)simulation (`dh.py`, `mitm.py`), a Kerberos-style authentication flow (`client.py`, `service.py`) built on top of the provided KDC primitives (`p4_kdc.py`), shared helpers (`basics.py`), and an automated test suite under `tests/`. Each module can be executed directly from the project root to verify their behavior and inspect outputs. Meanwhile, `pytest` runs all unit and integration checks end to end.

Below are the verbatim commands required to install dependencies, run the full test suite, and execute each part of the assignment from the project root directory:

### RSA & Signature Malleability (rsa.py)
```bash
# Run only the RSA unit and forgery tests
python3 -m pytest -v tests/test_rsa.py

```

### Diffie–Hellman & Active MitM Simulation 
```bash
# Run the MitM transcript and RSA-signed DH substitution detection check
python3 mitm.py

# Run Diffie-Hellman and MitM tests
python3 -m pytest -v tests/test_dh_mitm.py
```
### Kerberos Client, Offline Service & Replay Cache 
```bash
# Run the C2 service validation checks and C3 replay
python3 service.py

# Run Kerberos client, service, and replay cache tests
python3 -m pytest -v tests/test_kerberos.py
```
### Test Suite Execution
```bash
# Execute the full pytest test suite from the repository root
python3 -m pytest -v tests/

```
## 2. A1. RSA Key-Generation Times and 1024-Bit Security

Measured `generate_keypair` execution times across key sizes:

* **1024-bit RSA keypair:**  0.2113s
* **2048-bit RSA keypair:** 1.0898s

A 1024-bit RSA key is no longer secure enough because powerful computers and modern factoring methods like the General Number Field Sieve can break it too easily for long-term protection.

---
## 3. A2: Deterministic Textbook RSA on `"yes"` or `"no"`

Textbook RSA encryption and raw signing are completely deterministic: encrypting or signing the same integer message under the same key always produces the exact same output.

When the plaintext comes from a tiny, predictable set like `"yes"` or `"no"`, it  does not need to factor $n$ or recover the private key $d$ to read the message. Using the recipient's known public key $(n, e)$, the attacker can simply encode `"yes"` and `"no"` as integers, encrypt both candidates themselves, and compare the resulting ciphertexts against the intercepted ciphertext to see which one matches.

---

### 4. A3: Multiplicative Signature Forgery and Why PSS Stops It

In textbook RSA without padding, signing is modular exponentiation $s = m^d \bmod n$. When you have two valid message-signature pairs $(m_1, s_1)$ and $(m_2, s_2)$ under the same modulus $n$, an attacker forges a valid signature for the product message $m^* = (m_1 \cdot m_2) \bmod n$ by computing $s^* = (s_1 \cdot s_2) \bmod n$ without knowing the private key $d$.

This works because modular exponentiation distributes over multiplication modulo $n$:

$$(s^*)^e \equiv (s_1 \cdot s_2)^e \equiv s_1^e \cdot s_2^e \equiv (m_1^d)^e \cdot (m_2^d)^e \equiv m_1 \cdot m_2 \equiv m^* \pmod n$$

The thing is that when `verify` checks $(s^*)^e \bmod n == m^* \bmod n$, the forged signature passes even though the signer never signed $m^*$.

**RSA-PSS** (Probabilistic Signature Scheme) stops this forgery because it does not raise the raw message integer directly to $d$. To fix this, PSS hashes the message together with a fresh random salt on every signature and encodes that digest with padding and mask generation into a structured block before exponentiation. Multiplying two PSS signatures produces invalid padding that fails verification for the product message.

---

## 5. B1: Diffie–Hellman Range, Safe-Prime Timing, and 256-Bit Security

For Diffie-Hellman `dh_shared` requires peer public values to stay in `[2, p - 2]` to prevent trivial or collapsed shared secrets: `1` always produces `1`, and `p - 1` (congruent to `-1` modulo `p`) only yields `1` or `p - 1` depending on whether the private exponent is even or odd.

* **256-bit safe prime generation time:** `0.9229` s (`0.9260` s in the DH shared-secret check)
* **Shared secret check:** `True` (`s_alice == s_bob`)

A 256-bit prime is too weak for Diffie–Hellman because fast mathematical attacks like sub-exponential index-calculus and Number Field Sieve algorithms can crack it much quicker than brute force or a 256-bit elliptic curve.

---

## 6. B2: MitM Transcript, Detection, and Knowing a Key in Advance

### Unauthenticated MitM Transcript

Alice sent pub: 40286537127963024890533650145048188474419529612990280110491301584199589516424 -> Bob received Mallory's pub: 76488882638432607555226980158629340678084209698551558479598431229148492990841
Bob sent pub:   9778739675807922685508745341979315716185789753159264129285386264100178194668 -> Alice received Mallory's pub: 22152919432014399155947255990839900477575823974154431009286384476199764462022
Alice ciphertext: 8815c8e96575b0cac818ee2f86e705d3f501ee1362b0222e
Mallory read:     b'Meeting starts at 10:00!'
Mallory relayed:  cae82ad530a2d4141d3de706645bccb2f168ffe6a722d084
Bob decrypted:    b'Meeting starts at 10:00!'

Substitution detected! Mallory replaced B=37790182500414580221188094318803173312763674398883388640332555074450478901790 with M=59056486131960698750197557374125147979062252736648422207815306735244221126050, failing RSA signature verification

Without authentication on the Diffie–Hellman public values, Mallory intercepts both exchanges, establishes separate shared keys with Alice and Bob, decrypts Alice's message, reads the plaintext, and re-encrypts it for Bob.

When Bob signs his Diffie–Hellman public value with his RSA private key and Alice verifies it against Bob's known RSA public key, Mallory cannot forge a valid signature for her own substituted public value. Verification fails and immediately detects the Man-in-the-Middle tampering.

Requiring Alice to know Bob's public key in advance means Alice has a trusted, authentic verification between Bob's identity and Bob's public key before exchanging session keys, preventing an attacker from silently swapping in their own public key.

---

## 7. Kerberos Password Check, Offline Service, and Replay Cache

### C1: Where a Wrong Password Is Detected

A wrong client password is detected during the `as_exchange`, when the client derives a candidate long-term key with `string2key(password, salt_for(principal))` and tries to decrypt the KDC's reply/pre-authentication response to recover the TGT and session key. If the password is wrong, decryption fails because the derived key does not match the KDC's key for that principal.

### C2: Why the Service Never Contacts the KDC and What It Would Cost

The service never contacts the KDC during authentication because it already shares a long-term secret with the KDC and can decrypt the incoming service ticket directly to extract the client's session key and identity.

Contacting the KDC on every request would add network latency to every authentication, create a single point of failure/availability dependency on the KDC, and turn the KDC into a heavy performance bottleneck under high service traffic.

### C3: Replay Cache Size, Retention Time, and Load Balancers

* **Cache size:** Stores recent valid entries inside the active replay window so duplicate authenticators can be rejected. Exact entry count depends on request volume during that window.

* **Retention time:** Entries are retained for the clock-skew / replay window in your simulation and pruned once outside the valid timestamp window.

* **Load-balancer question:**A local in-memory replay cache only blocks replays sent to the same server instance. Behind a load balancer, a replayed request can hit another server that does not have it in memory unless all servers share a central cache or route the same client/session to the same server.

---

## 8. Trust Anchors in Part B vs. Part C

In Part B, Alice must trust Bob's authentic public key in advance, so if an attacker compromises that trust anchor by substituting a fake public key or stealing Bob's private key, the attacker can impersonate Bob and perform a Man-in-the-Middle attack on their session. In Part C, Alice and the service did not needs to know each other beforehand because both place advance trust in a shared central authority (the KDC), where each one holds a long-term symmetric secret key. Nevertheless, compromising the KDC allows an attacker to forge valid tickets and impersonate any user or service across the entire network.

---

## 9. LLM Assistant Declaration

* **Tool used:** Google Gemini.
* **Parts assisted:** Used to clarify cryptographic edge cases (such as RSA-PSS padding, safe-prime group bounds, and Kerberos replay-cache behavior), troubleshoot test assertions across Parts A, B, and C, and structure the `README.md` 
* **Changes made:** All generated suggestions, edge-case checks, and explanations were done by myself, verified against the provided protocol specifications and local `pytest` outputs.



