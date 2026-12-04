# Security policy

Cobalt-769 is a research preview for cryptanalysis, interoperability experiments and performance evaluation. The scheme lacks independent cryptanalysis and NIST standardization. Use synthetic or replaceable test data. The lattice attack estimates and the decryption-failure certificate depend on their respective modeling assumptions.

## Threat model

The KEM assumes an authenticated recipient public key, a trusted endpoint and fresh OS entropy. Encoding checks reject malformed and zero keys. An attacker may submit arbitrary ciphertexts. Exact-length ciphertexts that fail verification yield a deterministic pseudorandom shared secret. Applications must authenticate the subsequent traffic. The CLI envelope authenticates each chunk, including its position and final flag. Plaintext sent to stdout can be consumed before the final chunk is checked.

## Timing and secret handling

Expanded-key decapsulation aims to avoid secret-dependent branches, addresses and integer division in the Rust core. Public lengths and public-key encoding checks may fail early. The x86-64 instruction scan covers division in the core, and the timing harness compares valid ciphertexts with one-bit mutations on one host. Compiler changes, dependency code, other targets, power analysis, fault injection and compromised hosts are outside this evidence.

KeyGen retries until a candidate passes its certificate. Expanding the same seed repeats the same draw count and can reveal it through timing. Expand seeds once at trusted import and reuse the resulting key. Store seeds privately and distribute public keys over an authenticated channel.

C callers own their buffers and must synchronize destruction with readers. The Python SDK wipes its ctypes scratch buffers and permits concurrent reads until close starts. Returned immutable Python bytes, compiler temporaries, process dumps and swap can retain secret data. Create fresh handles in child processes after a fork. The NumPy reference is a test oracle with variable-time operations.

## Reporting a vulnerability

Privately contact the maintainer or distributor who supplied this checkout. If the upstream host provides private vulnerability reporting, use that channel. Include the commit, platform, build flags, affected API, expected behavior and a minimal example using disposable data. Keep live keys, messages and confidential traces out of reports. If only a public tracker is available, request a private contact there before sharing details.
