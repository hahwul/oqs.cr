+++
title = "Oqs::KEM"
description = "Key generation, encapsulation, and decapsulation"
weight = 1
+++

Discover algorithms with `Oqs::KEM.supported_algorithms` and `Oqs::KEM.enabled_algorithms`. The first lists the identifiers known to liboqs, and the second lists the algorithms compiled into the linked build. `supported?(name)`, `enabled?(name)`, `new(name)`, and `open(name) { |kem| ... }` accept ASCII case variants.

| Method | Result |
| --- | --- |
| `keypair(seed: nil)` | An `Oqs::KeyPair` with `public_key` and `secret_key` |
| `encapsulate(public_key, seed: nil)` | An `Oqs::KEM::Encapsulation` with `ciphertext` and `shared_secret` |
| `decapsulate(ciphertext, secret_key)` | The recovered shared secret as `Bytes` |
| `details` | Algorithm name, version, claimed NIST security level, IND-CCA flag, and buffer sizes |
| `close`, `closed?` | Release the handle or query its closed state |

Keys and ciphertexts must match their sizes in `details`. For deterministic variants, pass seed bytes matching `keypair_seed_size` or `encapsulation_seed_size`. Passing a seed for an unavailable variant raises `Oqs::UnsupportedOperationError`. An invalid size raises `ArgumentError`.

An unknown or disabled algorithm raises `Oqs::UnsupportedAlgorithmError`. A failed liboqs operation raises `Oqs::OperationError` with the native status code. See the [key encapsulation guide](../../user-guide/key-encapsulation/) for a complete exchange.
