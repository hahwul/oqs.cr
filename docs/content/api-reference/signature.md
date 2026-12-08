+++
title = "Oqs::Signature"
description = "Stateless signature generation and verification"
weight = 2
+++

Discover algorithms with `Oqs::Signature.supported_algorithms` and `Oqs::Signature.enabled_algorithms`. The first lists the identifiers known to liboqs, and the second lists the algorithms compiled into the linked build. `supported?(name)`, `enabled?(name)`, `new(name)`, and `open(name) { |scheme| ... }` accept ASCII case variants.

| Method | Result |
| --- | --- |
| `keypair` | An `Oqs::KeyPair` with `public_key` and `secret_key` |
| `sign(message, secret_key, context: "")` | The actual encoded signature as `Bytes` |
| `verify(message, signature, public_key, context: "")` | Whether the signature authenticates the message |
| `supports_context?` | Whether the algorithm accepts a non-empty context |
| `details` | Algorithm name, version, claimed NIST security level, capability flags, and buffer sizes |
| `close`, `closed?` | Release the handle or query its closed state |

`details.signature_size` is the maximum encoded size. `verify` returns `false` for invalid signatures, including empty signatures and signatures above this limit. Incorrectly sized keys raise `ArgumentError`. A non-empty context for an algorithm without context support raises `Oqs::UnsupportedOperationError`. Supported contexts are limited to 255 bytes.

An unknown or disabled algorithm raises `Oqs::UnsupportedAlgorithmError`. A failed signing or key generation operation raises `Oqs::OperationError` with the native status code. See the [digital signatures guide](../../user-guide/digital-signatures/) for a complete example.
