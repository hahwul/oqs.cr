+++
title = "Utilities and Errors"
description = "Random bytes, buffer cleansing, constant-time comparison, and error types"
weight = 3
+++

| Method | Behavior |
| --- | --- |
| `Oqs.liboqs_version` | Returns the version of the linked native library |
| `Oqs.random_bytes(size)` | Allocates and returns cryptographically random bytes |
| `Oqs.random_bytes!(buffer)` | Fills and returns the supplied writable `Bytes` |
| `Oqs.cleanse(buffer)` | Clears a writable `Bytes` in place |
| `Oqs.secure_compare(a, b)` | Compares equal-length buffers in constant time and returns `false` for different lengths |
| `Oqs.thread_stop` | Releases liboqs thread-local state on the calling thread |

`random_bytes` accepts sizes from zero to `Int32::MAX`. `random_bytes!` and `cleanse` raise `ArgumentError` on read-only buffers.

`Oqs::KeyPair` and `Oqs::KEM::Encapsulation` redact their secret fields in `inspect`. Their equality methods compare the secret fields with `Oqs.secure_compare`. Their hashes use the public key or ciphertext.

## Errors

| Error | When it is raised |
| --- | --- |
| `Oqs::LibraryVersionError` | A handle requires a compatible liboqs 0.16.x build |
| `Oqs::UnsupportedAlgorithmError` | The algorithm is unknown or disabled |
| `Oqs::UnsupportedOperationError` | The algorithm lacks the requested variant or context support |
| `Oqs::ClosedError` | An operation was requested on a closed handle |
| `Oqs::OperationError` | A native allocation or operation failed. Read `status` for the native error code |
| `ArgumentError` | A buffer has an invalid size or backing pointer, a writable buffer is required, or a context exceeds its size limit |
