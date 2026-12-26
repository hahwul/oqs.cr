# Changelog

## v0.2.0

- Added block-scoped `with_keypair`, `with_encapsulation`, `with_decapsulation` and `with_random_bytes` helpers that wipe secrets when the block exits.
- Fixed native handle cleanup and cleared partial keys, signatures and temporary buffers on failures.
- Reduced allocation and lookup costs in the algorithm catalog.

## v0.1.0

- Initial Crystal bindings for liboqs key encapsulation and signatures.
