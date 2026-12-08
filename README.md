# oqs

`oqs` is a Crystal shard for Open Quantum Safe's liboqs. It exposes key encapsulation mechanisms (KEMs), stateless digital signatures, and utilities for random bytes, buffer cleansing, and constant-time comparison of equal-length buffers.

The API follows the operations in the Go and Rust bindings and uses Crystal's `Bytes`, block-scoped handles, and exceptions. [liboqs-go](https://github.com/open-quantum-safe/liboqs-go) · [liboqs-rust](https://github.com/open-quantum-safe/liboqs-rust)

[Documentation](https://hahwul.github.io/oqs.cr/) covers installation, usage, and the public API.

## Installation

Requires Crystal 1.22.3 or later and a system installation of **liboqs 0.16.x**. The shard uses `pkg-config` to find the library.

On macOS with Homebrew:

```sh
brew install liboqs pkgconf
pkg-config --modversion liboqs
```

Add the shard to your `shard.yml` and run `shards install`.

```yaml
dependencies:
  oqs:
    github: hahwul/oqs.cr
```

To build liboqs from source on macOS or Linux, install a C compiler, CMake, and `pkg-config`, then run:

```sh
git clone --branch 0.16.0 --depth 1 https://github.com/open-quantum-safe/liboqs.git
liboqs_prefix="$PWD/liboqs/install"
cmake -S liboqs -B liboqs/build \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
  -DCMAKE_INSTALL_PREFIX="$liboqs_prefix" -DCMAKE_INSTALL_LIBDIR=lib
cmake --build liboqs/build --parallel
cmake --install liboqs/build
export PKG_CONFIG_PATH="$liboqs_prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
pkg-config --modversion liboqs
```

If the prefix contains spaces, quote the library and include paths in the locally installed pkg-config file.

```sh
liboqs_pc="$liboqs_prefix/lib/pkgconfig/liboqs.pc"
sed 's/-L\${libdir}/-L"${libdir}"/; s/-I\${includedir}/-I"${includedir}"/' \
  "$liboqs_pc" > "$liboqs_pc.tmp" && mv "$liboqs_pc.tmp" "$liboqs_pc"
```

For a custom shared install, pass `--link-flags="-Wl,-rpath,\"$liboqs_prefix/lib\""` to `crystal run`, `crystal build`, or `crystal spec` so the dynamic loader can find liboqs at runtime.

If your liboqs installation provides only a static archive (`liboqs.a`), pass `--link-flags="$(pkg-config --static --libs liboqs)"` to the Crystal command. This includes private dependencies such as OpenSSL that Crystal's default pkg-config lookup omits.

## Key encapsulation

```crystal
require "oqs"

Oqs::KEM.open(Oqs::KEM::ML_KEM_768) do |kem|
  recipient = kem.keypair
  outgoing = kem.encapsulate(recipient.public_key)
  recovered = kem.decapsulate(outgoing.ciphertext, recipient.secret_key)

  puts Oqs.secure_compare(outgoing.shared_secret, recovered) # => true
ensure
  Oqs.cleanse(recipient.secret_key) if recipient
  Oqs.cleanse(outgoing.shared_secret) if outgoing
  Oqs.cleanse(recovered) if recovered
end
```

The ciphertext is sent to the recipient, who recovers the shared secret with their secret key. `keypair(seed: ...)` and `encapsulate(public_key, seed: ...)` use the deterministic variants where available. Query `details.keypair_seed_size` and `details.encapsulation_seed_size` for the required sizes. A size of zero means the variant is unavailable. An explicit seed supplies all randomness for that operation. Use fresh `Oqs.random_bytes` seeds when you need independent outputs, and protect each seed as you would the secret it produces. Algorithms with implicit rejection can return a different shared secret for an invalid ciphertext of the correct size.

## Digital signatures

```crystal
require "oqs"

Oqs::Signature.open(Oqs::Signature::ML_DSA_44) do |scheme|
  keys = scheme.keypair
  message = "Release metadata"
  signature = scheme.sign(message, keys.secret_key, context: "my-app/v1")

  puts scheme.verify(message, signature, keys.public_key, context: "my-app/v1") # => true
ensure
  Oqs.cleanse(keys.secret_key) if keys
end
```

Messages and contexts accept `String` or `Bytes`. An empty message is valid. A non-empty context requires `scheme.supports_context?` and is limited to 255 bytes. Supply the same context when verifying. The returned signature contains the actual encoded bytes.

## Algorithms and resource ownership

- `Oqs::KEM.enabled_algorithms` and `Oqs::Signature.enabled_algorithms` return identifiers available in the linked build. `supported_algorithms` includes algorithms the library knows about even when compiled out. Both classes also provide `enabled?` and `supported?`.
- Each instance exposes `details` with its canonical name, upstream algorithm version, claimed NIST security level, and buffer sizes.
- `open` closes the native handle when its block exits. With `new`, use `close` when finished. Handles support concurrent operations. Closing a handle rejects new operations and waits for active calls to finish. Keep input buffers unchanged until their calls return, and wipe writable secret keys, seeds, and shared secrets after their last use with `Oqs.cleanse`.
- On a `Thread` that has used liboqs, call `Oqs.thread_stop` after its last liboqs operation and before the thread exits, preferably in an `ensure` block. This releases thread-local OpenSSL state when liboqs uses OpenSSL.
- `KeyPair#==` and `KEM::Encapsulation#==` compare their secret fields with `Oqs.secure_compare`. Use `Oqs.secure_compare` directly for standalone secret buffers of equal length.
- Unknown or disabled algorithm names raise `Oqs::UnsupportedAlgorithmError`. Incorrectly sized keys, seeds, and KEM ciphertexts raise `ArgumentError` for supported operations. Non-empty slices with a null backing pointer also raise `ArgumentError`. If you create a slice from a raw pointer, keep its storage valid for the call. Signature verification returns `false` for invalid signatures, including empty or oversized signatures.

## Development

The specs use liboqs with ML-KEM-768 and ML-DSA-44 enabled. Additional specs cover variable-length Falcon-512 signatures and FrodoKEM-640-AES when those algorithms are enabled.

```sh
crystal tool format --check src spec
crystal spec
crystal docs --output=api-docs
```

Run the full enabled-algorithm matrix when changing the native bindings or
algorithm dispatch. This takes longer than the default specs.

```sh
OQS_FULL_MATRIX=1 crystal spec spec/algorithm_matrix_spec.cr
```

Exercise malformed native inputs with a reproducible mutation seed. Set
`OQS_MUTATION_SEED` to vary the input stream and `OQS_MUTATION_ITERATIONS` to
extend the run. CI also runs this spec against an ASan/UBSan-instrumented
liboqs build; the Crystal runtime itself is not instrumented.

```sh
OQS_MUTATION_STRESS=1 OQS_MUTATION_ITERATIONS=10000 crystal spec spec/input_mutation_spec.cr
```

The documentation site lives in [`docs/`](docs/). Run `hwaro serve` from that directory for local editing. The Hwaro workflow publishes documentation changes on `main` to `gh-pages` and uses the configured Pages custom domain on subsequent deployments.

Released under the [MIT license](LICENSE).
