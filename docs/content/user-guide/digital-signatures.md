+++
title = "Digital Signatures"
description = "Sign a message and verify it with a public key"
weight = 3
+++

Generate a key pair, keep the secret key with the signer, and give verifiers the public key. Verify the signature over the original message bytes.

```crystal
require "oqs"

Oqs::Signature.open(Oqs::Signature::ML_DSA_44) do |scheme|
  keys = scheme.keypair
  message = "Release metadata"
  context = "my-app/v1"
  signature = scheme.sign(message, keys.secret_key, context: context)

  puts scheme.verify(message, signature, keys.public_key, context: context) # => true
ensure
  Oqs.cleanse(keys.secret_key) if keys
end
```

Messages and contexts accept `String` or `Bytes`. Empty messages are valid. When `supports_context?` is true, you can pass a non-empty context of up to 255 bytes. The signer and verifier must use the same context.

See the [signature API](../../api-reference/signature/) for verification outcomes and size constraints.
