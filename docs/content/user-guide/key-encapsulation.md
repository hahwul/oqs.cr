+++
title = "Key Encapsulation"
description = "Establish a shared secret with ML-KEM"
weight = 2
+++

The recipient generates a key pair and shares the public key. The sender encapsulates a shared secret with that public key and sends the ciphertext to the recipient. The recipient decapsulates it with the secret key.

```crystal
require "oqs"

Oqs::KEM.open(Oqs::KEM::ML_KEM_768) do |kem|
  keys = kem.keypair
  outgoing = kem.encapsulate(keys.public_key)
  recovered = kem.decapsulate(outgoing.ciphertext, keys.secret_key)

  puts Oqs.secure_compare(outgoing.shared_secret, recovered) # => true
ensure
  Oqs.cleanse(keys.secret_key) if keys
  Oqs.cleanse(outgoing.shared_secret) if outgoing
  Oqs.cleanse(recovered) if recovered
end
```

Algorithms with implicit rejection can return a different shared secret for an invalid ciphertext of the correct size. A successful call means liboqs returned a secret.

## Deterministic variants

Pass `seed:` to `keypair` or `encapsulate` to supply all randomness for that operation. Their required lengths are `details.keypair_seed_size` and `details.encapsulation_seed_size`. A zero length indicates that the variant is unavailable. Protect each seed as you would the secret it produces.

See the [KEM API](../../api-reference/kem/) for method signatures and errors.
