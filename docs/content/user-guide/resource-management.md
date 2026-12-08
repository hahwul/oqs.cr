+++
title = "Handles and Secret Buffers"
description = "Manage liboqs handles, thread state, and secret buffers"
weight = 4
+++

## Handle lifetime

`Oqs::KEM.open` and `Oqs::Signature.open` close the handle when the block exits, including when it raises. If you construct a handle with `new`, call `close` in an `ensure` block.

Handles support concurrent calls. Closing waits for active operations and rejects new ones with `Oqs::ClosedError`. Keep each input buffer unchanged until its call returns. For a slice created from a raw pointer, keep the backing storage valid for the entire call.

After a `Thread` finishes all liboqs operations, call `Oqs.thread_stop` on that thread before it exits, preferably from its `ensure` block. This releases thread-local OpenSSL state when liboqs uses OpenSSL.

## Secret buffers

The caller owns generated secret keys and shared secrets. Clear writable secret buffers and seeds after their last use with `Oqs.cleanse`. Use `Oqs.secure_compare` to compare equal-length secrets in constant time. See the [utility methods](../../api-reference/utilities/) for supported buffers.
