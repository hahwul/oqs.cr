+++
title = "Getting Started"
description = "Install the native library and add the Crystal shard"
weight = 1
+++

## Install liboqs

Install Crystal 1.22.3 or later, Shards, and liboqs 0.16.x. The Crystal linker uses `pkg-config` to find liboqs.

On macOS, Homebrew can install the native tools and library. Check that it provides a compatible version.

```sh
brew install liboqs pkgconf
pkg-config --modversion liboqs
```

On Linux or macOS, the [source build instructions](https://github.com/hahwul/oqs.cr#installation) cover building liboqs 0.16.0 and finding it from a custom prefix.

## Add the shard

Add this dependency to your application's `shard.yml`, then run `shards install`.

```yaml
dependencies:
  oqs:
    github: hahwul/oqs.cr
```

Check which library and algorithms your application can use.

```crystal
require "oqs"

puts Oqs.liboqs_version
puts Oqs::KEM.enabled_algorithms.join(", ")
puts Oqs::Signature.enabled_algorithms.join(", ")
```

The examples use `ML-KEM-768` and `ML-DSA-44`. Enable them when building a minimal liboqs.
