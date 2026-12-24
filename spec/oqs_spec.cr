require "./spec_helper"
require "digest/sha256"

private class ObservedKEM < Oqs::KEM
  getter details_reads = 0

  def details : Oqs::KEM::Details
    @details_reads += 1
    super
  end
end

private class ObservedSignature < Oqs::Signature
  getter details_reads = 0
  getter context_reads = 0

  def details : Oqs::Signature::Details
    @details_reads += 1
    super
  end

  def supports_context? : Bool
    @context_reads += 1
    super
  end
end

describe Oqs do
  it "reports the linked library version" do
    Oqs.liboqs_version.should start_with("0.16.")
  end

  it "generates random bytes and fills mutable buffers" do
    first = Oqs.random_bytes(32)
    second = Bytes.new(32)
    Oqs.random_bytes!(second).to_unsafe.should eq(second.to_unsafe)
    Oqs.secure_compare(first, second).should be_false
    Oqs.random_bytes(0).should be_empty
    expect_raises(ArgumentError) { Oqs.random_bytes(-1) }
    expect_raises(ArgumentError) { Oqs.random_bytes!("read-only".to_slice) }
  end

  it "compares and wipes buffers without writing to read-only memory" do
    original = Bytes[1, 2, 3]
    copy = original.dup
    Oqs.secure_compare(original, copy).should be_true
    Oqs.cleanse(copy[1, 2])
    copy.should eq(Bytes[1, 0, 0])
    Oqs.secure_compare(original, copy).should be_false
    Oqs.secure_compare(original, copy[0, 1]).should be_false
    Oqs.secure_compare(Bytes.empty, Bytes.empty).should be_true
    expect_raises(ArgumentError) { Oqs.cleanse("read-only".to_slice) }
  end

  it "rejects invalid pointer-backed slices and accepts empty slices" do
    null_buffer = Bytes.new(Pointer(UInt8).null, 1)
    negative_size = Bytes.new(Pointer(UInt8).null, -1)
    expect_raises(ArgumentError) { Oqs.random_bytes!(null_buffer) }
    expect_raises(ArgumentError) { Oqs.cleanse(negative_size) }
    expect_raises(ArgumentError) { Oqs.secure_compare(Bytes[0], null_buffer) }
    expect_raises(ArgumentError, /first buffer/) { Oqs.secure_compare(null_buffer, Bytes.empty) }
    expect_raises(ArgumentError, /second buffer/) { Oqs.secure_compare(Bytes.empty, null_buffer) }
    expect_raises(ArgumentError, /first buffer/) { Oqs.secure_compare(negative_size, Bytes.empty) }
    Oqs.random_bytes!(Bytes.empty).should be_empty
    Oqs.cleanse(Bytes.empty)
  end

  it "redacts secrets when inspecting result records" do
    pair = Oqs::KeyPair.new(Bytes[1], Bytes[123])
    result = Oqs::KEM::Encapsulation.new(Bytes[1], Bytes[123])
    pair.inspect.should contain("secret_key: [redacted]")
    result.inspect.should contain("shared_secret: [redacted]")
  end

  it "compares secret-bearing records correctly" do
    pair = Oqs::KeyPair.new(Bytes[1], Bytes[2, 3])
    pair.should eq(Oqs::KeyPair.new(Bytes[1], Bytes[2, 3]))
    pair.should_not eq(Oqs::KeyPair.new(Bytes[0], Bytes[2, 3]))
    pair.should_not eq(Oqs::KeyPair.new(Bytes[1], Bytes[2, 4]))

    result = Oqs::KEM::Encapsulation.new(Bytes[1], Bytes[2, 3])
    result.should eq(Oqs::KEM::Encapsulation.new(Bytes[1], Bytes[2, 3]))
    result.should_not eq(Oqs::KEM::Encapsulation.new(Bytes[0], Bytes[2, 3]))
    result.should_not eq(Oqs::KEM::Encapsulation.new(Bytes[1], Bytes[2, 4]))
  end

  it "hashes secret-bearing records using only their public fields" do
    pair = Oqs::KeyPair.new(Bytes[1], Bytes[2, 3])
    other_pair = pair.copy_with(secret_key: Bytes[2, 4])
    pair.hash.should eq(other_pair.hash)
    {pair => 1, other_pair => 2}[pair.clone].should eq(1)

    result = Oqs::KEM::Encapsulation.new(Bytes[1], Bytes[2, 3])
    other_result = result.copy_with(shared_secret: Bytes[2, 4])
    result.hash.should eq(other_result.hash)
    {result => 1, other_result => 2}[result.clone].should eq(1)
  end
end

describe "algorithm catalogs" do
  it "returns independent arrays and accepts ASCII case variants" do
    {Oqs::KEM, Oqs::Signature}.each do |family|
      supported = family.supported_algorithms
      enabled = family.enabled_algorithms
      family.supported_algorithms.clear
      family.enabled_algorithms.clear
      family.supported_algorithms.should eq(supported)
      family.enabled_algorithms.should eq(enabled)

      enabled.each do |name|
        family.supported?(name.downcase).should be_true
        family.enabled?(name.upcase).should be_true
      end
      family.supported?("non-ASCII-₀").should be_false
      family.supported?(String.new(Bytes[0xff])).should be_false
      family.supported?(enabled.first + "\0").should be_false
    end
  end

  if ENV["OQS_EXPECT_MINIMAL"]? == "1"
    it "keeps known but disabled algorithms unavailable in a minimal build" do
      Oqs::KEM.enabled_algorithms.should eq([Oqs::KEM::ML_KEM_768])
      Oqs::Signature.enabled_algorithms.should eq([Oqs::Signature::ML_DSA_44])

      {Oqs::KEM, Oqs::Signature}.each do |family|
        name = family.supported_algorithms.find { |algorithm| !family.enabled?(algorithm) } || raise "no disabled algorithm"
        family.supported?(name).should be_true
        expect_raises(Oqs::UnsupportedAlgorithmError) { family.new(name) }
      end
    end
  end
end

describe Oqs::KEM do
  it "uses its native metadata without calling an overridden reader" do
    ObservedKEM.open(Oqs::KEM::ML_KEM_768) do |kem|
      pair = kem.keypair
      result = kem.encapsulate(pair.public_key)
      recovered = kem.decapsulate(result.ciphertext, pair.secret_key)
      Oqs.secure_compare(recovered, result.shared_secret).should be_true
      kem.details_reads.should eq(0)
    ensure
      Oqs.cleanse(pair.secret_key) if pair
      Oqs.cleanse(result.shared_secret) if result
      Oqs.cleanse(recovered) if recovered
    end
  end

  it "discovers algorithms and rejects names that cannot be opened" do
    Oqs::KEM.supported_algorithms.should contain(Oqs::KEM::ML_KEM_768)
    Oqs::KEM.enabled_algorithms.should contain(Oqs::KEM::ML_KEM_768)
    Oqs::KEM.supported?("ml-kem-768").should be_true
    Oqs::KEM.enabled?("ml-kem-768").should be_true
    Oqs::KEM.supported?("unknown").should be_false
    Oqs::KEM.enabled?("ML-KEM-768\0invalid").should be_false
    expect_raises(Oqs::UnsupportedAlgorithmError) { Oqs::KEM.new("unknown") }
    Oqs::KEM.open("mL-keM-768", &.details.name).should eq(Oqs::KEM::ML_KEM_768)

    if disabled = Oqs::KEM.supported_algorithms.find { |name| !Oqs::KEM.enabled?(name) }
      Oqs::KEM.supported?(disabled).should be_true
      expect_raises(Oqs::UnsupportedAlgorithmError) { Oqs::KEM.new(disabled) }
    end
  end

  it "encapsulates and decapsulates between independent handles" do
    Oqs::KEM.open(Oqs::KEM::ML_KEM_768) do |recipient|
      recipient.details.name.should eq("ML-KEM-768")
      recipient.details.claimed_nist_level.should eq(3)
      recipient.details.ind_cca.should be_true
      pair = recipient.keypair
      pair.public_key.size.should eq(1184)
      pair.secret_key.size.should eq(2400)

      Oqs::KEM.open(Oqs::KEM::ML_KEM_768) do |sender|
        result = sender.encapsulate(pair.public_key)
        result.ciphertext.size.should eq(1088)
        result.shared_secret.size.should eq(32)
        recipient.decapsulate(result.ciphertext, pair.secret_key).should eq(result.shared_secret)

        result.ciphertext[0] ^= 1_u8
        recipient.decapsulate(result.ciphertext, pair.secret_key).should_not eq(result.shared_secret)
      end
    end
  end

  it "checks seed sizes and reproduces deterministic outputs" do
    Oqs::KEM.open(Oqs::KEM::ML_KEM_768) do |kem|
      key_seed = Bytes.new(kem.details.keypair_seed_size, 7_u8)
      encapsulation_seed = Bytes.new(kem.details.encapsulation_seed_size, 13_u8)
      pair = kem.keypair(seed: key_seed)
      result = kem.encapsulate(pair.public_key, seed: encapsulation_seed)

      pair.should eq(kem.keypair(seed: key_seed))
      result.should eq(kem.encapsulate(pair.public_key, seed: encapsulation_seed))
      kem.decapsulate(result.ciphertext, pair.secret_key).should eq(result.shared_secret)
      # Reference outputs from the liboqs 0.16.0 C API with these fixed seeds.
      Digest::SHA256.hexdigest(pair.public_key).should eq("c12e9e39db6758fc2ba63a638785b04f8efe3d7df23ba09803b4e39ba2fbc707")
      Digest::SHA256.hexdigest(pair.secret_key).should eq("fa1a6e96a5d916dc57c6df997a16962bb066f918fbcadf75204b30e62ff7fad0")
      Digest::SHA256.hexdigest(result.ciphertext).should eq("965400780370b76f6769104a12aa9b7a12dfe123d21f733a5759135d6697d3d0")
      Digest::SHA256.hexdigest(result.shared_secret).should eq("41f0a74a59c862470dd46fcd3601a2c3983607d61c77c37d5df8b0351bf5d017")
      expect_raises(ArgumentError) { kem.keypair(seed: Bytes.empty) }
      expect_raises(ArgumentError) { kem.encapsulate(pair.public_key, seed: Bytes.empty) }
    end
  end

  if Oqs::KEM.enabled?("FrodoKEM-640-AES")
    it "rejects seeded operations on a KEM without deterministic variants" do
      Oqs::KEM.open("FrodoKEM-640-AES") do |kem|
        kem.details.keypair_seed_size.should eq(0)
        kem.details.encapsulation_seed_size.should eq(0)
        expect_raises(Oqs::UnsupportedOperationError) { kem.keypair(seed: Bytes.empty) }

        pair = kem.keypair
        expect_raises(Oqs::UnsupportedOperationError) { kem.encapsulate(pair.public_key, seed: Bytes.empty) }
        result = kem.encapsulate(pair.public_key)
        kem.decapsulate(result.ciphertext, pair.secret_key).should eq(result.shared_secret)
      end
    end
  end

  it "rejects malformed buffers before calling liboqs" do
    Oqs::KEM.open(Oqs::KEM::ML_KEM_768) do |kem|
      pair = kem.keypair
      expect_raises(ArgumentError, /public key/) { kem.encapsulate(Bytes.empty) }
      expect_raises(ArgumentError, /ciphertext/) { kem.decapsulate(Bytes.empty, pair.secret_key) }
      ciphertext = kem.encapsulate(pair.public_key).ciphertext
      expect_raises(ArgumentError, /secret key/) { kem.decapsulate(ciphertext, Bytes.empty) }

      null_public_key = Bytes.new(Pointer(UInt8).null, kem.details.public_key_size)
      null_seed = Bytes.new(Pointer(UInt8).null, kem.details.keypair_seed_size)
      expect_raises(ArgumentError, /public key/) { kem.encapsulate(null_public_key) }
      expect_raises(ArgumentError, /seed/) { kem.keypair(seed: null_seed) }
    end
  end

  it "returns the block value and closes the instance when the block exits" do
    kem = Oqs::KEM.open(Oqs::KEM::ML_KEM_768) { |handle| handle }
    kem.closed?.should be_true
    kem.close
    expect_raises(Oqs::ClosedError) { kem.keypair }
  end
end

describe Oqs::Signature do
  it "uses its native metadata without calling overridden readers" do
    ObservedSignature.open(Oqs::Signature::ML_DSA_44) do |scheme|
      pair = scheme.keypair
      signature = scheme.sign("message", pair.secret_key, context: "example")
      scheme.verify("message", signature, pair.public_key, context: "example").should be_true
      scheme.details_reads.should eq(0)
      scheme.context_reads.should eq(0)
    ensure
      Oqs.cleanse(pair.secret_key) if pair
    end
  end

  it "discovers available signature algorithms" do
    Oqs::Signature.supported_algorithms.should contain(Oqs::Signature::ML_DSA_44)
    Oqs::Signature.enabled_algorithms.should contain(Oqs::Signature::ML_DSA_44)
    Oqs::Signature.supported?("ml-dsa-44").should be_true
    Oqs::Signature.enabled?("ML-DSA-44\0invalid").should be_false
    expect_raises(Oqs::UnsupportedAlgorithmError) { Oqs::Signature.new("unknown") }
    Oqs::Signature.open("mL-dSa-44", &.details.name).should eq(Oqs::Signature::ML_DSA_44)
  end

  it "signs and verifies messages and rejects modified or malformed signatures" do
    Oqs::Signature.open(Oqs::Signature::ML_DSA_44) do |scheme|
      pair = scheme.keypair
      pair.public_key.size.should eq(1312)
      pair.secret_key.size.should eq(2560)

      signature = scheme.sign("message", pair.secret_key)
      signature.size.should eq(2420)
      scheme.verify("message", signature, pair.public_key).should be_true
      scheme.verify("modified", signature, pair.public_key).should be_false
      scheme.verify("message", signature[0, 1], pair.public_key).should be_false
      scheme.verify("message", Bytes.empty, pair.public_key).should be_false
      scheme.verify("message", Bytes.new(signature.size + 1), pair.public_key).should be_false
      signature[0] ^= 1_u8
      scheme.verify("message", signature, pair.public_key).should be_false

      expect_raises(ArgumentError, /secret key/) { scheme.sign("message", Bytes.empty) }
      expect_raises(ArgumentError, /public key/) { scheme.verify("message", signature, Bytes.empty) }
    end
  end

  it "accepts an empty message and binds the signature to the binary context" do
    Oqs::Signature.open(Oqs::Signature::ML_DSA_44) do |scheme|
      scheme.supports_context?.should be_true
      pair = scheme.keypair
      context = Bytes[42, 0, 255]
      signature = scheme.sign(Bytes.empty, pair.secret_key, context: context)
      scheme.verify("", signature, pair.public_key, context: context).should be_true
      scheme.verify("", signature, pair.public_key, context: "wrong").should be_false
      scheme.verify("", signature, pair.public_key).should be_false

      max_context = Bytes.new(255, 42_u8)
      signature = scheme.sign("", pair.secret_key, context: max_context)
      scheme.verify("", signature, pair.public_key, context: max_context).should be_true
      expect_raises(ArgumentError, /context/) do
        scheme.sign("", pair.secret_key, context: Bytes.new(256))
      end
    end
  end

  it "rejects invalid storage for native signing and verification inputs" do
    Oqs::Signature.open(Oqs::Signature::ML_DSA_44) do |scheme|
      pair = scheme.keypair
      signature = scheme.sign("message", pair.secret_key)
      null_input = Bytes.new(Pointer(UInt8).null, 1)

      expect_raises(ArgumentError, /message/) { scheme.sign(null_input, pair.secret_key) }
      expect_raises(ArgumentError, /signature/) { scheme.verify("message", null_input, pair.public_key) }
      expect_raises(ArgumentError, /context/) do
        scheme.verify("message", signature, pair.public_key, context: null_input)
      end
    end
  end

  if Oqs::Signature.enabled?("Falcon-512")
    it "supports variable-length signatures for algorithms without contexts" do
      Oqs::Signature.open("Falcon-512") do |scheme|
        scheme.supports_context?.should be_false
        pair = scheme.keypair
        signature = scheme.sign("message", pair.secret_key)
        signature.size.should be <= scheme.details.signature_size
        scheme.verify("message", signature, pair.public_key).should be_true
        expect_raises(Oqs::UnsupportedOperationError) do
          scheme.sign("message", pair.secret_key, context: "unsupported")
        end
      end
    end

    it "reports a native signing failure for an invalid secret key" do
      Oqs::Signature.open("Falcon-512") do |scheme|
        expect_raises(Oqs::OperationError, /signing failed/) do
          scheme.sign("message", Bytes.new(scheme.details.secret_key_size))
        end
      end
    end
  end

  it "closes the handle when a block raises" do
    captured = nil
    expect_raises(ArgumentError, "block failure") do
      Oqs::Signature.open(Oqs::Signature::ML_DSA_44) do |scheme|
        captured = scheme
        raise ArgumentError.new("block failure")
      end
    end
    scheme = captured || raise "signature block did not run"
    scheme.closed?.should be_true
    expect_raises(Oqs::ClosedError) { scheme.keypair }
  end
end

describe "Scoped key pairs" do
  it "wipes secret storage on success and failure while preserving the block result" do
    {Oqs::KEM, Oqs::Signature}.each do |family|
      family.open(family.enabled_algorithms.first) do |algorithm|
        secret = Bytes.empty
        result = algorithm.with_keypair do |pair|
          secret = pair.secret_key
          secret.fill(42_u8)
          :done
        end
        result.should eq(:done)
        secret.should_not be_empty
        secret.all?(&.zero?).should be_true

        expect_raises(ArgumentError, "block failed") do
          algorithm.with_keypair do |pair|
            secret = pair.secret_key
            secret.fill(42_u8)
            raise ArgumentError.new("block failed")
          end
        end
        secret.all?(&.zero?).should be_true
      end
    end
  end
end

describe "Scoped encapsulation" do
  it "clears only the shared secret on return and exception" do
    Oqs::KEM.open(Oqs::KEM::ML_KEM_768) do |kem|
      kem.with_keypair do |pair|
        secret = Bytes.empty
        ciphertext = kem.with_encapsulation(pair.public_key) do |result|
          secret = result.shared_secret
          secret.fill(42_u8)
          result.ciphertext
        end
        ciphertext.size.should eq(kem.details.ciphertext_size)
        secret.size.should eq(kem.details.shared_secret_size)
        secret.all?(&.zero?).should be_true
        expect_raises(ArgumentError, "stop") do
          kem.with_encapsulation(pair.public_key) do |result|
            secret = result.shared_secret
            secret.fill(42_u8)
            raise ArgumentError.new("stop")
          end
        end
        secret.all?(&.zero?).should be_true
      end
    end
  end
end

describe "Scoped decapsulation" do
  it "clears the recovered secret and leaves caller buffers usable" do
    Oqs::KEM.open(Oqs::KEM::ML_KEM_768) do |kem|
      kem.with_keypair do |pair|
        kem.with_encapsulation(pair.public_key) do |result|
          saved = Bytes.empty
          ok = kem.with_decapsulation(result.ciphertext, pair.secret_key) do |secret|
            saved = secret
            Oqs.secure_compare(secret, result.shared_secret)
          end
          ok.should be_true
          saved.size.should eq(kem.details.shared_secret_size)
          saved.all?(&.zero?).should be_true
          expect_raises(ArgumentError, "stop") do
            kem.with_decapsulation(result.ciphertext, pair.secret_key) do |secret|
              Oqs.secure_compare(secret, result.shared_secret).should be_true
              saved = secret
              saved.fill(42_u8)
              raise ArgumentError.new("stop")
            end
          end
          saved.all?(&.zero?).should be_true
        end
      end
    end
  end
end

describe "Scoped random bytes" do
  it "clears temporary storage on success and exceptions" do
    saved = Bytes.empty
    result = Oqs.with_random_bytes(3) do |bytes|
      saved = bytes
      bytes.fill(7_u8)
      :done
    end
    result.should eq(:done)
    saved.should eq(Bytes[0, 0, 0])
    expect_raises(ArgumentError, "interrupted") do
      Oqs.with_random_bytes(2) do |bytes|
        saved = bytes
        bytes.fill(8_u8)
        raise ArgumentError.new("interrupted")
      end
    end
    saved.should eq(Bytes[0, 0])
    Oqs.with_random_bytes(0, &.empty?).should be_true
    expect_raises(ArgumentError) { Oqs.with_random_bytes(-1) { fail "unexpected block" } }
  end
end
