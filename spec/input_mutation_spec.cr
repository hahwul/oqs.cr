require "./spec_helper"
require "random/pcg32"

# Set OQS_MUTATION_STRESS=1 to exercise native parsers with reproducible inputs.
if ENV["OQS_MUTATION_STRESS"]? == "1"
  describe "native input mutation stress" do
    iterations = ENV["OQS_MUTATION_ITERATIONS"]?.try(&.to_i) || 1_000
    seed = ENV["OQS_MUTATION_SEED"]?.try(&.to_u64) || 0x4f5153_u64
    raise ArgumentError.new("OQS_MUTATION_ITERATIONS must be positive") unless iterations > 0

    it "handles random and mutated ML-KEM-768 inputs" do
      Oqs::KEM.open(Oqs::KEM::ML_KEM_768) do |kem|
        pair = kem.keypair
        reference = kem.encapsulate(pair.public_key)
        rng = Random::PCG32.new(seed)

        iterations.times do
          ciphertext = Bytes.new(kem.details.ciphertext_size) { rng.rand(256).to_u8 }
          recovered = nil.as(Bytes?)
          begin
            recovered = kem.decapsulate(ciphertext, pair.secret_key)
            recovered.size.should eq(kem.details.shared_secret_size)
          rescue Oqs::OperationError
          ensure
            Oqs.cleanse(recovered) if recovered
          end

          public_key = pair.public_key.dup
          public_key[rng.rand(public_key.size)] ^= (1 << rng.rand(8)).to_u8
          result = nil.as(Oqs::KEM::Encapsulation?)
          begin
            result = kem.encapsulate(public_key)
            result.ciphertext.size.should eq(kem.details.ciphertext_size)
          rescue Oqs::OperationError
          ensure
            Oqs.cleanse(result.shared_secret) if result
          end

          secret_key = pair.secret_key.dup
          secret_key[rng.rand(secret_key.size)] ^= (1 << rng.rand(8)).to_u8
          recovered = nil
          begin
            recovered = kem.decapsulate(reference.ciphertext, secret_key)
            recovered.size.should eq(kem.details.shared_secret_size)
          rescue Oqs::OperationError
          ensure
            Oqs.cleanse(recovered) if recovered
            Oqs.cleanse(secret_key)
          end
        end
      ensure
        Oqs.cleanse(pair.secret_key) if pair
        Oqs.cleanse(reference.shared_secret) if reference
      end
    end

    it "rejects random ML-DSA-44 signatures, keys, messages, and contexts" do
      Oqs::Signature.open(Oqs::Signature::ML_DSA_44) do |scheme|
        pair = scheme.keypair
        message = Bytes[0, 255, 1]
        context = Bytes[0, 1]
        signature = scheme.sign(message, pair.secret_key, context: context)
        scheme.verify(message, signature, pair.public_key, context: context).should be_true
        rng = Random::PCG32.new(seed ^ 0x534947_u64)

        iterations.times do
          random_signature = Bytes.new(signature.size) { rng.rand(256).to_u8 }
          scheme.verify(message, random_signature, pair.public_key, context: context).should be_false

          random_public_key = Bytes.new(pair.public_key.size) { rng.rand(256).to_u8 }
          scheme.verify(message, signature, random_public_key, context: context).should be_false

          wrong_message = Bytes[1, rng.rand(256).to_u8, rng.rand(256).to_u8]
          scheme.verify(wrong_message, signature, pair.public_key, context: context).should be_false

          wrong_context = Bytes[1, rng.rand(256).to_u8]
          scheme.verify(message, signature, pair.public_key, context: wrong_context).should be_false

          truncated = signature[0, rng.rand(signature.size)]
          scheme.verify(message, truncated, pair.public_key, context: context).should be_false
        end
      ensure
        Oqs.cleanse(pair.secret_key) if pair
      end
    end
  end
end
