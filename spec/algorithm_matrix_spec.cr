require "./spec_helper"

# Run with OQS_FULL_MATRIX=1 to exercise every algorithm enabled in liboqs.
if ENV["OQS_FULL_MATRIX"]? == "1"
  describe "enabled algorithm matrix" do
    Oqs::KEM.enabled_algorithms.each do |algorithm|
      it "round trips #{algorithm}" do
        Oqs::KEM.open(algorithm) do |kem|
          pair = kem.keypair
          result = kem.encapsulate(pair.public_key)
          recovered = kem.decapsulate(result.ciphertext, pair.secret_key)
          Oqs.secure_compare(result.shared_secret, recovered).should be_true

          begin
            rejected = kem.decapsulate(Bytes.new(kem.details.ciphertext_size), pair.secret_key)
            Oqs.cleanse(rejected)
          rescue Oqs::OperationError
            # Some KEMs reject malformed ciphertexts explicitly; others derive a different secret.
          end
        ensure
          Oqs.cleanse(pair.secret_key) if pair
          Oqs.cleanse(result.shared_secret) if result
          Oqs.cleanse(recovered) if recovered
        end
      end
    end

    seeded_kems = Oqs::KEM.enabled_algorithms.select do |algorithm|
      Oqs::KEM.open(algorithm) do |kem|
        kem.details.keypair_seed_size > 0 && kem.details.encapsulation_seed_size > 0
      end
    end
    seeded_kems.each do |algorithm|
      it "reproduces seeded outputs for #{algorithm}" do
        Oqs::KEM.open(algorithm) do |kem|
          key_seed = Bytes.new(kem.details.keypair_seed_size, 7_u8)
          encapsulation_seed = Bytes.new(kem.details.encapsulation_seed_size, 13_u8)
          first_pair = kem.keypair(seed: key_seed)
          second_pair = kem.keypair(seed: key_seed)
          first_pair.should eq(second_pair)

          first_result = kem.encapsulate(first_pair.public_key, seed: encapsulation_seed)
          second_result = kem.encapsulate(first_pair.public_key, seed: encapsulation_seed)
          first_result.should eq(second_result)
          recovered = kem.decapsulate(first_result.ciphertext, first_pair.secret_key)
          recovered.should eq(first_result.shared_secret)
        ensure
          Oqs.cleanse(key_seed) if key_seed
          Oqs.cleanse(encapsulation_seed) if encapsulation_seed
          Oqs.cleanse(first_pair.secret_key) if first_pair
          Oqs.cleanse(second_pair.secret_key) if second_pair
          Oqs.cleanse(first_result.shared_secret) if first_result
          Oqs.cleanse(second_result.shared_secret) if second_result
          Oqs.cleanse(recovered) if recovered
        end
      end
    end

    Oqs::Signature.enabled_algorithms.each do |algorithm|
      it "signs and verifies #{algorithm}" do
        Oqs::Signature.open(algorithm) do |scheme|
          pair = scheme.keypair
          signature = scheme.sign(Bytes.empty, pair.secret_key)
          scheme.verify(Bytes.empty, signature, pair.public_key).should be_true
          scheme.verify("changed", signature, pair.public_key).should be_false
          scheme.verify(Bytes.empty, Bytes.new(signature.size), pair.public_key).should be_false
          scheme.verify(Bytes.empty, signature, Bytes.new(scheme.details.public_key_size)).should be_false

          message = Bytes[0, 1, 255, 0]
          binary_signature = scheme.sign(message, pair.secret_key)
          scheme.verify(message, binary_signature, pair.public_key).should be_true
          scheme.verify(Bytes[0, 1, 254, 0], binary_signature, pair.public_key).should be_false

          if scheme.supports_context?
            context = Bytes[0, 255, 1]
            contextual = scheme.sign(message, pair.secret_key, context: context)
            scheme.verify(message, contextual, pair.public_key, context: context).should be_true
            scheme.verify(message, contextual, pair.public_key, context: Bytes[0, 255, 2]).should be_false
          else
            expect_raises(Oqs::UnsupportedOperationError) do
              scheme.sign(Bytes.empty, pair.secret_key, context: Bytes[1])
            end
            expect_raises(Oqs::UnsupportedOperationError) do
              scheme.verify(Bytes.empty, signature, pair.public_key, context: Bytes[1])
            end
          end
        ensure
          Oqs.cleanse(pair.secret_key) if pair
        end
      end
    end
  end
end
