module Oqs
  # A key encapsulation mechanism backed by the linked liboqs.
  class KEM
    ML_KEM_512  = "ML-KEM-512"
    ML_KEM_768  = "ML-KEM-768"
    ML_KEM_1024 = "ML-KEM-1024"

    private CATALOG = AlgorithmCatalog.new(LibOQS.kem_alg_count) do |index|
      name = String.new(LibOQS.kem_alg_identifier(LibC::SizeT.new(index)))
      {name, LibOQS.kem_alg_is_enabled(name) != 0}
    end

    # Algorithm metadata. A zero seed size indicates a missing deterministic operation.
    record Details, name : String, version : String, claimed_nist_level : UInt8,
      ind_cca : Bool, public_key_size : Int32, secret_key_size : Int32,
      ciphertext_size : Int32, shared_secret_size : Int32,
      keypair_seed_size : Int32, encapsulation_seed_size : Int32

    # A ciphertext to send to the recipient and the locally held shared secret.
    record Encapsulation, ciphertext : Bytes, shared_secret : Bytes do
      # Compare the secret even when the ciphertexts differ.
      def ==(other : self) : Bool
        secrets_equal = Oqs.secure_compare(shared_secret, other.shared_secret)
        ciphertext == other.ciphertext && secrets_equal
      end

      # Hash only the ciphertext so the hash never depends on secret bytes.
      def hash(hasher)
        ciphertext.hash(hasher)
      end

      def inspect(io : IO) : Nil
        io << "Oqs::KEM::Encapsulation(ciphertext: " << ciphertext.size << " bytes, shared_secret: [redacted])"
      end
    end

    getter details : Details
    @handle : NativeHandle(LibOQS::KEM)

    # Returns the algorithm identifiers known to the linked library.
    def self.supported_algorithms : Array(String)
      CATALOG.supported_algorithms
    end

    # Returns the algorithms enabled in this build of liboqs.
    def self.enabled_algorithms : Array(String)
      CATALOG.enabled_algorithms
    end

    # Reads one supported name without copying the list. Negative indices
    # count from the end and out-of-range indices return nil, like Array#[]?.
    def self.supported_algorithm_at?(index : Int) : String?
      CATALOG.supported_algorithm_at?(index)
    end

    # Reads one enabled name with the same indexing as enabled_algorithms.
    def self.enabled_algorithm_at?(index : Int) : String?
      CATALOG.enabled_algorithm_at?(index)
    end

    # Yields supported algorithm names in catalog order without copying the list.
    def self.each_supported_algorithm(& : String ->) : Nil
      CATALOG.each_supported_algorithm { |name| yield name }
    end

    # Yields enabled algorithm names in catalog order without copying the list.
    def self.each_enabled_algorithm(& : String ->) : Nil
      CATALOG.each_enabled_algorithm { |name| yield name }
    end

    def self.supported?(name : String) : Bool
      CATALOG.supported?(name)
    end

    def self.enabled?(name : String) : Bool
      CATALOG.enabled?(name)
    end

    # Yields an instance and closes it when the block exits.
    def self.open(name : String, &)
      kem = new(name)
      begin
        yield kem
      ensure
        kem.close
      end
    end

    def initialize(name : String)
      Internal.ensure_compatible!
      unless algorithm = CATALOG.enabled_name(name)
        raise UnsupportedAlgorithmError.new("KEM #{name.inspect} is unavailable")
      end

      pointer = LibOQS.kem_new(algorithm)
      raise OperationError.new("KEM allocation", -1) if pointer.null?

      details, handle = begin
        native = pointer.value
        details = Details.new(
          String.new(native.method_name), String.new(native.alg_version), native.claimed_nist_level,
          native.ind_cca, native.length_public_key.to_i, native.length_secret_key.to_i,
          native.length_ciphertext.to_i, native.length_shared_secret.to_i,
          native.length_keypair_seed.to_i, native.length_encaps_seed.to_i
        )
        {details, NativeHandle.new(pointer) { |native_handle| LibOQS.kem_free(native_handle) }}
      rescue ex
        LibOQS.kem_free(pointer)
        raise ex
      end
      @details = details
      @handle = handle
    end

    # Generates a key pair. An explicit seed supplies all randomness for
    # deterministic generation and must be kept as private as the secret key.
    def keypair(*, seed : Bytes? = nil) : KeyPair
      @handle.with_pointer do |pointer|
        validate_seed!(seed, @details.keypair_seed_size, "key generation") if seed
        Internal.keypair(@details.public_key_size, @details.secret_key_size, "KEM key generation") do |public_key, secret_key|
          if seed
            LibOQS.kem_keypair_derand(pointer, public_key, secret_key, seed)
          else
            LibOQS.kem_keypair(pointer, public_key, secret_key)
          end
        end
      end
    end

    # Yields a generated key pair and wipes its secret key on block exit,
    # including when the block raises. Copies made by the block remain
    # the caller's responsibility. Returns the block's result.
    def with_keypair(*, seed : Bytes? = nil, &)
      pair = keypair(seed: seed)
      begin
        yield pair
      ensure
        Oqs.cleanse(pair.secret_key)
      end
    end

    # Encapsulates a shared secret for *public_key*. An explicit seed supplies
    # all randomness for deterministic encapsulation and must be kept as
    # private as the shared secret.
    def encapsulate(public_key : Bytes, *, seed : Bytes? = nil) : Encapsulation
      @handle.with_pointer do |pointer|
        Internal.require_size!(public_key, @details.public_key_size, "public key")
        validate_seed!(seed, @details.encapsulation_seed_size, "encapsulation") if seed
        ciphertext = Bytes.new(@details.ciphertext_size)
        shared_secret = Internal.secret_output(@details.shared_secret_size, "KEM encapsulation") do |buffer|
          if seed
            LibOQS.kem_encaps_derand(pointer, ciphertext, buffer, public_key, seed)
          else
            LibOQS.kem_encaps(pointer, ciphertext, buffer, public_key)
          end
        end
        Encapsulation.new(ciphertext, shared_secret)
      end
    end

    # Yields an encapsulation and returns the block result. Wipes the shared
    # secret on exit, including exceptions. The ciphertext remains usable.
    # The caller owns any copies and the optional seed.
    def with_encapsulation(public_key : Bytes, *, seed : Bytes? = nil, &)
      result = encapsulate(public_key, seed: seed)
      begin
        yield result
      ensure
        Oqs.cleanse(result.shared_secret)
      end
    end

    # Recovers a shared secret. Algorithms with implicit rejection can return a
    # different secret when a ciphertext of the correct size is invalid.
    def decapsulate(ciphertext : Bytes, secret_key : Bytes) : Bytes
      @handle.with_pointer do |pointer|
        Internal.require_size!(ciphertext, @details.ciphertext_size, "ciphertext")
        Internal.require_size!(secret_key, @details.secret_key_size, "secret key")
        Internal.secret_output(@details.shared_secret_size, "KEM decapsulation") do |buffer|
          LibOQS.kem_decaps(pointer, buffer, ciphertext, secret_key)
        end
      end
    end

    # Yields the recovered secret and wipes it on all block exits. Returns the
    # block result. The caller retains ownership of inputs and any copies.
    def with_decapsulation(ciphertext : Bytes, secret_key : Bytes, &)
      secret = decapsulate(ciphertext, secret_key)
      begin
        yield secret
      ensure
        Oqs.cleanse(secret)
      end
    end

    # Rejects new calls and waits for active calls before freeing the handle.
    def close : Nil
      @handle.close
    end

    def closed? : Bool
      @handle.closed?
    end

    # :nodoc:
    def dup
      raise Error.new("Cannot duplicate a KEM handle")
    end

    private def validate_seed!(seed : Bytes, size : Int32, operation : String) : Nil
      if size == 0
        raise UnsupportedOperationError.new("#{@details.name} does not implement deterministic #{operation}")
      end
      Internal.require_size!(seed, size, "seed")
    end
  end
end
