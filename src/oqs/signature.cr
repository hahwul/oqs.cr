module Oqs
  # A stateless digital signature scheme backed by the linked liboqs.
  class Signature
    ML_DSA_44 = "ML-DSA-44"
    ML_DSA_65 = "ML-DSA-65"
    ML_DSA_87 = "ML-DSA-87"

    private MAX_CONTEXT_SIZE = 255
    private CATALOG          = AlgorithmCatalog.new(LibOQS.sig_alg_count) do |index|
      name = String.new(LibOQS.sig_alg_identifier(LibC::SizeT.new(index)))
      {name, LibOQS.sig_alg_is_enabled(name) != 0}
    end

    # Algorithm metadata. `signature_size` is the maximum encoded signature size.
    record Details, name : String, version : String, claimed_nist_level : UInt8,
      euf_cma : Bool, suf_cma : Bool, supports_context : Bool,
      public_key_size : Int32, secret_key_size : Int32, signature_size : Int32

    getter details : Details
    @handle : NativeHandle(LibOQS::SIG)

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
      scheme = new(name)
      begin
        yield scheme
      ensure
        scheme.close
      end
    end

    def initialize(name : String)
      Internal.ensure_compatible!
      unless algorithm = CATALOG.enabled_name(name)
        raise UnsupportedAlgorithmError.new("signature algorithm #{name.inspect} is unavailable")
      end

      pointer = LibOQS.sig_new(algorithm)
      raise OperationError.new("signature allocation", -1) if pointer.null?

      details, handle = begin
        native = pointer.value
        details = Details.new(
          String.new(native.method_name), String.new(native.alg_version), native.claimed_nist_level,
          native.euf_cma, native.suf_cma, native.sig_with_ctx_support,
          native.length_public_key.to_i, native.length_secret_key.to_i, native.length_signature.to_i
        )
        {details, NativeHandle.new(pointer) { |native_handle| LibOQS.sig_free(native_handle) }}
      rescue ex
        LibOQS.sig_free(pointer)
        raise ex
      end
      @details = details
      @handle = handle
    end

    # Returns whether the algorithm accepts a non-empty signing context.
    def supports_context? : Bool
      @details.supports_context
    end

    def keypair : KeyPair
      @handle.with_pointer do |pointer|
        Internal.keypair(@details.public_key_size, @details.secret_key_size, "signature key generation") do |public_key, secret_key|
          LibOQS.sig_keypair(pointer, public_key, secret_key)
        end
      end
    end

    # Yields a generated key pair and wipes its secret key on block exit,
    # including when the block raises. Copies made by the block remain
    # the caller's responsibility. Returns the block's result.
    def with_keypair(&)
      pair = keypair
      begin
        yield pair
      ensure
        Oqs.cleanse(pair.secret_key)
      end
    end

    # Signs the bytes of *message*. A non-empty *context* requires algorithm support.
    def sign(message : Bytes | String, secret_key : Bytes, *, context : Bytes | String = "") : Bytes
      @handle.with_pointer do |pointer|
        Internal.require_size!(secret_key, @details.secret_key_size, "secret key")
        message, context = message.to_slice, context.to_slice
        Internal.require_buffer!(message, "message")
        validate_context!(context)
        # A non-null pointer also works with native implementations that expect
        # an address when the message has zero length.
        empty = 0_u8
        message_pointer = message.empty? ? pointerof(empty) : message.to_unsafe
        message_size = LibC::SizeT.new(message.size)
        Internal.signature_output(@details.signature_size) do |signature, size|
          if context.empty?
            LibOQS.sig_sign(pointer, signature, size, message_pointer, message_size, secret_key)
          else
            LibOQS.sig_sign_with_ctx_str(pointer, signature, size,
              message_pointer, message_size, context, LibC::SizeT.new(context.size), secret_key)
          end
        end
      end
    end

    # Returns whether the signature authenticates *message* with *public_key*.
    # The same context used for signing must be supplied when verifying.
    # Empty signatures and signatures larger than `details.signature_size`
    # return `false`. An incorrectly sized public key raises `ArgumentError`.
    def verify(message : Bytes | String, signature : Bytes, public_key : Bytes, *, context : Bytes | String = "") : Bool
      @handle.with_pointer do |pointer|
        Internal.require_size!(public_key, @details.public_key_size, "public key")
        message, context = message.to_slice, context.to_slice
        Internal.require_buffer!(message, "message")
        Internal.require_buffer!(signature, "signature")
        validate_context!(context)
        return false if signature.empty? || signature.size > @details.signature_size

        empty = 0_u8
        message_pointer = message.empty? ? pointerof(empty) : message.to_unsafe
        message_size = LibC::SizeT.new(message.size)
        signature_size = LibC::SizeT.new(signature.size)
        status = if context.empty?
                   LibOQS.sig_verify(pointer, message_pointer, message_size, signature, signature_size, public_key)
                 else
                   LibOQS.sig_verify_with_ctx_str(pointer, message_pointer, message_size,
                     signature, signature_size, context, LibC::SizeT.new(context.size), public_key)
                 end
        status == 0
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
      raise Error.new("Cannot duplicate a signature handle")
    end

    private def validate_context!(context : Bytes) : Nil
      Internal.require_buffer!(context, "context")
      return if context.empty?

      unless @details.supports_context
        raise UnsupportedOperationError.new("#{@details.name} does not support signature contexts")
      end
      if context.size > MAX_CONTEXT_SIZE
        raise ArgumentError.new("context must be at most #{MAX_CONTEXT_SIZE} bytes (got #{context.size})")
      end
    end
  end
end
