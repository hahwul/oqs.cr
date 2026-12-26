require "./oqs/lib_oqs"
require "./oqs/errors"

# Crystal bindings for the Open Quantum Safe liboqs library.
module Oqs
  VERSION = "0.2.0"

  # Initialize CPU dispatch before the algorithm catalogs query liboqs.
  LibOQS.init
  private LIBOQS_VERSION = String.new(LibOQS.version)

  # A generated key pair. The caller owns both buffers and can wipe the secret
  # key with `Oqs.cleanse` after its last use.
  record KeyPair, public_key : Bytes, secret_key : Bytes do
    # Compare the secret even when the public keys differ.
    def ==(other : self) : Bool
      secrets_equal = Oqs.secure_compare(secret_key, other.secret_key)
      public_key == other.public_key && secrets_equal
    end

    # Hash only the public key so the hash never depends on secret bytes.
    def hash(hasher)
      public_key.hash(hasher)
    end

    def inspect(io : IO) : Nil
      io << "Oqs::KeyPair(public_key: " << public_key.size << " bytes, secret_key: [redacted])"
    end
  end

  # Returns the version reported by the linked liboqs.
  def self.liboqs_version : String
    LIBOQS_VERSION
  end

  # Releases liboqs/OpenSSL thread-local state. Call it on the thread after
  # its last liboqs operation and before it exits.
  def self.thread_stop : Nil
    LibOQS.thread_stop
  end

  # Returns *size* cryptographically random bytes from liboqs.
  def self.random_bytes(size : Int) : Bytes
    unless 0 <= size <= Int32::MAX
      raise ArgumentError.new("size must be between 0 and #{Int32::MAX}")
    end

    random_bytes!(Bytes.new(size))
  end

  # Yields temporary random bytes and returns the block result. Wipes the
  # buffer on every block exit. Callers are responsible for any copies.
  def self.with_random_bytes(size : Int, &)
    bytes = random_bytes(size)
    begin
      yield bytes
    ensure
      cleanse(bytes)
    end
  end

  # Fills a writable *buffer* with cryptographically random bytes and returns it.
  def self.random_bytes!(buffer : Bytes) : Bytes
    Internal.require_writable!(buffer)
    LibOQS.randombytes(buffer, LibC::SizeT.new(buffer.size)) unless buffer.empty?
    buffer
  end

  # Wipes a writable *buffer* in place using liboqs.
  def self.cleanse(buffer : Bytes) : Nil
    Internal.require_writable!(buffer)
    LibOQS.mem_cleanse(buffer.to_unsafe.as(Void*), LibC::SizeT.new(buffer.size)) unless buffer.empty?
  end

  # Compares contents in constant time when the buffers have equal lengths.
  def self.secure_compare(a : Bytes, b : Bytes) : Bool
    Internal.require_buffer!(a, "first buffer")
    Internal.require_buffer!(b, "second buffer")
    return false unless a.size == b.size
    return true if a.empty?

    LibOQS.mem_secure_bcmp(a.to_unsafe.as(Void*), b.to_unsafe.as(Void*), LibC::SizeT.new(a.size)) == 0
  end
end

require "./oqs/internal"
require "./oqs/kem"
require "./oqs/signature"
