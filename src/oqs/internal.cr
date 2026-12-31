module Oqs
  private module Internal
    private COMPATIBLE_ABI = Oqs.liboqs_version.starts_with?("0.16.")

    def self.ensure_compatible! : Nil
      unless COMPATIBLE_ABI
        raise LibraryVersionError.new("oqs requires liboqs 0.16.x (found #{Oqs.liboqs_version})")
      end
    end

    def self.require_size!(buffer : Bytes, expected : Int32, name : String) : Nil
      unless buffer.size == expected
        raise ArgumentError.new("#{name} must be #{expected} bytes (got #{buffer.size})")
      end
      require_buffer!(buffer, name)
    end

    def self.require_buffer!(buffer : Bytes, name : String) : Nil
      if buffer.size < 0 || (!buffer.empty? && buffer.to_unsafe.null?)
        raise ArgumentError.new("#{name} has invalid backing storage")
      end
    end

    def self.require_writable!(buffer : Bytes) : Nil
      raise ArgumentError.new("buffer must be writable") if buffer.read_only?
      require_buffer!(buffer, "buffer")
    end

    def self.keypair(public_key_size : Int32, secret_key_size : Int32, operation : String, &) : KeyPair
      public_key = Bytes.new(public_key_size)
      secret_key = secret_output(secret_key_size, operation) { |buffer| yield public_key, buffer }
      KeyPair.new(public_key, secret_key)
    end

    # Transfer ownership only after the native call succeeds. A raised
    # exception and a nonzero return code both leave the output unusable.
    def self.secret_output(size : Int32, operation : String, &) : Bytes
      transferred = false
      buffer = Bytes.new(size)
      status = yield buffer
      raise OperationError.new(operation, status) unless status == 0
      transferred = true
      buffer
    ensure
      # A nonlocal block exit can bypass both the status check and rescue.
      Oqs.cleanse(buffer) if buffer && !transferred
    end

    # A failed or interrupted signing call may leave partially written data.
    # Validate the native length before handing the caller a view of the buffer.
    def self.signature_output(capacity : Int32, &) : Bytes
      size = LibC::SizeT.new(0)
      signature = secret_output(capacity, "signing") do |buffer|
        status = yield buffer, pointerof(size)
        if status == 0 && !(0 < size <= capacity)
          raise Error.new("liboqs returned an invalid signature size: #{size}")
        end
        status
      end
      signature[0, size.to_i]
    end
  end

  private class AlgorithmCatalog
    private record Entry, name : String, enabled : Bool

    @entries : Hash(String, Entry)
    @folded : Hash(Bytes, Entry)
    @max_name_size = 0

    def initialize(count : Int32, &)
      @supported = Array(String).new(count)
      @enabled = Array(String).new(count)
      # Each algorithm contributes its canonical name and at most one alias.
      @entries = Hash(String, Entry).new(initial_capacity: count * 2)
      @folded = Hash(Bytes, Entry).new(initial_capacity: count)

      count.times do |index|
        name, enabled = yield index
        @supported << name
        @enabled << name if enabled
        # Keep the lookup index ASCII-only so exact hits need no encoding scan.
        next unless name.ascii_only?
        entry = Entry.new(name, enabled)
        lower = name.downcase(:ascii)
        @entries[name] = entry
        @entries[lower] = entry
        # Share the immutable alias bytes with the fallback index.
        @folded[lower.to_slice] = entry
        @max_name_size = Math.max(@max_name_size, name.bytesize)
      end
    end

    def supported_algorithms : Array(String)
      @supported.dup
    end

    def enabled_algorithms : Array(String)
      @enabled.dup
    end

    def supported_algorithm_at?(index : Int) : String?
      @supported[index]?
    end

    def enabled_algorithm_at?(index : Int) : String?
      @enabled[index]?
    end

    # Yields supported algorithm names in catalog order without copying the list.
    def each_supported_algorithm(& : String ->) : Nil
      @supported.each { |name| yield name }
    end

    # Yields enabled algorithm names in catalog order without copying the list.
    def each_enabled_algorithm(& : String ->) : Nil
      @enabled.each { |name| yield name }
    end

    def supported?(name : String) : Bool
      !lookup(name).nil?
    end

    def enabled?(name : String) : Bool
      !enabled_name(name).nil?
    end

    def enabled_name(name : String) : String?
      entry = lookup(name)
      entry.name if entry && entry.enabled
    end

    private def lookup(name : String) : Entry?
      return nil if name.bytesize > @max_name_size

      @entries.fetch(name) do
        bytes = name.to_slice
        # Only public ASCII identifiers are indexed. Keep the folded key
        # on the stack for common names and never retain the query buffer.
        if bytes.size > 64
          return @entries[name.downcase(:ascii)]? if name.ascii_only?
          return
        end
        folded = uninitialized UInt8[64]
        bytes.each_with_index do |byte, i|
          folded[i] = byte.chr.downcase(:ascii).ord.to_u8
        end
        @folded[folded.to_slice[0, bytes.size]]?
      end
    end
  end

  private class NativeHandle(T)
    # Native calls only read the method table. Protect its lifetime, including
    # callers on system threads without a fiber scheduler.
    @mutex = Thread::Mutex.new
    @active_operations = 0
    @closing = false
    @drained : Thread::ConditionVariable?

    def initialize(@pointer : Pointer(T), &@release : Pointer(T) -> Nil)
    end

    def with_pointer(&)
      pointer = @mutex.synchronize do
        raise ClosedError.new("algorithm is closed") if @closing
        @active_operations += 1
        @pointer
      end

      begin
        yield pointer
      ensure
        finish_operation
      end
    end

    def close : Nil
      @mutex.synchronize do |mutex|
        @closing = true
        if @active_operations > 0
          drained = @drained ||= Thread::ConditionVariable.new
          while @active_operations > 0
            drained.wait(mutex)
          end
        end
        release
      end
    end

    def closed? : Bool
      @mutex.synchronize { @closing }
    end

    def finalize : Nil
      release
    end

    # Keep this handle reachable through the call, then wake any closers.
    @[NoInline]
    private def finish_operation : Nil
      @mutex.synchronize do
        @active_operations -= 1
        @drained.try(&.broadcast) if @active_operations == 0
      end
    end

    private def release : Nil
      pointer = @pointer
      return if pointer.null?

      @pointer = Pointer(T).null
      @release.call(pointer)
    end
  end
end
