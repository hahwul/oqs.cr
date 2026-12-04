module Oqs
  # Base class for errors raised by the wrapper.
  class Error < Exception
  end

  # The linked liboqs version does not match the wrapper's native ABI.
  class LibraryVersionError < Error
  end

  # The requested algorithm is unknown or disabled in the linked liboqs.
  class UnsupportedAlgorithmError < Error
  end

  # The algorithm does not implement the requested optional operation.
  class UnsupportedOperationError < Error
  end

  # The algorithm instance has already been closed.
  class ClosedError < Error
  end

  # A liboqs operation failed.
  class OperationError < Error
    getter status : Int32

    def initialize(operation : String, @status : Int32)
      super("liboqs #{operation} failed (status #{@status})")
    end
  end
end
