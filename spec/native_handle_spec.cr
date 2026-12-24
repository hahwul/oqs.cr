require "./spec_helper"

module Oqs
  describe NativeHandle(Atomic(Int32)) do
    it "does not release the same pointer again after a cleanup error" do
      releases = Pointer(Atomic(Int32)).malloc(1, Atomic(Int32).new(0))
      handle = NativeHandle.new(releases) do |pointer|
        pointer.value.add(1)
        raise "cleanup error"
      end

      expect_raises(Exception, "cleanup error") { handle.close }
      handle.close
      releases.value.get.should eq(1)
    end

    it "allows concurrent calls and releases the pointer once after they finish" do
      releases = Pointer(Atomic(Int32)).malloc(1, Atomic(Int32).new(0))
      entered = Atomic(Int32).new(0)
      finish = Atomic(Bool).new(false)
      handle = NativeHandle.new(releases, &.value.add(1))
      timeout = Time.instant + 5.seconds
      workers = Array.new(2) do
        Thread.new do
          handle.with_pointer do |pointer|
            entered.add(1)
            until finish.get || Time.instant >= timeout
              Thread.sleep(1.millisecond)
            end
            raise "pointer released during an operation" unless pointer.value.get == 0
          end
        end
      end
      closers = [] of Thread

      begin
        until entered.get == workers.size
          raise "operations did not overlap" if Time.instant >= timeout
          sleep 1.millisecond
        end

        2.times { closers << Thread.new { handle.close } }
        until handle.closed?
          raise "close did not prevent new operations" if Time.instant >= timeout
          sleep 1.millisecond
        end
        expect_raises(ClosedError) { handle.with_pointer { } }
        releases.value.get.should eq(0)
      ensure
        finish.set(true)
        workers.each(&.join)
        closers.each(&.join)
      end

      handle.close
      releases.value.get.should eq(1)
    end

    it "releases the pointer when an active operation raises during close" do
      releases = Pointer(Atomic(Int32)).malloc(1, Atomic(Int32).new(0))
      entered = Atomic(Bool).new(false)
      fail_operation = Atomic(Bool).new(false)
      handle = NativeHandle.new(releases, &.value.add(1))
      timeout = Time.instant + 5.seconds

      worker = Thread.new do
        handle.with_pointer do
          entered.set(true)
          until fail_operation.get || Time.instant >= timeout
            Thread.sleep(1.millisecond)
          end
          raise ArgumentError.new("operation failure")
        end
      end

      until entered.get
        raise "operation did not start" if Time.instant >= timeout
        sleep 1.millisecond
      end
      closer = Thread.new { handle.close }

      begin
        until handle.closed?
          raise "close did not start" if Time.instant >= timeout
          sleep 1.millisecond
        end
        releases.value.get.should eq(0)
      ensure
        fail_operation.set(true)
        expect_raises(ArgumentError, "operation failure") { worker.join }
        closer.join
      end

      releases.value.get.should eq(1)
    end
  end
end

describe "shared algorithm handles" do
  it "runs KEM and signature operations concurrently on the same handles" do
    Oqs::KEM.open(Oqs::KEM::ML_KEM_768) do |kem|
      Oqs::Signature.open(Oqs::Signature::ML_DSA_44) do |scheme|
        ready = Atomic(Int32).new(0)
        workers = Array.new(4) do |worker|
          Thread.new do
            ready.add(1)
            until ready.get == 4
              Thread.sleep(1.millisecond)
            end

            100.times do |iteration|
              kem_pair = kem.keypair
              encapsulation = kem.encapsulate(kem_pair.public_key)
              recovered = kem.decapsulate(encapsulation.ciphertext, kem_pair.secret_key)
              begin
                Oqs.secure_compare(encapsulation.shared_secret, recovered).should be_true

                signature_pair = scheme.keypair
                begin
                  message = "worker #{worker}, iteration #{iteration}"
                  signature = scheme.sign(message, signature_pair.secret_key, context: "concurrent")
                  scheme.verify(message, signature, signature_pair.public_key, context: "concurrent").should be_true
                ensure
                  Oqs.cleanse(signature_pair.secret_key)
                end
              ensure
                Oqs.cleanse(kem_pair.secret_key)
                Oqs.cleanse(encapsulation.shared_secret)
                Oqs.cleanse(recovered)
              end
            end
          ensure
            Oqs.thread_stop
          end
        end
        workers.each(&.join)
      end
    end
  end
end

module Oqs
  describe Internal do
    it "returns only the reported signature bytes" do
      signature = Internal.signature_output(3) do |buffer, size|
        buffer.fill(0xaa_u8)
        size.value = LibC::SizeT.new(2)
        0
      end
      signature.should eq(Bytes[0xaa, 0xaa])
    end

    it "cleanses the full signature buffer on invalid lengths or interrupted signing" do
      partial = Bytes.empty
      {0, 3}.each do |length|
        expect_raises(Error, /invalid signature size/) do
          Internal.signature_output(2) do |buffer, size|
            partial = buffer
            buffer.fill(0xaa_u8)
            size.value = LibC::SizeT.new(length)
            0
          end
        end
        partial.should eq(Bytes[0, 0])
      end

      expect_raises(ArgumentError, "interrupted") do
        Internal.signature_output(2) do |buffer, _|
          partial = buffer
          buffer.fill(0xbb_u8)
          raise ArgumentError.new("interrupted")
        end
      end
      partial.should eq(Bytes[0, 0])
    end

    it "cleanses partial output on early block exit" do
      partial = Bytes.empty
      Internal.secret_output(2, "interrupted") do |buffer|
        partial = buffer
        buffer.fill(0xaa_u8)
        break Bytes.empty
      end
      partial.should eq(Bytes[0, 0])
    end

    it "transfers a shared secret only on success" do
      result = Internal.secret_output(2, "test KEM") do |buffer|
        buffer.fill(0xaa_u8)
        0
      end
      result.should eq(Bytes[0xaa, 0xaa])
    end

    it "cleanses shared secret output on native errors and exceptions" do
      secret = Bytes.empty
      error = expect_raises(OperationError) do
        Internal.secret_output(2, "test KEM") do |buffer|
          secret = buffer
          secret.fill(0xaa_u8)
          -1
        end
      end
      error.status.should eq(-1)
      secret.should eq(Bytes[0, 0])

      expect_raises(ArgumentError, "interrupted") do
        Internal.secret_output(2, "test KEM") do |buffer|
          secret = buffer
          secret.fill(0xbb_u8)
          raise ArgumentError.new("interrupted")
        end
      end
      secret.should eq(Bytes[0, 0])
    end

    it "cleanses a partially generated secret when the native status is nonzero" do
      secret = Bytes.empty
      error = expect_raises(OperationError) do
        Internal.keypair(1, 2, "test key generation") do |_, secret_key|
          secret = secret_key
          secret.fill(0xaa_u8)
          -1
        end
      end
      error.status.should eq(-1)
      secret.should eq(Bytes[0, 0])
    end

    it "cleanses a partially generated secret when key generation raises" do
      secret = Bytes.empty
      expect_raises(ArgumentError, "key generation interrupted") do
        Internal.keypair(1, 2, "test key generation") do |_, secret_key|
          secret = secret_key
          secret.fill(0xaa_u8)
          raise ArgumentError.new("key generation interrupted")
        end
      end
      secret.should eq(Bytes[0, 0])
    end
  end
end
