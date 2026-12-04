require "./spec_helper"

module Oqs
  describe NativeHandle(Atomic(Int32)) do
    it "allows concurrent calls and releases the pointer once after they finish" do
      releases = Pointer(Atomic(Int32)).malloc(1, Atomic(Int32).new(0))
      entered = Atomic(Int32).new(0)
      finish = Atomic(Bool).new(false)
      handle = NativeHandle.new(releases) { |pointer| pointer.value.add(1) }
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
  end
end
