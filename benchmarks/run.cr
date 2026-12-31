require "../src/oqs"
require "digest/crc32"

# Measure the operation only. Keep the result live and verify it outside the loop.
private def measure(&)
  value = yield
  count = 1
  loop do
    start = Time.instant
    count.times { value = yield }
    break if Time.instant - start >= 1.millisecond || count >= 65536
    count *= 2
  end

  times = [] of Float64
  allocations = [] of Float64
  5.times do
    before = GC.stats.total_bytes
    start = Time.instant
    count.times { value = yield }
    times << (Time.instant - start).total_nanoseconds / count
    allocations << (GC.stats.total_bytes - before) / count
  end
  {Digest::CRC32.checksum(value.to_s), times.sort![2], allocations.sort![2]}
end

# Older versions expose only array snapshots. Use those as the reference.
private def scan(catalog, enabled, pattern, length)
  count = 0
  if catalog.responds_to?(:each_supported_algorithm)
    if enabled
      catalog.each_enabled_algorithm { |name| count += 1 if name.bytesize >= length && name.includes?(pattern) }
    else
      catalog.each_supported_algorithm { |name| count += 1 if name.bytesize >= length && name.includes?(pattern) }
    end
  else
    names = enabled ? catalog.enabled_algorithms : catalog.supported_algorithms
    count = names.count { |name| name.bytesize >= length && name.includes?(pattern) }
  end
  count
end

private def run_case(op, fixture, size)
  pattern = fixture == "all" ? "" : fixture
  enabled = op.starts_with?("enabled")
  kem = op.ends_with?("kem") || op == "both"
  sig = op.ends_with?("signatures") || op == "both"
  expected = 0
  if kem
    names = enabled ? Oqs::KEM.enabled_algorithms : Oqs::KEM.supported_algorithms
    expected += names.count { |name| name.bytesize >= size && name.includes?(pattern) }
  end
  if sig
    names = enabled ? Oqs::Signature.enabled_algorithms : Oqs::Signature.supported_algorithms
    expected += names.count { |name| name.bytesize >= size && name.includes?(pattern) }
  end
  measure do
    count = 0
    count += scan(Oqs::KEM, enabled, pattern, size) if kem
    count += scan(Oqs::Signature, enabled, pattern, size) if sig
    raise "Inconsistent catalog" unless count == expected
    count == expected
  end
end

# Read a subset or the entire case file on standard input.
STDIN.each_line do |line|
  next if line.empty? || line.starts_with?('#')
  fields = line.split('\t')
  crc, elapsed, allocated = run_case(fields[0], fields[1], fields[2].to_i)
  if expected = fields[3]?
    raise "Result changed for #{line} (got #{crc})" unless expected.to_u32 == crc
  end
  puts "#{fields[0]}\t#{fields[1]}\t#{fields[2]}\t#{crc}\t#{elapsed.round(2)}\t#{allocated.round(2)}"
  STDOUT.flush
end
