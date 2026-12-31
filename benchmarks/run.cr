require "../src/oqs"
require "digest/crc32"

# Measure the operation only. Keep the result live and verify it outside the loop.
private def measure(&)
  # A fixed amount of work lets external tools compare CPU time and peak RSS.
  if ARGV.includes?("--fixed")
    before = GC.stats.total_bytes
    start = Time.instant
    value = yield
    99.times { value = yield }
    elapsed = (Time.instant - start).total_nanoseconds
    allocated = GC.stats.total_bytes - before
    return {Digest::CRC32.checksum(value.to_s), elapsed / 100, allocated / 100}
  end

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
  if op.in?({"kem-supported", "kem-enabled", "sig-supported", "sig-enabled", "both-catalogs"})
    return run_batch_case(op, fixture, size)
  end

  if op.in?({"kem-known", "kem-active", "sig-known", "sig-active", "families"})
    return run_extended_case(op, fixture, size)
  end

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

private def run_extended_case(op, fixture, size)
  kem = Oqs::KEM.supported_algorithms
  sig = Oqs::Signature.supported_algorithms
  kem_enabled = Oqs::KEM.enabled_algorithms
  sig_enabled = Oqs::Signature.enabled_algorithms
  names = Array.new(size) do |i|
    pool = op.starts_with?("sig") || (op == "families" && i.odd?) ? sig : kem
    name = pool.empty? ? "Unknown" : pool[i % pool.size]
    case fixture
    when "canonical"  then name
    when "upper"      then name.upcase(:ascii)
    when "mixed-case" then name.chars.map_with_index { |ch, j| j.even? ? ch.upcase : ch.downcase }.join
    when "unknown"    then "Unknown-#{i}"
    when "suffix"     then "#{name}?"
    else                   raise "Unknown spelling"
    end
  end
  expected = names.count do |name|
    set = case op
          when "kem-known"  then kem
          when "kem-active" then kem_enabled
          when "sig-known"  then sig
          when "sig-active" then sig_enabled
          else                   kem + sig
          end
    set.any? { |candidate| candidate.downcase(:ascii) == name.downcase(:ascii) }
  end
  measure do
    found = case op
            when "kem-known"  then names.count { |n| Oqs::KEM.supported?(n) }
            when "kem-active" then names.count { |n| Oqs::KEM.enabled?(n) }
            when "sig-known"  then names.count { |n| Oqs::Signature.supported?(n) }
            when "sig-active" then names.count { |n| Oqs::Signature.enabled?(n) }
            when "families"   then names.count { |n| Oqs::KEM.supported?(n) || Oqs::Signature.supported?(n) }
            else                   raise "Unknown catalog"
            end
    raise "Catalog mismatch" unless found == expected
    found - expected
  end
end

# Keep a snapshot fallback so the same workload can run on older revisions.
private def catalog_sample(catalog, active, indices)
  result = Array(String?).new(indices.size)
  indices.each do |i|
    if catalog.responds_to?(:supported_algorithm_at?)
      result << (active ? catalog.enabled_algorithm_at?(i) : catalog.supported_algorithm_at?(i))
    else
      result << (active ? catalog.enabled_algorithms[i]? : catalog.supported_algorithms[i]?)
    end
  end
  result
end

private def run_batch_case(op, fixture, size)
  active = op.ends_with?("-enabled")
  use_kem = op.starts_with?("kem-")
  pool = if use_kem
           active ? Oqs::KEM.enabled_algorithms : Oqs::KEM.supported_algorithms
         else
           active ? Oqs::Signature.enabled_algorithms : Oqs::Signature.supported_algorithms
         end
  indices = Array.new(size) do |i|
    case fixture
    when "front"         then i
    when "back"          then -i - 1
    when "around-middle" then pool.size//2 + (i % 5) - 2
    when "outside"       then pool.size + i
    when "stride"        then (i*7) % Math.max(1, pool.size)
    else                      raise "Unknown index"
    end
  end
  expected = indices.map { |i| pool[i]? }
  if op == "both-catalogs"
    other = Oqs::KEM.supported_algorithms
    expected_other = indices.map { |i| other[i]? }
    measure do
      a = catalog_sample(Oqs::KEM, false, indices)
      b = catalog_sample(Oqs::Signature, false, indices)
      raise "Catalog mismatch" unless a == expected_other && b == expected
      a.size + b.size
    end
  elsif use_kem
    measure do
      actual = catalog_sample(Oqs::KEM, active, indices)
      raise "Catalog mismatch" unless actual == expected
      actual.size
    end
  else
    measure do
      actual = catalog_sample(Oqs::Signature, active, indices)
      raise "Catalog mismatch" unless actual == expected
      actual.size
    end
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
