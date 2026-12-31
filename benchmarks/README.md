# Local performance checks

With Crystal 1.22 or newer, from the repository root, build once and pass any subset of the tab-separated cases on standard input.

```sh
crystal build --release benchmarks/run.cr -o /tmp/measure
/tmp/measure < benchmarks/cases.tsv
head -n 10 benchmarks/cases.tsv | /tmp/measure
```

Columns are operation, fixture, scale and expected CRC32 of the result summary.
Omit the checksum when exploring a new input. The runner appends median nanoseconds
and GC-allocated bytes per operation over five warmed batches. Fixture generation
and checksumming are outside the timed region. Allocation counts are approximate
and exclude native allocations. They do not measure peak resident memory.

For comparisons build the same runner against both revisions with the same compiler
and dependencies, run on an idle machine and repeat noisy cases. Checksums flag
changes in the measured result and supplement the full spec suite.

Scale is the minimum public algorithm name length in bytes. Fixtures filter public catalog strings. Each count is checked against the local liboqs snapshot, so the expected boolean also works with a reduced build. No cryptographic operations are timed.

Name lookup cases compare public identifiers against the installed supported and enabled lists. Scale counts queries per batch. The checked difference stays zero across builds with different catalogs. No cryptographic operations are measured.

Use `--fixed` to run exactly 100 operations per case in a single batch.
This mode reports the mean per operation and is intended for whole-process measurements.
Without that flag the runner uses warmed batches as described above.

Indexed public name cases model independent lookups. Older versions copy the public list on each call. A caller already holding a snapshot can index that array directly. Each batch checks the exact names against the installed catalog and returns the number of queries. No cryptographic operation is timed.
