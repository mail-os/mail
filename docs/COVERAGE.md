# Code coverage

The Code Coverage job builds the unit and RFC test programs, runs each one under
[kcov](https://github.com/SimonKagstrom/kcov), and merges the results. On Linux,
from `packages/zig`, with a report directory that does not exist yet:

```bash
zig build test-bins -Dtest-llvm=true
../../scripts/test-coverage.sh zig-out/test-bin coverage
```

The report is in `coverage/merged`, and CI keeps it as the `coverage` artifact.
The job fails when a test fails, or when fewer than a quarter of the source files
were measured. `-Dtest-llvm=true` is required: kcov cannot read the line tables
Zig's own x86-64 backend writes.

Zig compiles only the code the tests reach. The percentage is of compiled lines,
so a file no test uses is missing from it rather than counted as uncovered.
