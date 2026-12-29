# Fuzzing

The randomized tests run the server's own code on generated input. Their seeds
are fixed, so a failure reproduces. CI runs them on every push. From
`packages/zig`:

```bash
zig build test-fuzz
```

| File | What it checks |
| --- | --- |
| `tests/fuzz_test.zig` | The SMTP DATA decoder gives the same message however the stream is split, dot-stuffing round-trips, the command parser takes any bytes, and a session answers every random command line and survives to QUIT. |
| `tests/fuzz_mime_parser.zig` | The MIME parser returns parts or a limit error for any bytes, frees everything when an allocation fails, does not depend on how the stream is split, and gives the same attachments for bare-LF and CRLF messages. |

The MIME walker is [zig-utils/zig-mime](https://github.com/zig-utils/zig-mime),
which has its own longer runs:

```bash
zig build fuzz -Dfuzz-iterations=1000000
```

When a run finds a bug, add the input as a named test beside the fix.
