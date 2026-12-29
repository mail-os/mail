# Regression tests

A bug fix comes with a test that fails without it, next to the code it covers.

Name a security regression `test "security: ..."`.
`packages/zig/src/security_regression_test.zig` imports the modules that hold
them, so they can be run on their own from `packages/zig`:

```bash
zig build test -Dtest-filter=security:
```

List them with:

```bash
git grep -n 'test "security:' -- packages/zig
```

A module that gains its first `security:` test needs adding to that file. A new
file in `packages/zig/tests/` needs adding to `build.zig`; `bun test scripts`
fails until it is.
