const std = @import("std");

test {
    std.testing.refAllDecls(@import("protocol/pop3.zig"));
}
