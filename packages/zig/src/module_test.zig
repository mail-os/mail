//! Tests that live beside the module they cover. A test program can only import
//! files below its own folder, so it starts here.
test {
    _ = @import("auth/auth_test.zig");
    _ = @import("core/protocol_test.zig");
    _ = @import("core/logger.zig");
    _ = @import("cli/user_remote.zig");
    _ = @import("delivery/retry.zig");
    _ = @import("observability/discord.zig");
    _ = @import("storage/database_test.zig");
}
