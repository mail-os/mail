const std = @import("std");
pub const gdpr = @import("features/gdpr.zig");
pub const env = @import("core/env.zig");
const fs_compat = @import("core/fs_compat.zig");

fn writePrivateExportFile(allocator: std.mem.Allocator, path: []const u8, data: []const u8) !void {
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);

    // Create exclusively without following symlinks and restrict to owner-only (0600)
    // because GDPR exports contain sensitive personal data.
    const fd = std.c.open(
        path_z.ptr,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true },
        @as(std.c.mode_t, 0o600),
    );
    if (fd < 0) return error.FileCreationFailed;
    defer _ = std.c.close(fd);

    var off: usize = 0;
    while (off < data.len) {
        const n = std.c.write(fd, data[off..].ptr, data.len - off);
        if (n <= 0) return error.WriteFailed;
        off += @intCast(n);
    }
}

pub fn exportCommand(manager: *gdpr.GDPRManager, allocator: std.mem.Allocator, username: []const u8, output_file: ?[]const u8) !void {
    std.debug.print("Exporting data for user: {s}\n", .{username});

    // Mail is stored below the working directory. Started elsewhere, this
    // would export an account without a single message.
    fs_compat.cwd().access("mail", .{}) catch |err| {
        std.debug.print("Error: there is no `mail` directory here. Run this in the server's working directory.\n", .{});
        return err;
    };

    // Log the data export access
    try manager.logDataAccess(username, "GDPR_DATA_EXPORT", "127.0.0.1");

    // Export user data
    var export_data = manager.exportUserData(username) catch |err| {
        std.debug.print("Error exporting data: {}\n", .{err});
        return err;
    };
    defer export_data.deinit();

    std.debug.print("Export complete:\n", .{});
    std.debug.print("  User: {s}\n", .{export_data.data.personal_info.username});
    std.debug.print("  Email: {s}\n", .{export_data.data.personal_info.email});
    std.debug.print("  Messages: {d}\n", .{export_data.data.messages.len});
    std.debug.print("  Activity records: {d}\n", .{export_data.data.activity.len});
    std.debug.print("  Total size: {d} bytes\n", .{export_data.data.metadata.total_size_bytes});

    // Write to file or stdout
    if (output_file) |path| {
        const json_str = try export_data.toJSONString(allocator);
        defer allocator.free(json_str);
        writePrivateExportFile(allocator, path, json_str) catch |err| {
            std.debug.print("Error: Failed to write export file {s}: {}\n", .{ path, err });
            return err;
        };

        std.debug.print("\nData exported to: {s}\n", .{path});
    } else {
        const json_str = try export_data.toJSONString(allocator);
        defer allocator.free(json_str);
        std.debug.print("\nJSON Output:\n{s}\n", .{json_str});
    }

    std.debug.print("\nExport completed successfully\n", .{});
    std.debug.print("It holds the account, activity, and message headers. Message bodies, calendars and contacts are not included:\n", .{});
    std.debug.print("use `mail user:local export` for a complete copy of the mailbox.\n", .{});
}

pub fn deleteCommand(manager: *gdpr.GDPRManager, username: []const u8) !void {
    manager.requireUnmanagedMailbox(username) catch |err| {
        if (err == error.HostedMailboxRequiresManagedRemoval)
            std.debug.print("Error: This mailbox uses the managed retirement workflow.\n", .{});
        return err;
    };

    std.debug.print("Deleting legacy SQLite records for user: {s}\n", .{username});

    // Log the data deletion
    try manager.logDataAccess(username, "GDPR_DATA_DELETION", "127.0.0.1");

    // Delete user data
    manager.deleteUserData(username) catch |err| {
        std.debug.print("Error deleting data: {}\n", .{err});
        return err;
    };

    std.debug.print("\nLegacy SQLite records deleted successfully\n", .{});
}

pub fn logCommand(manager: *gdpr.GDPRManager, username: []const u8, action: []const u8, ip_address: []const u8) !void {
    std.debug.print("Logging GDPR data access...\n", .{});
    std.debug.print("  User: {s}\n", .{username});
    std.debug.print("  Action: {s}\n", .{action});
    std.debug.print("  IP: {s}\n", .{ip_address});

    manager.logDataAccess(username, action, ip_address) catch |err| {
        std.debug.print("Error logging access: {}\n", .{err});
        return err;
    };

    std.debug.print("\nAccess logged successfully\n", .{});
    std.debug.print("This log entry will be retained as required by GDPR Article 30.\n", .{});
}
