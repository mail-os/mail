//! Classic aliases-file resolution for local delivery (role mailboxes:
//! postmaster@, abuse@, tlsrpt@, ...).
//!
//! File format (sendmail-style, one mapping per line):
//!
//!     # comment
//!     postmaster: chris
//!     abuse: chris
//!     tlsrpt: chris
//!
//! Path from SMTP_ALIASES_PATH (default /etc/mail/aliases). The file is
//! re-read at most every 60 seconds, so edits take effect without a
//! restart. Resolution follows chains up to 4 hops (a: b, b: c) and is
//! applied at local-delivery time only — auth/IMAP identities are not
//! aliased.

const std = @import("std");
const mutex_compat = @import("../core/mutex_compat.zig");
const time_compat = @import("../core/time_compat.zig");
const fs_compat = @import("../core/fs_compat.zig");

const reload_interval_seconds: i64 = 60;
const max_hops = 4;

var mutex: mutex_compat.Mutex = .{};
var map: ?std.StringHashMap([]const u8) = null;
var last_load: i64 = 0;

const gpa = std.heap.c_allocator;

fn aliasesPath() []const u8 {
    if (std.c.getenv("SMTP_ALIASES_PATH")) |p| {
        const path = std.mem.sliceTo(p, 0);
        if (path.len > 0) return path;
    }
    return "/etc/mail/aliases";
}

fn clearLocked() void {
    if (map) |*m| {
        var it = m.iterator();
        while (it.next()) |entry| {
            gpa.free(entry.key_ptr.*);
            gpa.free(entry.value_ptr.*);
        }
        m.deinit();
        map = null;
    }
}

fn loadLocked() void {
    const content = fs_compat.readFileAlloc(gpa, aliasesPath()) catch {
        // Keep the existing alias table intact on a transient read error;
        // only initialize an empty map on the first load when no file exists.
        if (map == null) map = std.StringHashMap([]const u8).init(gpa);
        return;
    };
    defer gpa.free(content);

    var next_map = std.StringHashMap([]const u8).init(gpa);
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const alias = std.mem.trim(u8, line[0..colon], " \t");
        const target = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (alias.len == 0 or target.len == 0) continue;

        const alias_copy = std.ascii.allocLowerString(gpa, alias) catch continue;
        const target_copy = gpa.dupe(u8, target) catch {
            gpa.free(alias_copy);
            continue;
        };
        const gop = next_map.getOrPut(alias_copy) catch {
            gpa.free(alias_copy);
            gpa.free(target_copy);
            continue;
        };
        if (gop.found_existing) {
            // Last definition wins, like sendmail newaliases warns about.
            gpa.free(alias_copy);
            gpa.free(gop.value_ptr.*);
        }
        gop.value_ptr.* = target_copy;
    }

    clearLocked();
    map = next_map;
}

fn lookupCaseInsensitive(m: std.StringHashMap([]const u8), key: []const u8) ?[]const u8 {
    if (m.get(key)) |v| return v;
    var lower_buf: [256]u8 = undefined;
    if (key.len <= lower_buf.len) {
        const lower = std.ascii.lowerString(&lower_buf, key);
        return m.get(lower);
    }
    const lower = std.ascii.allocLowerString(gpa, key) catch return null;
    defer gpa.free(lower);
    return m.get(lower);
}

fn resolveLocked(local_part: []const u8) []const u8 {
    const now = time_compat.timestamp();
    if (map == null or now - last_load >= reload_interval_seconds) {
        last_load = now;
        loadLocked();
    }
    var current = local_part;
    var hops: usize = 0;
    while (hops < max_hops) : (hops += 1) {
        const next = lookupCaseInsensitive(map.?, current) orelse return current;
        current = next;
    }
    return current;
}

/// Caller owns the result. Copy while the reload mutex still protects it.
pub fn resolve(allocator: std.mem.Allocator, local_part: []const u8) ![]u8 {
    mutex.lock();
    defer mutex.unlock();
    return allocator.dupe(u8, resolveLocked(local_part));
}

pub fn hasAlias(local_part: []const u8) bool {
    mutex.lock();
    defer mutex.unlock();
    return !std.mem.eql(u8, resolveLocked(local_part), local_part);
}

test "alias file parsing and chains" {
    const testing = std.testing;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();

    // Build a temp aliases file and point resolution at it.
    const path = "/tmp/pantry-mail-aliases-test";
    {
        const f = try fs_compat.cwd().createFile(path, .{});
        defer f.close();
        try f.writeAll("# role mailboxes\npostmaster: chris\nabuse: postmaster\n\nbroken-line\ntlsrpt: chris\n");
    }
    defer fs_compat.cwd().deleteFile(path) catch {};

    mutex.lock();
    clearLocked();
    last_load = 0;
    mutex.unlock();

    // Use the env override via direct load: temporarily set the env var is
    // awkward cross-platform in tests, so load the file directly.
    mutex.lock();
    map = std.StringHashMap([]const u8).init(gpa);
    {
        const content = try fs_compat.readFileAlloc(testing.allocator, path);
        defer testing.allocator.free(content);
        var lines = std.mem.splitScalar(u8, content, '\n');
        while (lines.next()) |raw| {
            const line = std.mem.trim(u8, raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const alias = std.mem.trim(u8, line[0..colon], " \t");
            const target = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (alias.len == 0 or target.len == 0) continue;
            try map.?.put(try gpa.dupe(u8, alias), try gpa.dupe(u8, target));
        }
    }
    last_load = time_compat.timestamp() + 1000; // suppress reload during asserts
    mutex.unlock();

    try testing.expectEqualStrings("chris", (try resolve(arena.allocator(), "postmaster")));
    try testing.expectEqualStrings("chris", (try resolve(arena.allocator(), "POSTMASTER")));
    try testing.expectEqualStrings("chris", (try resolve(arena.allocator(), "abuse"))); // chain: abuse -> postmaster -> chris
    try testing.expectEqualStrings("chris", (try resolve(arena.allocator(), "tlsrpt")));
    try testing.expectEqualStrings("nobody-aliased", (try resolve(arena.allocator(), "nobody-aliased")));

    mutex.lock();
    clearLocked();
    last_load = 0;
    mutex.unlock();
}

test "security: resolved aliases remain owned across reload" {
    mutex.lock();
    clearLocked();
    map = std.StringHashMap([]const u8).init(gpa);
    try map.?.put(try gpa.dupe(u8, "role"), try gpa.dupe(u8, "mailbox"));
    last_load = time_compat.timestamp() + 1000;
    mutex.unlock();
    const result = try resolve(std.testing.allocator, "role");
    defer std.testing.allocator.free(result);
    mutex.lock();
    clearLocked();
    last_load = 0;
    mutex.unlock();
    try std.testing.expectEqualStrings("mailbox", result);
}
