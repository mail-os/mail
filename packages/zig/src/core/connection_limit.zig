//! How many connections one client address may hold at a time.
//!
//! Every listener has a total. On its own, that lets a single client open
//! connections until nobody else gets in, so each address is also held to a
//! share of the total.

const std = @import("std");
const mutex_compat = @import("mutex_compat.zig");

/// A client's identity for limits: an IPv4 address, or the /64 an IPv6 client
/// was given. One IPv6 customer has 2^64 addresses, so counting each address
/// separately limits nothing.
pub const Key = [8]u8;

/// Null for an address that is not one client: an unparsable one, and
/// loopback, which is where a reverse proxy on this host connects from.
pub fn key(ip: []const u8) ?Key {
    const address = std.mem.sliceTo(ip, '%');
    if (std.mem.indexOfScalar(u8, address, ':') == null) return key4(address);
    const wide = parse6(address) orelse return null;
    // ::ffff:a.b.c.d is an IPv4 client on a dual-stack listener.
    if (std.mem.allEqual(u8, wide[0..10], 0) and wide[10] == 0xff and wide[11] == 0xff) return fromIpv4(wide[12..16].*);
    if (std.mem.allEqual(u8, wide[0..15], 0) and wide[15] == 1) return null;
    return wide[0..8].*;
}

fn key4(text: []const u8) ?Key {
    var octets: [4]u8 = undefined;
    var parts = std.mem.splitScalar(u8, text, '.');
    for (&octets) |*octet| octet.* = std.fmt.parseInt(u8, parts.next() orelse return null, 10) catch return null;
    if (parts.next() != null) return null;
    return fromIpv4(octets);
}

fn fromIpv4(octets: [4]u8) ?Key {
    if (octets[0] == 127) return null;
    // 0000::/16 is never a client's own network, so this cannot equal a /64.
    return .{ 0, 0, 0xff, 0xff, octets[0], octets[1], octets[2], octets[3] };
}

fn parse6(text: []const u8) ?[16]u8 {
    var out: [16]u8 = @splat(0);
    const gap = std.mem.indexOf(u8, text, "::");
    const head = text[0 .. gap orelse text.len];
    const used = groups(head, &out) orelse return null;
    if (gap) |at| {
        var tail: [16]u8 = @splat(0);
        const rest = groups(text[at + 2 ..], &tail) orelse return null;
        if (used + rest > 14) return null;
        @memcpy(out[16 - rest ..], tail[0..rest]);
    } else if (used != 16) return null;
    return out;
}

/// Bytes written for colon-separated groups, the last of which may be IPv4.
fn groups(text: []const u8, out: *[16]u8) ?usize {
    if (text.len == 0) return 0;
    var used: usize = 0;
    var parts = std.mem.splitScalar(u8, text, ':');
    while (parts.next()) |part| {
        if (std.mem.indexOfScalar(u8, part, '.') != null) {
            if (parts.next() != null or used + 4 > 16) return null;
            var octets = std.mem.splitScalar(u8, part, '.');
            for (0..4) |_| {
                out[used] = std.fmt.parseInt(u8, octets.next() orelse return null, 10) catch return null;
                used += 1;
            }
            return if (octets.next() == null) used else null;
        }
        if (part.len == 0 or part.len > 4 or used + 2 > 16) return null;
        std.mem.writeInt(u16, out[used..][0..2], std.fmt.parseInt(u16, part, 16) catch return null, .big);
        used += 2;
    }
    return used;
}

/// Half of the total, so one address (a household or an office behind one
/// router is a single address) has plenty and still cannot take everything.
pub fn share(total: usize) usize {
    return @max(total / 2, 1);
}

pub const PerAddress = struct {
    const Entry = struct { key: Key, count: u32 };
    /// More clients than this at once are not counted: the listener's total
    /// still applies, and refusing someone for being unknown would be worse.
    const capacity = 1024;

    mutex: mutex_compat.Mutex = .{},
    entries: [capacity]Entry = undefined,
    len: usize = 0,

    /// Takes one of `limit` places. Pair every success with `release`.
    pub fn acquire(self: *PerAddress, ip: []const u8, limit: usize) bool {
        const id = key(ip) orelse return true;
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.entries[0..self.len]) |*entry| {
            if (!std.mem.eql(u8, &entry.key, &id)) continue;
            if (entry.count >= limit) return false;
            entry.count += 1;
            return true;
        }
        if (self.len == capacity) return true;
        self.entries[self.len] = .{ .key = id, .count = 1 };
        self.len += 1;
        return true;
    }

    pub fn release(self: *PerAddress, ip: []const u8) void {
        const id = key(ip) orelse return;
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.entries[0..self.len], 0..) |*entry, index| {
            if (!std.mem.eql(u8, &entry.key, &id)) continue;
            entry.count -= 1;
            if (entry.count == 0) {
                self.len -= 1;
                self.entries[index] = self.entries[self.len];
            }
            return;
        }
    }
};

const testing = std.testing;

test "one address cannot take every connection" {
    var limiter: PerAddress = .{};
    for (0..3) |_| try testing.expect(limiter.acquire("192.0.2.1", 3));
    try testing.expect(!limiter.acquire("192.0.2.1", 3));
    try testing.expect(!limiter.acquire("::ffff:192.0.2.1", 3));
    try testing.expect(limiter.acquire("192.0.2.2", 3));

    limiter.release("192.0.2.1");
    try testing.expect(limiter.acquire("192.0.2.1", 3));
    for (0..3) |_| limiter.release("192.0.2.1");
    limiter.release("192.0.2.2");
    try testing.expectEqual(@as(usize, 0), limiter.len);
}

test "an IPv6 network counts as one client" {
    var limiter: PerAddress = .{};
    try testing.expect(limiter.acquire("2001:db8:1:2::1", 2));
    try testing.expect(limiter.acquire("2001:db8:1:2:aaaa::9", 2));
    try testing.expect(!limiter.acquire("2001:db8:1:2:ffff:1:2:3", 2));
    try testing.expect(limiter.acquire("2001:db8:1:3::1", 2));
}

test "a proxy on this host is not one client" {
    try testing.expect(key("127.0.0.1") == null);
    try testing.expect(key("::1") == null);
    try testing.expect(key("::ffff:127.0.0.1") == null);
    try testing.expect(key("") == null);
    try testing.expect(key("client") == null);
    try testing.expect(key("2001:db8::1::2") == null);
    try testing.expect(key("1:2:3:4:5:6:7:8:9") == null);
    try testing.expect(key("1.2.3.4.5") == null);
    try testing.expect(key("fe80::1%en0") != null);
}

test "clients beyond the table are still served" {
    var limiter: PerAddress = .{};
    var text: [32]u8 = undefined;
    for (0..PerAddress.capacity + 5) |n| {
        const ip = try std.fmt.bufPrint(&text, "10.0.{d}.{d}", .{ n / 256, n % 256 });
        try testing.expect(limiter.acquire(ip, 1));
    }
    // Releasing one that was never counted changes nothing.
    limiter.release("10.0.4.4");
    try testing.expectEqual(@as(usize, PerAddress.capacity), limiter.len);
}
