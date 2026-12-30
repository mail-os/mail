const std = @import("std");
const mutex_compat = @import("../core/mutex_compat.zig");
const time_compat = @import("../core/time_compat.zig");
const database = @import("../storage/database.zig");

/// Greylisting implementation for spam prevention with database persistence
/// Temporarily rejects mail from unknown sender/recipient/IP triplets
/// Legitimate mail servers will retry, spam bots typically won't
///
/// Triplets are keyed on the sender's subnet (/24 for IPv4, /64 for IPv6),
/// not the exact IP: large providers (Gmail, Outlook) retry from a rotating
/// pool of hosts, and exact-IP keying makes every retry look like a new
/// triplet so the initial delay never elapses and the mail never delivers.
pub const Greylist = struct {
    allocator: std.mem.Allocator,
    entries: std.StringHashMap(GreylistEntry),
    mutex: mutex_compat.Mutex,
    db: ?*database.Database, // Optional database for persistence

    // Greylisting parameters
    initial_delay: i64 = 300, // 5 minutes - initial block period
    retry_window: i64 = 14400, // 4 hours - window for retries
    auto_whitelist_after: i64 = 36 * 86400, // 36 days - permanent whitelist
    max_entries: usize = 100_000,
    next_cleanup: i64 = 0,

    const GreylistEntry = struct {
        first_seen: i64,
        last_seen: i64,
        allowed: bool,
        retry_count: u32,
    };

    pub fn init(allocator: std.mem.Allocator) Greylist {
        return .{
            .allocator = allocator,
            .entries = std.StringHashMap(GreylistEntry).init(allocator),
            .mutex = .{},
            .db = null,
        };
    }

    /// Initialize with database persistence
    pub fn initWithDB(allocator: std.mem.Allocator, db: *database.Database) !Greylist {
        var greylist = Greylist{
            .allocator = allocator,
            .entries = std.StringHashMap(GreylistEntry).init(allocator),
            .mutex = .{},
            .db = db,
            .initial_delay = 300,
            .retry_window = 14400,
            .auto_whitelist_after = 36 * 86400,
        };

        // Initialize database schema
        try greylist.initSchema();

        // Load existing entries from database
        try greylist.loadFromDB();

        return greylist;
    }

    /// Initialize greylist database schema
    fn initSchema(self: *Greylist) !void {
        if (self.db) |db| {
            const schema =
                \\CREATE TABLE IF NOT EXISTS greylist (
                \\    triplet_key TEXT PRIMARY KEY,
                \\    first_seen INTEGER NOT NULL,
                \\    last_seen INTEGER NOT NULL,
                \\    allowed INTEGER NOT NULL,
                \\    retry_count INTEGER NOT NULL DEFAULT 1
                \\);
                \\
                \\CREATE INDEX IF NOT EXISTS idx_greylist_last_seen ON greylist(last_seen);
                \\CREATE INDEX IF NOT EXISTS idx_greylist_allowed ON greylist(allowed);
            ;

            try db.exec(schema);
        }
    }

    /// Load greylist entries from database
    fn loadFromDB(self: *Greylist) !void {
        if (self.db) |db| {
            const query =
                \\SELECT triplet_key, first_seen, last_seen, allowed, retry_count
                \\FROM greylist
                \\WHERE last_seen > ?1
                \\ORDER BY allowed DESC, last_seen DESC
            ;

            var stmt = try db.prepare(query);
            defer stmt.finalize();

            // Load entries within the auto-whitelist retention window so trusted
            // senders do not get re-greylisted across server restarts.
            const cutoff = time_compat.timestamp() - @as(i64, @intCast(self.auto_whitelist_after));
            try stmt.bind(1, cutoff);

            while (try stmt.step()) {
                if (self.entries.count() >= self.max_entries) break;
                const key = stmt.columnText(0);
                const key_copy = try self.allocator.dupe(u8, key);
                errdefer self.allocator.free(key_copy);

                try self.entries.put(key_copy, .{
                    .first_seen = stmt.columnInt64(1),
                    .last_seen = stmt.columnInt64(2),
                    .allowed = stmt.columnInt64(3) != 0,
                    .retry_count = @intCast(stmt.columnInt64(4)),
                });
            }
        }
    }

    /// Persist entry to database
    fn persistEntry(self: *Greylist, key: []const u8, entry: GreylistEntry) !void {
        if (self.db) |db| {
            const sql =
                \\INSERT OR REPLACE INTO greylist
                \\(triplet_key, first_seen, last_seen, allowed, retry_count)
                \\VALUES (?1, ?2, ?3, ?4, ?5)
            ;

            var stmt = try db.prepare(sql);
            defer stmt.finalize();

            try stmt.bind(1, key);
            try stmt.bind(2, entry.first_seen);
            try stmt.bind(3, entry.last_seen);
            try stmt.bind(4, if (entry.allowed) @as(i64, 1) else @as(i64, 0));
            try stmt.bind(5, @as(i64, @intCast(entry.retry_count)));

            _ = try stmt.step();
        }
    }

    /// Delete old entries from database
    fn cleanupDB(self: *Greylist, cutoff_time: i64, unproven_cutoff: i64) !void {
        if (self.db) |db| {
            const sql = "DELETE FROM greylist WHERE last_seen < ?1 OR (allowed = 0 AND last_seen < ?2)";

            var stmt = try db.prepare(sql);
            defer stmt.finalize();

            try stmt.bind(1, cutoff_time);
            try stmt.bind(2, unproven_cutoff);
            _ = try stmt.step();
        }
    }

    pub fn deinit(self: *Greylist) void {
        self.mutex.lock();
        defer self.mutex.unlock();

        var it = self.entries.keyIterator();
        while (it.next()) |key| {
            self.allocator.free(key.*);
        }
        self.entries.deinit();
    }

    /// Reduce an IP to the prefix used for triplet keying: the first three
    /// octets for IPv4 (/24) or the first four groups for IPv6 (/64). Falls
    /// back to the full string for anything it can't parse, which only makes
    /// greylisting stricter, never more permissive.
    fn subnetPrefix(ip_addr: []const u8) []const u8 {
        if (std.mem.indexOfScalar(u8, ip_addr, ':') == null) {
            // IPv4: keep everything before the last dot
            if (std.mem.lastIndexOfScalar(u8, ip_addr, '.')) |last_dot| {
                return ip_addr[0..last_dot];
            }
            return ip_addr;
        }
        // IPv6: keep the first four colon-separated groups. Abbreviated
        // addresses ("::") may yield fewer groups; use the full string then.
        var colons: usize = 0;
        for (ip_addr, 0..) |c, i| {
            if (c == ':') {
                if (i > 0 and ip_addr[i - 1] == ':') return ip_addr; // "::" abbreviation
                colons += 1;
                if (colons == 4) return ip_addr[0..i];
            }
        }
        return ip_addr;
    }

    fn evictIfFullLocked(self: *Greylist, now: i64) void {
        if (self.entries.count() < self.max_entries) return;
        const cutoff = now - self.auto_whitelist_after - self.retry_window;
        var to_remove: std.ArrayList([]const u8) = .empty;
        defer to_remove.deinit(self.allocator);

        var it = self.entries.iterator();
        while (it.next()) |kv| {
            if (kv.value_ptr.last_seen < cutoff) {
                to_remove.append(self.allocator, kv.key_ptr.*) catch break;
            }
        }
        for (to_remove.items) |k| {
            if (self.entries.fetchRemove(k)) |removed| self.allocator.free(removed.key);
        }

        if (self.entries.count() >= self.max_entries) {
            to_remove.clearRetainingCapacity();
            const target = @max(@as(usize, 1), self.max_entries / 10);
            var kit = self.entries.keyIterator();
            while (kit.next()) |k| {
                to_remove.append(self.allocator, k.*) catch break;
                if (to_remove.items.len >= target) break;
            }
            for (to_remove.items) |k| {
                if (self.entries.fetchRemove(k)) |removed| self.allocator.free(removed.key);
            }
        }
    }

    /// Check if a mail triplet (IP, sender, recipient) should be allowed
    /// Returns true if allowed, false if should be temporarily rejected
    pub fn checkTriplet(
        self: *Greylist,
        ip_addr: []const u8,
        mail_from: []const u8,
        rcpt_to: []const u8,
    ) !bool {
        // Normalize sender/recipient casing so case variations share the same triplet.
        var from_buf: [320]u8 = undefined;
        var rcpt_buf: [320]u8 = undefined;
        const norm_from = if (mail_from.len <= from_buf.len) std.ascii.lowerString(from_buf[0..mail_from.len], mail_from) else mail_from;
        const norm_rcpt = if (rcpt_to.len <= rcpt_buf.len) std.ascii.lowerString(rcpt_buf[0..rcpt_to.len], rcpt_to) else rcpt_to;

        // Create triplet key
        const key = try std.fmt.allocPrint(
            self.allocator,
            "{s}|{s}|{s}",
            .{ subnetPrefix(ip_addr), norm_from, norm_rcpt },
        );
        defer self.allocator.free(key);

        const now = time_compat.timestamp();
        self.cleanupWhenDue(now);
        var allowed_result = false;
        var persist_entry: ?GreylistEntry = null;

        {
            self.mutex.lock();
            defer self.mutex.unlock();

            if (self.entries.get(key)) |entry| {
                // Entry exists - check if it should be allowed
                const time_since_first = now - entry.first_seen;

                if (entry.allowed) {
                    var updated_entry = entry;
                    updated_entry.last_seen = now;
                    persist_entry = self.updateEntryLocked(key, updated_entry, now);
                    allowed_result = true;
                } else if (time_since_first > self.retry_window) {
                    // If retry window has elapsed without a timely retry, reset the triplet.
                    const reset_entry = GreylistEntry{
                        .first_seen = now,
                        .last_seen = now,
                        .allowed = false,
                        .retry_count = 1,
                    };
                    persist_entry = self.updateEntryLocked(key, reset_entry, now);
                    allowed_result = false;
                } else if (time_since_first >= self.initial_delay) {
                    // Delay has passed - allow and update
                    var updated_entry = entry;
                    updated_entry.allowed = true;
                    updated_entry.retry_count +|= 1;
                    updated_entry.last_seen = now;
                    persist_entry = self.updateEntryLocked(key, updated_entry, now);
                    allowed_result = true;
                } else {
                    // Still within initial delay - reject but update retry count
                    var updated_entry = entry;
                    updated_entry.retry_count +|= 1;
                    updated_entry.last_seen = now;
                    persist_entry = self.updateEntryLocked(key, updated_entry, now);
                    allowed_result = false;
                }
            } else {
                // New triplet - add to greylist and reject
                self.evictIfFullLocked(now);
                const stored_key = try self.allocator.dupe(u8, key);
                errdefer self.allocator.free(stored_key);
                const new_entry = GreylistEntry{
                    .first_seen = now,
                    .last_seen = now,
                    .allowed = false,
                    .retry_count = 1,
                };
                try self.entries.put(stored_key, new_entry);
                persist_entry = new_entry;
                allowed_result = false;
            }
        }

        // Persist to database outside the mutex
        if (persist_entry) |entry_to_save| {
            try self.persistEntry(key, entry_to_save);
        }

        return allowed_result;
    }

    /// Immediately whitelist a triplet, bypassing the initial delay. Used for
    /// senders whose connecting IP passed SPF: the IP is a sanctioned MTA for
    /// the sender domain, so the retry test proves nothing and only delays
    /// (or, with rotating provider IPs, permanently blocks) legitimate mail.
    pub fn markAllowed(
        self: *Greylist,
        ip_addr: []const u8,
        mail_from: []const u8,
        rcpt_to: []const u8,
    ) !void {
        var from_buf: [320]u8 = undefined;
        var rcpt_buf: [320]u8 = undefined;
        const norm_from = if (mail_from.len <= from_buf.len) std.ascii.lowerString(from_buf[0..mail_from.len], mail_from) else mail_from;
        const norm_rcpt = if (rcpt_to.len <= rcpt_buf.len) std.ascii.lowerString(rcpt_buf[0..rcpt_to.len], rcpt_to) else rcpt_to;

        const key = try std.fmt.allocPrint(
            self.allocator,
            "{s}|{s}|{s}",
            .{ subnetPrefix(ip_addr), norm_from, norm_rcpt },
        );
        defer self.allocator.free(key);

        const now = time_compat.timestamp();
        var persist_entry: GreylistEntry = undefined;

        {
            self.mutex.lock();
            defer self.mutex.unlock();

            if (self.entries.getPtr(key)) |entry| {
                entry.allowed = true;
                entry.last_seen = now;
                persist_entry = entry.*;
            } else {
                self.evictIfFullLocked(now);
                const stored_key = try self.allocator.dupe(u8, key);
                errdefer self.allocator.free(stored_key);
                const new_entry = GreylistEntry{
                    .first_seen = now,
                    .last_seen = now,
                    .allowed = true,
                    .retry_count = 1,
                };
                try self.entries.put(stored_key, new_entry);
                persist_entry = new_entry;
            }
        }

        try self.persistEntry(key, persist_entry);
    }

    fn updateEntryLocked(self: *Greylist, key: []const u8, entry: GreylistEntry, now: i64) ?GreylistEntry {
        // Check if should be auto-whitelisted
        const time_since_first = now - entry.first_seen;
        var updated = entry;
        updated.last_seen = now;

        if (time_since_first >= self.auto_whitelist_after) {
            updated.allowed = true;
        }

        if (self.entries.getPtr(key)) |val_ptr| {
            val_ptr.* = updated;
            return updated;
        }
        return null;
    }

    /// Forget expired senders once an hour. Anyone can add an entry by naming
    /// a new sender address, so nothing else keeps the table small.
    fn cleanupWhenDue(self: *Greylist, now: i64) void {
        {
            self.mutex.lock();
            defer self.mutex.unlock();
            if (now < self.next_cleanup) return;
            self.next_cleanup = now + 3600;
        }
        self.cleanup() catch |err| std.log.warn("greylist cleanup failed: {}", .{err});
    }

    /// Clean up old entries to prevent memory growth
    pub fn cleanup(self: *Greylist) !void {
        const now = time_compat.timestamp();
        const cutoff = now - self.auto_whitelist_after - self.retry_window;
        // A sender that never came back in time starts over anyway.
        const unproven_cutoff = now - self.retry_window;

        {
            self.mutex.lock();
            defer self.mutex.unlock();

            var to_remove: std.ArrayList([]const u8) = .empty;
            defer to_remove.deinit(self.allocator);

            // Find entries to remove
            var it = self.entries.iterator();
            while (it.next()) |kv| {
                if (kv.value_ptr.last_seen < cutoff or (!kv.value_ptr.allowed and kv.value_ptr.last_seen < unproven_cutoff)) {
                    try to_remove.append(self.allocator, kv.key_ptr.*);
                }
            }

            // Remove old entries from memory
            for (to_remove.items) |key| {
                if (self.entries.fetchRemove(key)) |removed| {
                    self.allocator.free(removed.key);
                }
            }
        }

        // Cleanup database outside the mutex
        try self.cleanupDB(cutoff, unproven_cutoff);
    }

    /// Get statistics about the greylist
    pub fn getStats(self: *Greylist) GreylistStats {
        self.mutex.lock();
        defer self.mutex.unlock();

        var stats = GreylistStats{
            .total_entries = 0,
            .allowed_entries = 0,
            .blocked_entries = 0,
        };

        var it = self.entries.valueIterator();
        while (it.next()) |entry| {
            stats.total_entries += 1;
            if (entry.allowed) {
                stats.allowed_entries += 1;
            } else {
                stats.blocked_entries += 1;
            }
        }

        return stats;
    }
};

pub const GreylistStats = struct {
    total_entries: usize,
    allowed_entries: usize,
    blocked_entries: usize,
};

test "greylisting basic flow" {
    const testing = std.testing;
    var greylist = Greylist.init(testing.allocator);
    defer greylist.deinit();

    // First attempt should be rejected
    const first = try greylist.checkTriplet("192.168.1.1", "sender@example.com", "recipient@example.com");
    try testing.expect(!first);

    // Immediate retry should still be rejected
    const second = try greylist.checkTriplet("192.168.1.1", "sender@example.com", "recipient@example.com");
    try testing.expect(!second);

    // Simulate time passage (we can't actually wait, so this tests the logic)
    // In production, the server would retry after the delay
}

test "senders that never came back are forgotten, proven ones are kept" {
    const t = std.testing;
    var db = try database.Database.init(t.allocator, ":memory:");
    defer db.deinit();
    var list = try Greylist.initWithDB(t.allocator, &db);
    defer list.deinit();
    try t.expect(!try list.checkTriplet("192.0.2.1", "once@spam.test", "me@test.local"));
    try list.markAllowed("192.0.2.1", "friend@good.test", "me@test.local");
    const day_ago = time_compat.timestamp() - 86400;
    var it = list.entries.valueIterator();
    while (it.next()) |entry| entry.last_seen = day_ago;
    const age = try db.prepare("UPDATE greylist SET last_seen=?1");
    defer age.finalize();
    try age.bind(1, day_ago);
    _ = try age.step();
    list.next_cleanup = 0;
    list.cleanupWhenDue(time_compat.timestamp());
    try t.expectEqual(@as(usize, 1), list.entries.count());
    var restarted = try Greylist.initWithDB(t.allocator, &db);
    defer restarted.deinit();
    try t.expectEqual(@as(usize, 1), restarted.entries.count());
}

test "greylisting keys by subnet so provider retries from sibling IPs share a triplet" {
    const testing = std.testing;
    var greylist = Greylist.init(testing.allocator);
    defer greylist.deinit();
    greylist.initial_delay = 0; // pass immediately on the second attempt

    // First attempt from one Gmail farm host
    const first = try greylist.checkTriplet("209.85.160.46", "sender@gmail.com", "info@example.com");
    try testing.expect(!first);

    // Retry from a sibling host in the same /24 must match the same triplet
    const retry = try greylist.checkTriplet("209.85.160.99", "sender@gmail.com", "info@example.com");
    try testing.expect(retry);

    // A different /24 is still a new triplet
    const other = try greylist.checkTriplet("209.85.161.46", "sender@gmail.com", "info@example.com");
    try testing.expect(!other);
}

test "markAllowed bypasses the initial delay" {
    const testing = std.testing;
    var greylist = Greylist.init(testing.allocator);
    defer greylist.deinit();

    // Rejected on first contact
    const first = try greylist.checkTriplet("209.85.160.46", "sender@gmail.com", "info@example.com");
    try testing.expect(!first);

    // SPF pass -> whitelist immediately; a retry from another IP in the
    // subnet is allowed with no delay
    try greylist.markAllowed("209.85.160.46", "sender@gmail.com", "info@example.com");
    const retry = try greylist.checkTriplet("209.85.160.12", "sender@gmail.com", "info@example.com");
    try testing.expect(retry);
}

test "subnetPrefix handles ipv4 and ipv6" {
    const testing = std.testing;
    try testing.expectEqualStrings("209.85.160", Greylist.subnetPrefix("209.85.160.46"));
    try testing.expectEqualStrings("2001:db8:1:2", Greylist.subnetPrefix("2001:db8:1:2:3:4:5:6"));
    // Abbreviated IPv6 and non-IP strings fall back to the full string
    try testing.expectEqualStrings("2001:db8::1", Greylist.subnetPrefix("2001:db8::1"));
    try testing.expectEqualStrings("localhost", Greylist.subnetPrefix("localhost"));
}
