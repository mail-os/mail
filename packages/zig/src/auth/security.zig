const std = @import("std");
const connection_limit = @import("../core/connection_limit.zig");
const mutex_compat = @import("../core/mutex_compat.zig");
const time_compat = @import("../core/time_compat.zig");

pub const RateLimiter = struct {
    allocator: std.mem.Allocator,
    ip_counters: std.StringHashMap(RateCounter),
    user_counters: std.StringHashMap(RateCounter),
    auth_counters: std.StringHashMap(RateCounter),
    max_auth_attempts: u32 = 10,
    auth_window_seconds: i64 = 300,
    window_seconds: u64,
    max_requests: u32,
    max_requests_per_user: u32,
    cleanup_interval_seconds: u64,
    mutex: mutex_compat.Mutex,
    cleanup_thread: ?std.Thread,
    should_stop: std.atomic.Value(bool),
    // Opportunistic-sweep counter: every N operations, expired counters are
    // removed inline. (The old "time bucket" cleanup machinery stored
    // borrowed identifier slices that could alias freed session buffers and
    // was never wired up; counters grew until restart.)
    ops_since_sweep: u32,

    const RateCounter = struct {
        count: u32,
        window_start: i64,
        last_request: i64,
    };

    /// Run an inline sweep after this many checkAndIncrement* calls.
    const sweep_every_ops: u32 = 4096;
    /// Hard cap per counter map to prevent unbounded memory growth under flood load.
    const max_entries_per_map: usize = 65_536;

    pub fn init(allocator: std.mem.Allocator, window_seconds: u64, max_requests: u32, max_requests_per_user: u32, cleanup_interval_seconds: u64) RateLimiter {
        return RateLimiter{
            .allocator = allocator,
            .ip_counters = std.StringHashMap(RateCounter).init(allocator),
            .user_counters = std.StringHashMap(RateCounter).init(allocator),
            .auth_counters = std.StringHashMap(RateCounter).init(allocator),
            .window_seconds = window_seconds,
            .max_requests = max_requests,
            .max_requests_per_user = max_requests_per_user,
            .cleanup_interval_seconds = cleanup_interval_seconds,
            .mutex = mutex_compat.Mutex{},
            .cleanup_thread = null,
            .should_stop = std.atomic.Value(bool).init(false),
            .ops_since_sweep = 0,
        };
    }

    /// What an address is counted under: an IPv6 customer owns a whole /64, so
    /// a limit per address would be no limit. Everything else keeps its text.
    fn clientKey(buffer: *connection_limit.Key, address: []const u8) []const u8 {
        if (std.mem.indexOfScalar(u8, address, ':') == null) return address;
        buffer.* = connection_limit.key(address) orelse return address;
        return buffer;
    }

    /// Start automatic cleanup in background thread
    pub fn startAutomaticCleanup(self: *RateLimiter) !void {
        if (self.cleanup_thread != null) {
            return error.CleanupAlreadyRunning;
        }

        self.should_stop.store(false, .monotonic);
        self.cleanup_thread = try std.Thread.spawn(.{}, cleanupWorker, .{self});
    }

    /// Stop automatic cleanup
    pub fn stopAutomaticCleanup(self: *RateLimiter) void {
        if (self.cleanup_thread) |thread| {
            self.should_stop.store(true, .monotonic);
            thread.join();
            self.cleanup_thread = null;
        }
    }

    fn cleanupWorker(self: *RateLimiter) void {
        // Use configurable cleanup interval
        const cleanup_interval_ns = self.cleanup_interval_seconds * std.time.ns_per_s;

        while (!self.should_stop.load(.monotonic)) {
            // Sleep in smaller intervals to allow quick shutdown
            var remaining = cleanup_interval_ns;
            while (remaining > 0 and !self.should_stop.load(.monotonic)) {
                const sleep_time = @min(remaining, 10 * std.time.ns_per_s);
                time_compat.sleep(sleep_time);
                remaining -= sleep_time;
            }

            if (!self.should_stop.load(.monotonic)) {
                self.cleanup();
            }
        }
    }

    pub fn deinit(self: *RateLimiter) void {
        // Stop cleanup thread if running
        self.stopAutomaticCleanup();

        // Clean up IP counters
        var ip_it = self.ip_counters.iterator();
        while (ip_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }
        self.ip_counters.deinit();

        // Clean up user counters
        var user_it = self.user_counters.iterator();
        while (user_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }
        self.user_counters.deinit();
        var auth_it = self.auth_counters.keyIterator();
        while (auth_it.next()) |key| self.allocator.free(key.*);
        self.auth_counters.deinit();
    }

    pub const AuthAttempt = struct { window_start: i64 };

    /// Reserve before hashing so concurrent connections share the same budget.
    /// Successful attempts release only their own reservation, preserving failures.
    pub fn beginAuthAttempt(self: *RateLimiter, address: []const u8) !?AuthAttempt {
        var address_key: connection_limit.Key = undefined;
        const ip = clientKey(&address_key, address);
        self.mutex.lock();
        defer self.mutex.unlock();
        const now = time_compat.timestamp();
        self.maybeSweepLocked(now);
        if (self.max_auth_attempts == 0) return null;
        var window_start = now;
        if (self.auth_counters.getPtr(ip)) |counter| {
            if (now - counter.window_start >= self.auth_window_seconds)
                counter.* = .{ .count = 0, .window_start = now, .last_request = now };
            if (counter.count >= self.max_auth_attempts) return null;
            counter.count += 1;
            counter.last_request = now;
            window_start = counter.window_start;
        } else {
            self.ensureMapCapacityLocked(&self.auth_counters, now, self.auth_window_seconds);
            const key = try self.allocator.dupe(u8, ip);
            errdefer self.allocator.free(key);
            try self.auth_counters.put(key, .{ .count = 1, .window_start = now, .last_request = now });
        }
        return .{ .window_start = window_start };
    }

    pub fn finishAuthSuccess(self: *RateLimiter, address: []const u8, attempt: AuthAttempt) void {
        var address_key: connection_limit.Key = undefined;
        const ip = clientKey(&address_key, address);
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.auth_counters.getPtr(ip)) |counter| {
            if (counter.window_start == attempt.window_start) counter.count -|= 1;
        }
    }

    pub fn checkAndIncrement(self: *RateLimiter, address: []const u8) !bool {
        var address_key: connection_limit.Key = undefined;
        const ip = clientKey(&address_key, address);
        self.mutex.lock();
        defer self.mutex.unlock();

        const now = time_compat.timestamp();
        self.maybeSweepLocked(now);

        if (self.ip_counters.get(ip)) |counter| {
            const elapsed = now - counter.window_start;

            if (elapsed >= self.window_seconds) {
                // Reset window
                try self.ip_counters.put(ip, RateCounter{
                    .count = 1,
                    .window_start = now,
                    .last_request = now,
                });
                return true;
            } else if (counter.count >= self.max_requests) {
                // Rate limit exceeded
                return false;
            } else {
                // Increment counter
                try self.ip_counters.put(ip, RateCounter{
                    .count = counter.count +| 1,
                    .window_start = counter.window_start,
                    .last_request = now,
                });
                return true;
            }
        } else {
            // New IP
            self.ensureMapCapacityLocked(&self.ip_counters, now, @intCast(self.window_seconds));
            const ip_copy = try self.allocator.dupe(u8, ip);
            errdefer self.allocator.free(ip_copy);
            try self.ip_counters.put(ip_copy, RateCounter{
                .count = 1,
                .window_start = now,
                .last_request = now,
            });
            return true;
        }
    }

    /// Check and increment rate limit for authenticated user
    pub fn checkAndIncrementUser(self: *RateLimiter, user: []const u8) !bool {
        self.mutex.lock();
        defer self.mutex.unlock();

        const now = time_compat.timestamp();
        self.maybeSweepLocked(now);

        if (self.user_counters.get(user)) |counter| {
            const elapsed = now - counter.window_start;

            if (elapsed >= self.window_seconds) {
                // Reset window
                try self.user_counters.put(user, RateCounter{
                    .count = 1,
                    .window_start = now,
                    .last_request = now,
                });
                return true;
            } else if (counter.count >= self.max_requests_per_user) {
                // Rate limit exceeded
                return false;
            } else {
                // Increment counter
                try self.user_counters.put(user, RateCounter{
                    .count = counter.count +| 1,
                    .window_start = counter.window_start,
                    .last_request = now,
                });
                return true;
            }
        } else {
            // New user
            self.ensureMapCapacityLocked(&self.user_counters, now, @intCast(self.window_seconds));
            const user_copy = try self.allocator.dupe(u8, user);
            errdefer self.allocator.free(user_copy);
            try self.user_counters.put(user_copy, RateCounter{
                .count = 1,
                .window_start = now,
                .last_request = now,
            });
            return true;
        }
    }

    /// Inline sweep every `sweep_every_ops` operations so stale counters
    /// (one per unique client IP / user, forever) can't grow unboundedly
    /// even when no background cleanup thread is running. Caller holds the
    /// mutex.
    fn ensureMapCapacityLocked(
        self: *RateLimiter,
        map: *std.StringHashMap(RateCounter),
        now: i64,
        window_secs: i64,
    ) void {
        if (map.count() < max_entries_per_map) return;

        // First evict stale entries from this map
        const cutoff = now - window_secs * 2;
        var to_remove: std.ArrayList([]const u8) = .empty;
        defer to_remove.deinit(self.allocator);

        var it = map.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.last_request < cutoff) {
                to_remove.append(self.allocator, entry.key_ptr.*) catch break;
            }
        }
        for (to_remove.items) |k| {
            if (map.fetchRemove(k)) |removed| self.allocator.free(removed.key);
        }

        // Under active flood where all keys are recent, evict an arbitrary batch
        if (map.count() >= max_entries_per_map) {
            to_remove.clearRetainingCapacity();
            const target = max_entries_per_map / 8;
            var kit = map.keyIterator();
            while (kit.next()) |k| {
                to_remove.append(self.allocator, k.*) catch break;
                if (to_remove.items.len >= target) break;
            }
            for (to_remove.items) |k| {
                if (map.fetchRemove(k)) |removed| self.allocator.free(removed.key);
            }
        }
    }

    fn maybeSweepLocked(self: *RateLimiter, now: i64) void {
        self.ops_since_sweep +%= 1;
        if (self.ops_since_sweep < sweep_every_ops) return;
        self.ops_since_sweep = 0;
        self.sweepLocked(now);
    }

    fn sweepLocked(self: *RateLimiter, now: i64) void {
        const cutoff = now - @as(i64, @intCast(self.window_seconds * 2));

        var stale: std.ArrayList([]const u8) = .empty;
        defer stale.deinit(self.allocator);

        var ip_it = self.ip_counters.iterator();
        while (ip_it.next()) |entry| {
            if (entry.value_ptr.last_request < cutoff) {
                stale.append(self.allocator, entry.key_ptr.*) catch break;
            }
        }
        for (stale.items) |key| {
            if (self.ip_counters.fetchRemove(key)) |removed| {
                self.allocator.free(removed.key);
            }
        }
        stale.clearRetainingCapacity();

        var user_it = self.user_counters.iterator();
        while (user_it.next()) |entry| {
            if (entry.value_ptr.last_request < cutoff) {
                stale.append(self.allocator, entry.key_ptr.*) catch break;
            }
        }
        for (stale.items) |key| {
            if (self.user_counters.fetchRemove(key)) |removed| {
                self.allocator.free(removed.key);
            }
        }
        stale.clearRetainingCapacity();
        var auth_it = self.auth_counters.iterator();
        while (auth_it.next()) |entry| {
            if (entry.value_ptr.last_request < now - self.auth_window_seconds * 2)
                stale.append(self.allocator, entry.key_ptr.*) catch break;
        }
        for (stale.items) |key| {
            if (self.auth_counters.fetchRemove(key)) |removed| self.allocator.free(removed.key);
        }
    }

    pub fn getRemainingRequests(self: *RateLimiter, address: []const u8) u32 {
        var address_key: connection_limit.Key = undefined;
        const ip = clientKey(&address_key, address);
        self.mutex.lock();
        defer self.mutex.unlock();

        const now = time_compat.timestamp();

        if (self.ip_counters.get(ip)) |counter| {
            const elapsed = now - counter.window_start;

            if (elapsed >= self.window_seconds) {
                return self.max_requests;
            } else if (counter.count >= self.max_requests) {
                return 0;
            } else {
                return self.max_requests - counter.count;
            }
        }

        return self.max_requests;
    }

    /// Get remaining requests for authenticated user
    pub fn getRemainingRequestsUser(self: *RateLimiter, user: []const u8) u32 {
        self.mutex.lock();
        defer self.mutex.unlock();

        const now = time_compat.timestamp();

        if (self.user_counters.get(user)) |counter| {
            const elapsed = now - counter.window_start;

            if (elapsed >= self.window_seconds) {
                return self.max_requests_per_user;
            } else if (counter.count >= self.max_requests_per_user) {
                return 0;
            } else {
                return self.max_requests_per_user - counter.count;
            }
        }

        return self.max_requests_per_user;
    }

    /// Clean up old rate limit entries (call periodically)
    /// O(1) cleanup using bucket-based approach instead of O(n) iteration
    pub fn cleanup(self: *RateLimiter) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.sweepLocked(time_compat.timestamp());
    }

    pub fn getStats(self: *RateLimiter) struct { tracked_ips: usize, tracked_users: usize, total_requests: u64, total_user_requests: u64 } {
        self.mutex.lock();
        defer self.mutex.unlock();

        var total: u64 = 0;
        var ip_it = self.ip_counters.valueIterator();
        while (ip_it.next()) |counter| {
            total += counter.count;
        }

        var user_total: u64 = 0;
        var user_it = self.user_counters.valueIterator();
        while (user_it.next()) |counter| {
            user_total += counter.count;
        }

        return .{
            .tracked_ips = self.ip_counters.count(),
            .tracked_users = self.user_counters.count(),
            .total_requests = total,
            .total_user_requests = user_total,
        };
    }
};

pub fn validateEmailAddress(email: []const u8) bool {
    // RFC 5321 / RFC 5322 email validation
    if (email.len == 0 or email.len > 254) return false;

    // SECURITY: Reject null bytes and control characters
    for (email) |c| {
        if (c < 32 or c == 127 or c == 0) return false;
    }

    const at_pos = std.mem.indexOf(u8, email, "@") orelse return false;

    // Reject multiple @ signs
    if (std.mem.lastIndexOf(u8, email, "@") != at_pos) return false;

    if (at_pos == 0 or at_pos == email.len - 1) return false;

    const local_part = email[0..at_pos];
    const domain_part = email[at_pos + 1 ..];

    if (local_part.len == 0 or local_part.len > 64) return false;
    if (domain_part.len == 0 or domain_part.len > 255) return false;

    // Reject leading/trailing dots in local part
    if (local_part[0] == '.' or local_part[local_part.len - 1] == '.') return false;

    // Reject consecutive dots in local part
    if (std.mem.indexOf(u8, local_part, "..") != null) return false;

    // Domain validation
    // Must have at least one dot
    if (std.mem.indexOf(u8, domain_part, ".") == null) return false;

    // Reject leading/trailing dots and hyphens in domain
    if (domain_part[0] == '.' or domain_part[domain_part.len - 1] == '.') return false;
    if (domain_part[0] == '-' or domain_part[domain_part.len - 1] == '-') return false;

    // Reject consecutive dots in domain
    if (std.mem.indexOf(u8, domain_part, "..") != null) return false;

    // Validate domain characters (letters, digits, hyphens, dots)
    for (domain_part) |c| {
        const valid = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '.' or c == '-';
        if (!valid) return false;
    }

    return true;
}

pub fn sanitizeInput(input: []const u8) bool {
    // Check for common injection patterns
    if (std.mem.indexOf(u8, input, "\x00") != null) return false; // Null bytes

    // Block ALL CRLF sequences to prevent header injection
    if (std.mem.indexOf(u8, input, "\r\n") != null) return false;
    if (std.mem.indexOf(u8, input, "\n") != null) return false;
    if (std.mem.indexOf(u8, input, "\r") != null) return false;

    return true;
}

pub fn isValidHostname(hostname: []const u8) bool {
    if (hostname.len == 0 or hostname.len > 255) return false;

    // Check for valid characters
    for (hostname) |c| {
        const valid = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '.' or c == '-';

        if (!valid) return false;
    }

    return true;
}

test "security: failed login budget is shared independently of message quotas" {
    var limiter = RateLimiter.init(std.testing.allocator, 3600, 1000, 1000, 3600);
    defer limiter.deinit();
    limiter.max_auth_attempts = 2;
    const first = (try limiter.beginAuthAttempt("1.2.3.4")).?;
    limiter.finishAuthSuccess("1.2.3.4", first);
    try std.testing.expect((try limiter.beginAuthAttempt("1.2.3.4")) != null);
    try std.testing.expect((try limiter.beginAuthAttempt("1.2.3.4")) != null);
    try std.testing.expect((try limiter.beginAuthAttempt("1.2.3.4")) == null);
    try std.testing.expect(try limiter.checkAndIncrement("1.2.3.4"));
    try std.testing.expect((try limiter.beginAuthAttempt("4.3.2.1")) != null);
}

test "security: a late authentication success cannot refund a new window" {
    var limiter = RateLimiter.init(std.testing.allocator, 300, 10, 10, 300);
    defer limiter.deinit();
    const old = (try limiter.beginAuthAttempt("192.0.2.1")).?;
    const counter = limiter.auth_counters.getPtr("192.0.2.1").?;
    // Simulate the window rolling over while the first KDF is still running.
    counter.window_start = old.window_start + 1;
    counter.count = 0;
    const current = (try limiter.beginAuthAttempt("192.0.2.1")).?;
    limiter.finishAuthSuccess("192.0.2.1", old);
    try std.testing.expectEqual(@as(u32, 1), counter.count);
    limiter.finishAuthSuccess("192.0.2.1", current);
    try std.testing.expectEqual(@as(u32, 0), counter.count);
}

test "security: failed logins from one IPv6 network share a budget" {
    var limiter = RateLimiter.init(std.testing.allocator, 3600, 1000, 1000, 3600);
    defer limiter.deinit();
    limiter.max_auth_attempts = 2;
    try std.testing.expect(try limiter.beginAuthAttempt("2001:db8:1:2::1") != null);
    try std.testing.expect(try limiter.beginAuthAttempt("2001:db8:1:2::2") != null);
    try std.testing.expect(try limiter.beginAuthAttempt("2001:db8:1:2:9::3") == null);
    try std.testing.expect(try limiter.beginAuthAttempt("2001:db8:1:3::1") != null);
    try std.testing.expect(try limiter.beginAuthAttempt("192.0.2.1") != null);
}
