const std = @import("std");
const io_compat = @import("../core/io_compat.zig");
const posix = std.posix;
const database = @import("../storage/database.zig");
const client_passwords = @import("../storage/client_passwords.zig");
const password_mod = @import("password.zig");
const security = @import("security.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const mutex_compat = @import("../core/mutex_compat.zig");
const mailbox_domains = @import("../core/mailbox_domains.zig");
const log_safe = @import("../core/log_safe.zig");

/// Get current unix timestamp in seconds
fn getCurrentTimestamp() i64 {
    var ts: std.c.timespec = undefined;
    const rc = std.c.clock_gettime(.REALTIME, &ts);
    if (rc != 0) return 0;
    return ts.sec;
}

/// Convert bytes to lowercase hex string
fn bytesToHex(bytes: []const u8, out: []u8) void {
    const hex_chars = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
}

/// Constant-time byte comparison to prevent timing attacks.
/// Returns true if a and b are equal. Both slices must be the same length.
pub fn constantTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| {
        diff |= x ^ y;
    }
    return diff == 0;
}

pub const Credentials = struct {
    username: []const u8,
    password: []const u8,
};

pub const ClientIdentity = struct {
    username: []const u8,
    credential_id: ?i64 = null,
};

/// HTTP Digest Authentication parameters (RFC 7616)
pub const DigestAuthParams = struct {
    username: []const u8,
    realm: []const u8,
    nonce: []const u8,
    uri: []const u8,
    response: []const u8,
    qop: ?[]const u8 = null,
    nc: ?[]const u8 = null,
    cnonce: ?[]const u8 = null,
    algorithm: ?[]const u8 = null,

    pub fn deinit(self: *DigestAuthParams, allocator: std.mem.Allocator) void {
        allocator.free(self.username);
        allocator.free(self.realm);
        allocator.free(self.nonce);
        allocator.free(self.uri);
        allocator.free(self.response);
        if (self.qop) |q| allocator.free(q);
        if (self.nc) |n| allocator.free(n);
        if (self.cnonce) |c| allocator.free(c);
        if (self.algorithm) |a| allocator.free(a);
    }
};

/// Nonce manager for Digest authentication
pub const NonceManager = struct {
    const NonceState = struct { created: i64, highest_count: u32 = 0, seen_counts: u64 = 0 };
    allocator: std.mem.Allocator,
    nonces: std.StringHashMap(NonceState),
    max_age_seconds: i64 = 300, // 5 minutes
    generation_count: u32 = 0,
    max_nonces: u32 = 4096, // Hard cap to prevent unbounded growth
    mutex: mutex_compat.Mutex = .{}, // Thread safety for concurrent connections

    pub fn init(allocator: std.mem.Allocator) NonceManager {
        return .{
            .allocator = allocator,
            .nonces = std.StringHashMap(NonceState).init(allocator),
        };
    }

    pub fn deinit(self: *NonceManager) void {
        var iter = self.nonces.keyIterator();
        while (iter.next()) |key| {
            self.allocator.free(key.*);
        }
        self.nonces.deinit();
    }

    /// Generate a new cryptographically random nonce (no predictable components).
    /// Returns the 64-byte hex nonce by value so callers never hold a dangling
    /// pointer into `self.nonces` after releasing `self.mutex`.
    pub fn generateNonce(self: *NonceManager) ![64]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();

        var random_bytes: [32]u8 = undefined;
        io_compat.randomBytes(&random_bytes);

        const now = getCurrentTimestamp();

        // Nonce is purely random hex — no timestamp or other predictable data
        var hex_buf: [64]u8 = undefined;
        bytesToHex(&random_bytes, &hex_buf);

        const nonce = try self.allocator.dupe(u8, &hex_buf);
        errdefer self.allocator.free(nonce);

        // Deterministic cleanup every 64 generations (instead of random sampling)
        self.generation_count +%= 1;
        if (self.generation_count % 64 == 0 and self.nonces.count() > 0) {
            self.cleanupLocked();
        }

        // Hard cap: if still over limit after cleanup, reject to prevent memory exhaustion
        if (self.nonces.count() >= self.max_nonces) {
            self.cleanupLocked();
            if (self.nonces.count() >= self.max_nonces) {
                return error.TooManyNonces;
            }
        }

        try self.nonces.put(nonce, .{ .created = now });
        return hex_buf;
    }

    /// Validate a nonce (check it exists and hasn't expired)
    pub fn validateNonce(self: *NonceManager, nonce: []const u8) bool {
        self.mutex.lock();
        defer self.mutex.unlock();

        const created = self.nonces.get(nonce) orelse return false;
        const now = getCurrentTimestamp();
        return (now - created.created) < self.max_age_seconds;
    }

    /// Claim a proof once while allowing qop=auth clients to increment nc.
    /// A 64-request window also accepts distinct parallel requests out of order.
    pub fn consumeNonce(self: *NonceManager, nonce: []const u8, count: ?u32) error{StaleDigestNonce}!bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        const state = self.nonces.getPtr(nonce) orelse return error.StaleDigestNonce;
        if (getCurrentTimestamp() - state.created >= self.max_age_seconds) return error.StaleDigestNonce;
        if (count) |next| {
            if (next == 0) return false;
            if (next > state.highest_count) {
                const shift = next - state.highest_count;
                state.seen_counts = if (shift >= 64) 1 else (state.seen_counts << @intCast(shift)) | 1;
                state.highest_count = next;
            } else {
                const behind = state.highest_count - next;
                if (behind >= 64) return false;
                const bit = @as(u64, 1) << @intCast(behind);
                if (state.seen_counts & bit != 0) return false;
                state.seen_counts |= bit;
            }
            return true;
        }
        // Legacy proofs without qop have no replay counter and remain one-use.
        const entry = self.nonces.fetchRemove(nonce).?;
        self.allocator.free(entry.key);
        return true;
    }

    /// Remove a used nonce (for one-time use)
    pub fn invalidateNonce(self: *NonceManager, nonce: []const u8) void {
        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.nonces.fetchRemove(nonce)) |entry| {
            self.allocator.free(entry.key);
        }
    }

    /// Cleanup expired nonces (public, acquires lock)
    pub fn cleanup(self: *NonceManager) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.cleanupLocked();
    }

    /// Cleanup expired nonces (internal, caller must hold lock)
    fn cleanupLocked(self: *NonceManager) void {
        const now = getCurrentTimestamp();
        var to_remove: std.ArrayList([]const u8) = .empty;
        defer to_remove.deinit(self.allocator);

        var iter = self.nonces.iterator();
        while (iter.next()) |entry| {
            if ((now - entry.value_ptr.created) >= self.max_age_seconds) {
                to_remove.append(self.allocator, entry.key_ptr.*) catch continue;
            }
        }

        for (to_remove.items) |key| {
            if (self.nonces.fetchRemove(key)) |entry| {
                self.allocator.free(entry.key);
            }
        }
    }
};

pub const AuthBackend = struct {
    db: *database.Database,
    password_hasher: password_mod.PasswordHasher,
    allocator: std.mem.Allocator,
    nonce_manager: NonceManager,
    verify_cache: VerifyCache,
    login_limiter: security.RateLimiter,
    default_domain: ?[]u8 = null,
    exact_mailbox_domains: ?[]const u8 = null,

    /// Cache of recent successful password verifications. Mail clients
    /// reconnect constantly (IMAP polling, IDLE drops, per-message SMTP
    /// submission), and every login costs a full 64MB Argon2id KDF
    /// (hundreds of ms). A cache entry is SHA-256(process salt, username,
    /// password, stored hash): binding the STORED hash means a password
    /// change or reset invalidates the entry implicitly, and the
    /// per-process random salt keeps entries useless outside this process.
    /// Only successes are cached; failures always pay full KDF cost.
    const VerifyCache = struct {
        const ttl_seconds: i64 = 600;
        const max_entries = 1024;

        map: std.AutoHashMap([32]u8, i64),
        salt: [32]u8,
        mutex: mutex_compat.Mutex = .{},

        fn init(allocator: std.mem.Allocator) VerifyCache {
            var salt: [32]u8 = undefined;
            io_compat.randomBytes(&salt);
            return .{
                .map = std.AutoHashMap([32]u8, i64).init(allocator),
                .salt = salt,
            };
        }

        fn deinit(self: *VerifyCache) void {
            self.map.deinit();
        }

        fn key(self: *VerifyCache, username: []const u8, pass: []const u8, stored_hash: []const u8) [32]u8 {
            var h = Sha256.init(.{});
            h.update(&self.salt);
            const ulen = std.mem.toBytes(std.mem.nativeToLittle(u64, username.len));
            h.update(&ulen);
            h.update(username);
            const plen = std.mem.toBytes(std.mem.nativeToLittle(u64, pass.len));
            h.update(&plen);
            h.update(pass);
            const hlen = std.mem.toBytes(std.mem.nativeToLittle(u64, stored_hash.len));
            h.update(&hlen);
            h.update(stored_hash);
            var out: [32]u8 = undefined;
            h.final(&out);
            return out;
        }

        fn check(self: *VerifyCache, k: [32]u8) bool {
            self.mutex.lock();
            defer self.mutex.unlock();
            if (self.map.get(k)) |expires| {
                if (getCurrentTimestamp() < expires) return true;
                _ = self.map.remove(k);
            }
            return false;
        }

        fn insert(self: *VerifyCache, k: [32]u8) void {
            self.mutex.lock();
            defer self.mutex.unlock();
            const now = getCurrentTimestamp();
            if (self.map.count() >= max_entries) {
                // Evict expired entries; if everything is still live, drop
                // the whole cache — wrong logins then just pay the KDF again.
                var expired: std.ArrayList([32]u8) = .empty;
                defer expired.deinit(self.map.allocator);
                var it = self.map.iterator();
                while (it.next()) |entry| {
                    if (now >= entry.value_ptr.*) {
                        expired.append(self.map.allocator, entry.key_ptr.*) catch break;
                    }
                }
                for (expired.items) |ek| _ = self.map.remove(ek);
                if (self.map.count() >= max_entries) self.map.clearRetainingCapacity();
            }
            self.map.put(k, now + ttl_seconds) catch {};
        }
    };

    pub fn init(allocator: std.mem.Allocator, db: *database.Database) AuthBackend {
        return .{
            .db = db,
            .password_hasher = password_mod.PasswordHasher.init(allocator),
            .allocator = allocator,
            .nonce_manager = NonceManager.init(allocator),
            .verify_cache = VerifyCache.init(allocator),
            .login_limiter = security.RateLimiter.init(allocator, 300, 10, 10, 300),
        };
    }

    pub fn deinit(self: *AuthBackend) void {
        self.nonce_manager.deinit();
        self.verify_cache.deinit();
        self.login_limiter.deinit();
        if (self.default_domain) |domain| self.allocator.free(domain);
    }

    pub fn setDefaultDomain(self: *AuthBackend, domain: []const u8) !void {
        const next = try self.allocator.dupe(u8, domain);
        if (self.default_domain) |current| self.allocator.free(current);
        self.default_domain = next;
    }

    /// Resolve a login or recipient address to the canonical mailbox key.
    ///
    /// Exact usernames always win. A bare local-part may alias a full-address
    /// username only when it identifies exactly one hosted mailbox. Ambiguous
    /// local-parts intentionally remain unresolved. Caller owns the result.
    pub fn canonicalUsername(self: *AuthBackend, address: []const u8, allocator: std.mem.Allocator) ![]const u8 {
        if (self.db.userExists(address) catch false)
            return allocator.dupe(u8, address);
        if (mailbox_domains.addressDomain(address)) |domain| {
            if (mailbox_domains.contains(self.exact_mailbox_domains, domain))
                return std.ascii.allocLowerString(allocator, address);
        } else {
            if (self.default_domain) |domain| {
                if (!mailbox_domains.contains(self.exact_mailbox_domains, domain)) {
                    const qualified = try std.fmt.allocPrint(allocator, "{s}@{s}", .{ address, domain });
                    if (self.db.userExists(qualified) catch false) return qualified;
                    allocator.free(qualified);
                }
            }
            if (try self.db.uniqueUsernameForLocalPart(address, allocator)) |qualified| {
                const domain = mailbox_domains.addressDomain(qualified) orelse unreachable;
                if (!mailbox_domains.contains(self.exact_mailbox_domains, domain)) return qualified;
                allocator.free(qualified);
            }
        }
        return allocator.dupe(u8, address);
    }

    /// Network adapters share this budget across protocols and connections.
    /// Reserve before any lookup or password hashing, including unknown users.
    fn reserveLogin(self: *AuthBackend, peer: []const u8) !security.RateLimiter.AuthAttempt {
        return (try self.login_limiter.beginAuthAttempt(peer)) orelse error.AuthenticationRateLimited;
    }

    pub fn verifyCredentialsForPeer(self: *AuthBackend, peer: []const u8, username: []const u8, password: []const u8) !bool {
        const attempt = try self.reserveLogin(peer);
        const valid = try self.verifyCredentials(username, password);
        if (valid) self.login_limiter.finishAuthSuccess(peer, attempt);
        return valid;
    }

    /// The transport supplies a client scope only on a TLS connection.
    pub fn authenticateClient(self: *AuthBackend, allocator: std.mem.Allocator, peer: []const u8, username: []const u8, password: []const u8, scope: ?client_passwords.Scope) !?ClientIdentity {
        const attempt = try self.reserveLogin(peer);
        const result = try self.authenticateClientIdentity(allocator, username, password, scope);
        if (result != null) self.login_limiter.finishAuthSuccess(peer, attempt);
        return result;
    }

    fn authenticateClientIdentity(self: *AuthBackend, allocator: std.mem.Allocator, username: []const u8, password: []const u8, scope: ?client_passwords.Scope) !?ClientIdentity {
        const identity = try self.canonicalUsername(username, allocator);
        errdefer allocator.free(identity);
        const credential_id = if (scope) |allowed| try client_passwords.authenticate(self.db, identity, password, allowed) else null;
        if (credential_id == null and !try self.verifyMailboxPassword(identity, password)) {
            allocator.free(identity);
            return null;
        }
        return .{ .username = identity, .credential_id = credential_id };
    }

    pub fn verifyClientBasicAuth(self: *AuthBackend, peer: []const u8, header: []const u8, scope: client_passwords.Scope) !?ClientIdentity {
        const attempt = try self.reserveLogin(peer);
        if (!std.mem.startsWith(u8, header, "Basic ")) return null;
        const encoded = std.mem.trimStart(u8, header["Basic ".len..], " ");
        const credentials = try decodeBasicAuthCredentials(self.allocator, encoded);
        defer self.allocator.free(credentials.username);
        defer {
            std.crypto.secureZero(u8, @constCast(credentials.password));
            self.allocator.free(credentials.password);
        }
        const result = try self.authenticateClientIdentity(self.allocator, credentials.username, credentials.password, scope);
        if (result != null) self.login_limiter.finishAuthSuccess(peer, attempt);
        return result;
    }

    pub fn verifyBasicAuthForPeer(self: *AuthBackend, peer: []const u8, header: []const u8) !?[]const u8 {
        const attempt = try self.reserveLogin(peer);
        const username = try self.verifyBasicAuth(header);
        if (username != null) self.login_limiter.finishAuthSuccess(peer, attempt);
        return username;
    }

    pub fn verifyDigestAuthForPeer(self: *AuthBackend, peer: []const u8, header: []const u8, method: []const u8, request_target: []const u8, realm: []const u8) !?[]const u8 {
        const attempt = try self.reserveLogin(peer);
        const username = self.verifyDigestAuth(header, method, request_target, realm) catch |err| {
            // Expired challenges need refreshing, not another failed login.
            if (err == error.StaleDigestNonce) self.login_limiter.finishAuthSuccess(peer, attempt);
            return err;
        };
        if (username != null) self.login_limiter.finishAuthSuccess(peer, attempt);
        return username;
    }

    pub fn verifyCredentials(self: *AuthBackend, username: []const u8, password: []const u8) !bool {
        const normalized_username = try self.canonicalUsername(username, self.allocator);
        defer self.allocator.free(normalized_username);
        return self.verifyMailboxPassword(normalized_username, password);
    }

    fn verifyMailboxPassword(self: *AuthBackend, normalized_username: []const u8, password: []const u8) !bool {
        var user = (try self.verifiedMailbox(normalized_username, password)) orelse return false;
        defer user.deinit(self.allocator);
        return !user.password_change_required;
    }

    /// Return the exact row verified by the primary credential so webmail can
    /// fence session issuance against concurrent password and account changes.
    pub fn verifyWebmailPrimary(self: *AuthBackend, peer: []const u8, username: []const u8, password: []const u8) !?database.User {
        const attempt = try self.reserveLogin(peer);
        const local = try self.canonicalUsername(username, self.allocator);
        defer self.allocator.free(local);
        const user = (try self.verifiedMailbox(local, password)) orelse return null;
        self.login_limiter.finishAuthSuccess(peer, attempt);
        return user;
    }

    fn verifiedMailbox(self: *AuthBackend, normalized_username: []const u8, password: []const u8) !?database.User {
        // Get user from database
        var user = self.db.getUserByUsername(normalized_username) catch |err| {
            if (err == database.DatabaseError.NotFound) {
                // User not found. Returning immediately here leaks the username's
                // existence via timing (a real user runs a ~100-500ms Argon2
                // verify; a missing one would return in microseconds). Burn an
                // equivalent Argon2 KDF against the supplied password so both
                // paths cost roughly the same, then report failure.
                self.dummyVerify(password);
                return null;
            }
            return err;
        };
        var owned = true;
        defer if (owned) user.deinit(self.allocator);

        // Check if user is enabled. Same timing concern as not-found: equalize
        // the cost before returning so disabled accounts aren't distinguishable.
        if (!user.enabled or !(try self.db.mailboxAccess(user.username)).readable()) {
            self.dummyVerify(password);
            return null;
        }

        // Serve repeat logins from the verification cache (skips the
        // ~100-500ms Argon2 KDF for reconnecting clients). The user row was
        // still fetched above, so disabled accounts never hit this path, and
        // the key binds user.password_hash so a changed password misses.
        const cache_key = self.verify_cache.key(normalized_username, password, user.password_hash);
        if (!self.verify_cache.check(cache_key)) {
            if (!try self.password_hasher.verifyPassword(password, user.password_hash)) return null;
            self.verify_cache.insert(cache_key);
        }
        owned = false;
        return user;
    }

    /// Run a throwaway Argon2 KDF to match the timing of a real password verify.
    /// Used on the user-not-found / disabled paths to prevent username
    /// enumeration via response timing. The result is intentionally discarded.
    fn dummyVerify(self: *AuthBackend, password: []const u8) void {
        const h = self.password_hasher.hashPassword(password) catch return;
        self.allocator.free(h);
    }

    pub fn createUser(self: *AuthBackend, username: []const u8, password: []const u8, email: []const u8) !i64 {
        return self.createUserWithPasswordPolicy(username, password, email, false);
    }

    pub fn createUserWithPasswordPolicy(self: *AuthBackend, username: []const u8, password: []const u8, email: []const u8, password_change_required: bool) !i64 {
        const password_hash = try self.password_hasher.hashPassword(password);
        defer self.allocator.free(password_hash);

        // Create user in database
        return self.db.createUserWithPasswordPolicy(username, password_hash, email, password_change_required);
    }

    pub fn replaceInitialPassword(self: *AuthBackend, peer: []const u8, username: []const u8, current: []const u8, next: []const u8) !bool {
        var user = (try self.verifyWebmailPrimary(peer, username, current)) orelse return false;
        defer user.deinit(self.allocator);
        if (!user.password_change_required) return false;
        const password_hash = try self.password_hasher.hashPassword(next);
        defer self.allocator.free(password_hash);
        return self.db.replaceInitialPassword(user, password_hash);
    }

    pub fn issueTemporaryPassword(self: *AuthBackend, username: []const u8, password: []const u8) !void {
        const hash = try self.password_hasher.hashPassword(password);
        defer self.allocator.free(hash);
        try self.db.issueTemporaryPassword(username, hash);
    }

    pub fn changePassword(self: *AuthBackend, username: []const u8, new_password: []const u8) !void {
        // Hash the new password
        const password_hash = try self.password_hasher.hashPassword(new_password);
        defer self.allocator.free(password_hash);

        // Atomically update password, clear password_change_required and stale
        // digest_ha1, revoke every browser session, and void outstanding reset links.
        try self.db.updateUserPassword(username, password_hash);
    }

    /// Verify HTTP Basic Auth header and return username if valid
    /// Format: "Basic <base64(username:password)>"
    pub fn verifyBasicAuth(self: *AuthBackend, auth_header: []const u8) !?[]const u8 {
        // Check for "Basic " prefix
        if (!std.mem.startsWith(u8, auth_header, "Basic ")) {
            return null;
        }

        // Extract base64 part
        const encoded = std.mem.trimStart(u8, auth_header[6..], " ");

        // Decode credentials
        const creds = try decodeBasicAuthCredentials(self.allocator, encoded);
        defer {
            std.crypto.secureZero(u8, @constCast(creds.password));
            self.allocator.free(creds.username);
            self.allocator.free(creds.password);
        }

        // Verify credentials
        const valid = try self.verifyCredentials(creds.username, creds.password);
        if (!valid) {
            return null;
        }

        // Return the mailbox identity whose credentials were checked.
        return try self.canonicalUsername(creds.username, self.allocator);
    }

    /// Verify HTTP Digest Auth header and return username if valid
    /// Supports both SHA-256 (RFC 7616, preferred) and MD5 (RFC 2617, legacy fallback).
    /// request_target is the actual HTTP request-line path and query, never the
    /// untrusted uri parameter from the Authorization header.
    pub fn verifyDigestAuth(self: *AuthBackend, auth_header: []const u8, method: []const u8, request_target: []const u8, realm: []const u8) !?[]const u8 {
        const log = @import("../core/logger.zig");

        // Check for "Digest " prefix
        if (!std.mem.startsWith(u8, auth_header, "Digest ")) {
            log.warn("Digest auth: missing 'Digest ' prefix", .{});
            return null;
        }

        // Parse Digest parameters
        var params = try parseDigestAuthHeader(self.allocator, auth_header[7..]);
        defer params.deinit(self.allocator);

        // SECURITY: Only log sanitized username, never log hashes, nonces, or responses
        var safe_user_buf: log_safe.Buffer = undefined;
        log.info("Digest auth: attempt for user={s}", .{log_safe.account(&safe_user_buf, params.username)});

        // Verify realm matches (constant-time to avoid leaking realm info)
        if (params.realm.len != realm.len or !constantTimeEql(params.realm, realm)) {
            log.warn("Digest auth: realm mismatch", .{});
            return null;
        }

        // The client's signed URI must match the request being authorized,
        // including its query string, before any account can be selected.
        if (!std.mem.eql(u8, params.uri, request_target)) return null;

        // Verify nonce is valid
        if (!self.nonce_manager.validateNonce(params.nonce)) {
            return error.StaleDigestNonce;
        }

        var nonce_count: ?u32 = null;
        if (params.qop) |qop| {
            if (!std.mem.eql(u8, qop, "auth")) return null;
            const nc = params.nc orelse return null;
            const cnonce = params.cnonce orelse return null;
            if (nc.len != 8 or cnonce.len == 0) return null;
            nonce_count = std.fmt.parseInt(u32, nc, 16) catch return null;
            if (nonce_count.? == 0) return null;
        }

        const normalized_username = try self.canonicalUsername(params.username, self.allocator);
        defer self.allocator.free(normalized_username);

        // Get user from database
        var user = self.db.getUserByUsername(normalized_username) catch |err| {
            if (err == database.DatabaseError.NotFound) {
                log.warn("Digest auth: failed for user", .{});
                return null;
            }
            return err;
        };
        defer user.deinit(self.allocator);

        if (!user.enabled or user.password_change_required or !(try self.db.mailboxAccess(user.username)).readable()) {
            log.warn("Digest auth: user disabled", .{});
            return null;
        }

        // Determine algorithm: accept SHA-256 or MD5 (reject unknown algorithms)
        const use_sha256 = if (params.algorithm) |algo| blk: {
            if (std.ascii.eqlIgnoreCase(algo, "SHA-256")) break :blk true;
            if (std.ascii.eqlIgnoreCase(algo, "MD5")) break :blk false;
            log.warn("Digest auth: unsupported algorithm", .{});
            return null;
        } else false;

        // Get the stored HA1 for Digest auth
        const ha1 = user.digest_ha1 orelse {
            log.warn("Digest auth: no HA1 stored for user", .{});
            return null;
        };

        // Expected response length: 64 for SHA-256, 32 for MD5
        const expected_len: usize = if (use_sha256) 64 else 32;
        if (ha1.len != expected_len) {
            log.warn("Digest auth: stored HA1 length does not match algorithm", .{});
            return null;
        }

        // Compute HA2 = Hash(method:uri) incrementally so long CalDAV/CardDAV
        // URIs never fail against a fixed 512-byte stack buffer.
        var ha2_hex: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &ha2_hex);
        if (use_sha256) {
            var hasher = Sha256.init(.{});
            hasher.update(method);
            hasher.update(":");
            hasher.update(params.uri);
            var ha2_hash: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &ha2_hash);
            hasher.final(&ha2_hash);
            bytesToHex(&ha2_hash, &ha2_hex);
        } else {
            var hasher = std.crypto.hash.Md5.init(.{});
            hasher.update(method);
            hasher.update(":");
            hasher.update(params.uri);
            var ha2_hash: [16]u8 = undefined;
            defer std.crypto.secureZero(u8, &ha2_hash);
            hasher.final(&ha2_hash);
            bytesToHex(&ha2_hash, ha2_hex[0..32]);
        }

        // Compute expected response based on qop
        var expected_response_buf: [1024]u8 = undefined;
        defer std.crypto.secureZero(u8, &expected_response_buf);
        var expected_response: []const u8 = undefined;

        if (params.qop) |qop| {
            const nc = params.nc orelse return null;
            const cnonce = params.cnonce orelse return null;

            expected_response = std.fmt.bufPrint(&expected_response_buf, "{s}:{s}:{s}:{s}:{s}:{s}", .{
                ha1,
                params.nonce,
                nc,
                cnonce,
                qop,
                ha2_hex[0..expected_len],
            }) catch return null;
        } else {
            expected_response = std.fmt.bufPrint(&expected_response_buf, "{s}:{s}:{s}", .{
                ha1,
                params.nonce,
                ha2_hex[0..expected_len],
            }) catch return null;
        }

        // Hash the expected response string
        var expected_hex: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &expected_hex);
        if (use_sha256) {
            var expected_hash: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &expected_hash);
            Sha256.hash(expected_response, &expected_hash, .{});
            bytesToHex(&expected_hash, &expected_hex);
        } else {
            var expected_hash: [16]u8 = undefined;
            defer std.crypto.secureZero(u8, &expected_hash);
            std.crypto.hash.Md5.hash(expected_response, &expected_hash, .{});
            bytesToHex(&expected_hash, expected_hex[0..32]);
        }

        // Normalize client response to lowercase
        var client_response_lower: [64]u8 = undefined;
        if (params.response.len != expected_len) {
            log.warn("Digest auth: response wrong length", .{});
            return null;
        }
        for (params.response, 0..) |c, i| {
            client_response_lower[i] = if (c >= 'A' and c <= 'F') c + 32 else c;
        }

        // SECURITY: Constant-time comparison to prevent timing attacks
        if (!constantTimeEql(expected_hex[0..expected_len], client_response_lower[0..expected_len])) {
            log.warn("Digest auth: failed for user", .{});
            return null;
        }

        const identity = try self.allocator.dupe(u8, normalized_username);
        errdefer self.allocator.free(identity);
        if (!try self.nonce_manager.consumeNonce(params.nonce, nonce_count)) {
            self.allocator.free(identity);
            return null;
        }
        log.info("Digest auth: success", .{});
        return identity;
    }

    /// Generate a new nonce for Digest authentication
    pub fn generateNonce(self: *AuthBackend) ![64]u8 {
        return try self.nonce_manager.generateNonce();
    }
};

/// Decode a SASL PLAIN response (RFC 4616) for SMTP, IMAP and POP3:
/// base64 of `authzid NUL authcid NUL passwd`.
///
/// The authorization identity (authzid) is usually empty. When a client does
/// send one it must name the account that is logging in: nobody may act as
/// another user, so any other authzid is refused with AuthzidNotPermitted.
/// The returned username is the authentication identity (authcid).
pub fn decodeBase64Auth(allocator: std.mem.Allocator, encoded: []const u8) !Credentials {
    const decoder = std.base64.standard.Decoder;
    const trimmed = std.mem.trim(u8, encoded, " \t\r\n");
    const decoded_len = try decoder.calcSizeForSlice(trimmed);

    const decoded = try allocator.alloc(u8, decoded_len);
    defer {
        // SECURITY: Zero decoded credentials before freeing to prevent memory disclosure
        std.crypto.secureZero(u8, decoded);
        allocator.free(decoded);
    }

    try decoder.decode(decoded, trimmed);

    // Exactly three fields: two NULs, and none in the password.
    const first_nul = std.mem.indexOfScalar(u8, decoded, 0) orelse return error.InvalidAuthFormat;
    const authzid = decoded[0..first_nul];
    const rest = decoded[first_nul + 1 ..];
    const second_nul = std.mem.indexOfScalar(u8, rest, 0) orelse return error.InvalidAuthFormat;
    const authcid = rest[0..second_nul];
    const password = rest[second_nul + 1 ..];
    if (std.mem.indexOfScalar(u8, password, 0) != null) return error.InvalidAuthFormat;
    if (authcid.len == 0) return error.InvalidAuthFormat;
    if (authzid.len != 0 and !std.ascii.eqlIgnoreCase(authzid, authcid)) return error.AuthzidNotPermitted;

    const username = try allocator.dupe(u8, authcid);
    errdefer allocator.free(username);
    return Credentials{
        .username = username,
        .password = try allocator.dupe(u8, password),
    };
}

/// Decode HTTP Basic Auth credentials
/// Format: base64(username:password)
pub fn decodeBasicAuthCredentials(allocator: std.mem.Allocator, encoded: []const u8) !Credentials {
    // Decode base64 string
    const decoder = std.base64.standard.Decoder;
    const decoded_len = try decoder.calcSizeForSlice(encoded);

    const decoded = try allocator.alloc(u8, decoded_len);
    defer {
        // SECURITY: Zero decoded credentials before freeing to prevent memory disclosure
        std.crypto.secureZero(u8, decoded);
        allocator.free(decoded);
    }

    try decoder.decode(decoded, encoded);

    // Parse credentials in format: username:password
    const colon_pos = std.mem.indexOf(u8, decoded, ":") orelse return error.InvalidAuthFormat;
    const username = decoded[0..colon_pos];
    const password = decoded[colon_pos + 1 ..];

    const username_dup = try allocator.dupe(u8, username);
    errdefer allocator.free(username_dup);
    return Credentials{
        .username = username_dup,
        .password = try allocator.dupe(u8, password),
    };
}

fn storeDigestParameter(allocator: std.mem.Allocator, slot: *?[]const u8, value: []const u8) !void {
    if (slot.* != null) return error.InvalidAuthFormat;
    slot.* = try allocator.dupe(u8, value);
}

/// Parse HTTP Digest Authentication header
/// Format: key1="value1", key2="value2", ...
pub fn parseDigestAuthHeader(allocator: std.mem.Allocator, header: []const u8) !DigestAuthParams {
    var username: ?[]const u8 = null;
    var realm: ?[]const u8 = null;
    var nonce: ?[]const u8 = null;
    var uri: ?[]const u8 = null;
    var response: ?[]const u8 = null;
    var qop: ?[]const u8 = null;
    var nc: ?[]const u8 = null;
    var cnonce: ?[]const u8 = null;
    var algorithm: ?[]const u8 = null;
    errdefer {
        inline for (.{ &username, &realm, &nonce, &uri, &response, &qop, &nc, &cnonce, &algorithm }) |slot| {
            if (slot.*) |value| allocator.free(value);
        }
    }

    // Parse comma-separated key="value" pairs
    var pos: usize = 0;
    while (pos < header.len) {
        // Skip whitespace and commas
        while (pos < header.len and (header[pos] == ' ' or header[pos] == ',' or header[pos] == '\t')) {
            pos += 1;
        }
        if (pos >= header.len) break;

        // Find key
        const key_start = pos;
        while (pos < header.len and header[pos] != '=' and header[pos] != ' ') {
            pos += 1;
        }
        const key = header[key_start..pos];

        // Skip '='
        while (pos < header.len and (header[pos] == '=' or header[pos] == ' ')) {
            pos += 1;
        }
        if (pos >= header.len) break;

        // Parse value (quoted or unquoted), unescaping quoted-pairs and
        // rejecting unterminated quoted strings per RFC 7616 / RFC 9110.
        var unescaped_buf: std.ArrayList(u8) = .empty;
        defer unescaped_buf.deinit(allocator);
        var value: []const u8 = undefined;
        if (header[pos] == '"') {
            pos += 1; // Skip opening quote
            var closed = false;
            while (pos < header.len) {
                if (header[pos] == '"') {
                    pos += 1;
                    closed = true;
                    break;
                }
                if (header[pos] == '\\') {
                    if (pos + 1 >= header.len) return error.InvalidAuthFormat;
                    try unescaped_buf.append(allocator, header[pos + 1]);
                    pos += 2;
                    continue;
                }
                try unescaped_buf.append(allocator, header[pos]);
                pos += 1;
            }
            if (!closed) return error.InvalidAuthFormat;
            value = unescaped_buf.items;
        } else {
            const value_start = pos;
            while (pos < header.len and header[pos] != ',' and header[pos] != ' ') {
                pos += 1;
            }
            value = header[value_start..pos];
        }

        // Store parsed value
        if (std.mem.eql(u8, key, "username")) {
            try storeDigestParameter(allocator, &username, value);
        } else if (std.mem.eql(u8, key, "realm")) {
            try storeDigestParameter(allocator, &realm, value);
        } else if (std.mem.eql(u8, key, "nonce")) {
            try storeDigestParameter(allocator, &nonce, value);
        } else if (std.mem.eql(u8, key, "uri")) {
            try storeDigestParameter(allocator, &uri, value);
        } else if (std.mem.eql(u8, key, "response")) {
            try storeDigestParameter(allocator, &response, value);
        } else if (std.mem.eql(u8, key, "qop")) {
            try storeDigestParameter(allocator, &qop, value);
        } else if (std.mem.eql(u8, key, "nc")) {
            try storeDigestParameter(allocator, &nc, value);
        } else if (std.mem.eql(u8, key, "cnonce")) {
            try storeDigestParameter(allocator, &cnonce, value);
        } else if (std.mem.eql(u8, key, "algorithm")) {
            try storeDigestParameter(allocator, &algorithm, value);
        }
    }

    // Validate required fields
    if (username == null or realm == null or nonce == null or uri == null or response == null) {
        return error.InvalidAuthFormat;
    }

    return DigestAuthParams{
        .username = username.?,
        .realm = realm.?,
        .nonce = nonce.?,
        .uri = uri.?,
        .response = response.?,
        .qop = qop,
        .nc = nc,
        .cnonce = cnonce,
        .algorithm = algorithm,
    };
}

// =============================================================================
// Password Reset Flow
// =============================================================================

/// Password reset token
pub const ResetToken = struct {
    token: [32]u8,
    token_hash: [32]u8, // Stored hash for verification
    username: []const u8,
    email: []const u8,
    created_at: i64,
    expires_at: i64,
    used: bool,
    ip_address: ?[]const u8,

    pub fn deinit(self: *ResetToken, allocator: std.mem.Allocator) void {
        allocator.free(self.username);
        allocator.free(self.email);
        if (self.ip_address) |ip| allocator.free(ip);
    }

    /// Generate token string for URL
    pub fn toUrlToken(self: *const ResetToken, allocator: std.mem.Allocator) ![]u8 {
        var hex_buf: [64]u8 = undefined;
        bytesToHex(&self.token, &hex_buf);
        return try allocator.dupe(u8, &hex_buf);
    }

    /// Check if token is expired
    pub fn isExpired(self: *const ResetToken, current_time: i64) bool {
        return current_time > self.expires_at;
    }

    /// Check if token is valid (not used and not expired)
    pub fn isValid(self: *const ResetToken, current_time: i64) bool {
        return !self.used and !self.isExpired(current_time);
    }
};

/// Rate limiting for password reset requests
pub const ResetRateLimiter = struct {
    allocator: std.mem.Allocator,
    attempts: std.StringHashMap(AttemptInfo),
    max_attempts_per_hour: u32,
    lockout_duration_minutes: u32,

    const AttemptInfo = struct {
        count: u32,
        first_attempt: i64,
        last_attempt: i64,
        locked_until: ?i64,
    };

    pub fn init(allocator: std.mem.Allocator, max_attempts: u32, lockout_minutes: u32) ResetRateLimiter {
        return .{
            .allocator = allocator,
            .attempts = std.StringHashMap(AttemptInfo).init(allocator),
            .max_attempts_per_hour = max_attempts,
            .lockout_duration_minutes = lockout_minutes,
        };
    }

    pub fn deinit(self: *ResetRateLimiter) void {
        var iter = self.attempts.iterator();
        while (iter.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }
        self.attempts.deinit();
    }

    /// Check if a request is allowed
    pub fn checkAllowed(self: *ResetRateLimiter, identifier: []const u8) RateLimitResult {
        const now = getCurrentTimestamp();

        if (self.attempts.getPtr(identifier)) |info| {
            // Check if locked out
            if (info.locked_until) |locked_until| {
                if (now < locked_until) {
                    return .{
                        .allowed = false,
                        .reason = .locked_out,
                        .retry_after = @intCast(locked_until - now),
                    };
                }
                // Lockout expired, reset
                info.locked_until = null;
                info.count = 0;
                info.first_attempt = now;
            }

            // Check if window expired (1 hour)
            if (now - info.first_attempt > 3600) {
                info.count = 0;
                info.first_attempt = now;
            }

            // Check if max attempts exceeded
            if (info.count >= self.max_attempts_per_hour) {
                info.locked_until = now + @as(i64, self.lockout_duration_minutes) * 60;
                return .{
                    .allowed = false,
                    .reason = .too_many_attempts,
                    .retry_after = @as(u32, self.lockout_duration_minutes) * 60,
                };
            }
        }

        return .{
            .allowed = true,
            .reason = .allowed,
            .retry_after = 0,
        };
    }

    /// Record an attempt
    pub fn recordAttempt(self: *ResetRateLimiter, identifier: []const u8) !void {
        const now = getCurrentTimestamp();
        const max_attempts_entries: usize = 10_000;

        if (self.attempts.getPtr(identifier)) |info| {
            info.count += 1;
            info.last_attempt = now;
            return;
        }

        // Bound map growth under flood load by sweeping expired windows first
        if (self.attempts.count() >= max_attempts_entries) {
            var stale: std.ArrayList([]const u8) = .empty;
            defer stale.deinit(self.allocator);
            var it = self.attempts.iterator();
            while (it.next()) |entry| {
                const locked_expired = if (entry.value_ptr.locked_until) |lu| now >= lu else true;
                if (locked_expired and now - entry.value_ptr.first_attempt >= 3600) {
                    stale.append(self.allocator, entry.key_ptr.*) catch break;
                }
            }
            for (stale.items) |k| {
                if (self.attempts.fetchRemove(k)) |removed| self.allocator.free(removed.key);
            }
            if (self.attempts.count() >= max_attempts_entries) {
                var evict: std.ArrayList([]const u8) = .empty;
                defer evict.deinit(self.allocator);
                var it2 = self.attempts.keyIterator();
                while (it2.next()) |k| {
                    evict.append(self.allocator, k.*) catch break;
                    if (evict.items.len >= max_attempts_entries / 10) break;
                }
                for (evict.items) |k| {
                    if (self.attempts.fetchRemove(k)) |removed| self.allocator.free(removed.key);
                }
            }
        }

        // Duplicate key before inserting so an OOM cannot leave a dangling entry
        const key_copy = try self.allocator.dupe(u8, identifier);
        errdefer self.allocator.free(key_copy);
        try self.attempts.put(key_copy, .{
            .count = 1,
            .first_attempt = now,
            .last_attempt = now,
            .locked_until = null,
        });
    }

    /// Clear attempts for an identifier (after successful reset)
    pub fn clearAttempts(self: *ResetRateLimiter, identifier: []const u8) void {
        if (self.attempts.fetchRemove(identifier)) |entry| {
            self.allocator.free(entry.key);
        }
    }
};

pub const RateLimitResult = struct {
    allowed: bool,
    reason: RateLimitReason,
    retry_after: u32, // seconds

    pub const RateLimitReason = enum {
        allowed,
        too_many_attempts,
        locked_out,
    };
};

/// Password reset manager
pub const PasswordResetManager = struct {
    allocator: std.mem.Allocator,
    db: *database.Database,
    rate_limiter: ResetRateLimiter,
    tokens: std.StringHashMap(ResetToken),
    config: ResetConfig,
    audit_callback: ?*const fn (event: AuditEvent) void,
    mutex: mutex_compat.Mutex = .{},

    pub const ResetConfig = struct {
        token_expiry_minutes: u32 = 30,
        max_attempts_per_hour: u32 = 5,
        lockout_duration_minutes: u32 = 60,
        min_password_length: u32 = 8,
        require_special_char: bool = true,
        require_number: bool = true,
        require_uppercase: bool = true,
    };

    pub const AuditEvent = struct {
        event_type: EventType,
        username: []const u8,
        email: ?[]const u8,
        ip_address: ?[]const u8,
        success: bool,
        details: ?[]const u8,
        timestamp: i64,

        pub const EventType = enum {
            reset_requested,
            reset_completed,
            reset_failed,
            token_expired,
            rate_limited,
        };
    };

    pub fn init(allocator: std.mem.Allocator, db: *database.Database, config: ResetConfig) PasswordResetManager {
        return .{
            .allocator = allocator,
            .db = db,
            .rate_limiter = ResetRateLimiter.init(allocator, config.max_attempts_per_hour, config.lockout_duration_minutes),
            .tokens = std.StringHashMap(ResetToken).init(allocator),
            .config = config,
            .audit_callback = null,
        };
    }

    pub fn deinit(self: *PasswordResetManager) void {
        self.mutex.lock();
        defer self.mutex.unlock();

        var iter = self.tokens.iterator();
        while (iter.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            var token = entry.value_ptr.*;
            token.deinit(self.allocator);
        }
        self.tokens.deinit();
        self.rate_limiter.deinit();
    }

    /// Set audit callback
    pub fn setAuditCallback(self: *PasswordResetManager, callback: *const fn (AuditEvent) void) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.audit_callback = callback;
    }

    /// Request a password reset
    pub fn requestReset(
        self: *PasswordResetManager,
        email: []const u8,
        ip_address: ?[]const u8,
    ) !ResetRequestResult {
        const now = getCurrentTimestamp();

        // Check rate limiting by email under mutex
        {
            self.mutex.lock();
            const rate_result = self.rate_limiter.checkAllowed(email);
            if (!rate_result.allowed) {
                const cb = self.audit_callback;
                self.mutex.unlock();
                if (cb) |callback| {
                    callback(.{
                        .event_type = .rate_limited,
                        .username = "",
                        .email = email,
                        .ip_address = ip_address,
                        .success = false,
                        .details = "Rate limit exceeded",
                        .timestamp = now,
                    });
                }
                return ResetRequestResult{
                    .success = false,
                    .token = null,
                    .error_code = .rate_limited,
                    .retry_after = rate_result.retry_after,
                };
            }
            self.rate_limiter.recordAttempt(email) catch |err| {
                self.mutex.unlock();
                return err;
            };
            self.mutex.unlock();
        }

        // Look up user by email outside the mutex
        const user = self.db.getUserByEmail(email) catch |err| {
            if (err == database.DatabaseError.NotFound) {
                // Don't reveal that email doesn't exist - return success anyway
                // but don't actually create a token
                return ResetRequestResult{
                    .success = true, // Pretend success
                    .token = null,
                    .error_code = null,
                    .retry_after = 0,
                };
            }
            return err;
        };
        defer {
            var u = user;
            u.deinit(self.allocator);
        }

        // Generate secure token
        var token_bytes: [32]u8 = undefined;
        io_compat.randomBytes(&token_bytes);

        // Hash token for storage
        var token_hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&token_bytes, &token_hash, .{});

        const username_copy = try self.allocator.dupe(u8, user.username);
        errdefer self.allocator.free(username_copy);
        const email_copy = try self.allocator.dupe(u8, email);
        errdefer self.allocator.free(email_copy);
        const ip_copy = if (ip_address) |ip| try self.allocator.dupe(u8, ip) else null;
        errdefer if (ip_copy) |ip| self.allocator.free(ip);

        const token = ResetToken{
            .token = token_bytes,
            .token_hash = token_hash,
            .username = username_copy,
            .email = email_copy,
            .created_at = now,
            .expires_at = now + @as(i64, self.config.token_expiry_minutes) * 60,
            .used = false,
            .ip_address = ip_copy,
        };

        var hash_hex: [64]u8 = undefined;
        bytesToHex(&token_hash, &hash_hex);
        const key = try self.allocator.dupe(u8, &hash_hex);
        errdefer self.allocator.free(key);

        const cb = blk: {
            self.mutex.lock();
            defer self.mutex.unlock();

            // Opportunistic sweep: nothing calls cleanupExpiredTokens
            // periodically, so expired/used tokens would otherwise accumulate
            // until process restart.
            if (self.tokens.count() >= 1024) _ = self.cleanupExpiredTokensLocked();

            try self.tokens.put(key, token);
            break :blk self.audit_callback;
        };

        if (cb) |callback| {
            callback(.{
                .event_type = .reset_requested,
                .username = user.username,
                .email = email,
                .ip_address = ip_address,
                .success = true,
                .details = null,
                .timestamp = now,
            });
        }

        return ResetRequestResult{
            .success = true,
            .token = token_bytes,
            .error_code = null,
            .retry_after = 0,
        };
    }

    /// Complete password reset with token
    pub fn completeReset(
        self: *PasswordResetManager,
        token_hex: []const u8,
        new_password: []const u8,
        ip_address: ?[]const u8,
    ) !ResetCompleteResult {
        const now = getCurrentTimestamp();

        // Decode token
        if (token_hex.len != 64) {
            return ResetCompleteResult{
                .success = false,
                .error_code = .invalid_token,
            };
        }

        var token_bytes: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&token_bytes, token_hex) catch {
            return ResetCompleteResult{
                .success = false,
                .error_code = .invalid_token,
            };
        };

        // Hash to find stored token
        var token_hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&token_bytes, &token_hash, .{});

        var hash_hex: [64]u8 = undefined;
        bytesToHex(&token_hash, &hash_hex);

        // Validate new password before claiming the token
        const password_valid = self.validatePassword(new_password);
        defer if (password_valid.issues.len > 0) self.allocator.free(password_valid.issues);

        // Atomically verify and claim the token under the mutex before running KDF/DB I/O
        var claimed_username: []u8 = undefined;
        var claimed_email: []u8 = undefined;
        var cb: ?*const fn (AuditEvent) void = null;
        {
            self.mutex.lock();
            const token_ptr = self.tokens.getPtr(&hash_hex) orelse {
                self.mutex.unlock();
                return ResetCompleteResult{
                    .success = false,
                    .error_code = .invalid_token,
                };
            };

            if (!token_ptr.isValid(now)) {
                const expired = token_ptr.isExpired(now);
                cb = self.audit_callback;
                const u_dup = if (expired and cb != null) self.allocator.dupe(u8, token_ptr.username) catch null else null;
                const e_dup = if (expired and cb != null) self.allocator.dupe(u8, token_ptr.email) catch null else null;
                self.mutex.unlock();
                defer if (u_dup) |u| self.allocator.free(u);
                defer if (e_dup) |e| self.allocator.free(e);

                if (expired) {
                    if (cb) |callback| {
                        callback(.{
                            .event_type = .token_expired,
                            .username = u_dup orelse "",
                            .email = e_dup,
                            .ip_address = ip_address,
                            .success = false,
                            .details = "Token expired",
                            .timestamp = now,
                        });
                    }
                    return ResetCompleteResult{
                        .success = false,
                        .error_code = .token_expired,
                    };
                }

                return ResetCompleteResult{
                    .success = false,
                    .error_code = .token_used,
                };
            }

            if (!password_valid.valid) {
                self.mutex.unlock();
                return ResetCompleteResult{
                    .success = false,
                    .error_code = .weak_password,
                };
            }

            claimed_username = self.allocator.dupe(u8, token_ptr.username) catch |err| {
                self.mutex.unlock();
                return err;
            };
            claimed_email = self.allocator.dupe(u8, token_ptr.email) catch |err| {
                self.allocator.free(claimed_username);
                self.mutex.unlock();
                return err;
            };
            // Mark used immediately to prevent concurrent replay while KDF runs
            token_ptr.used = true;
            cb = self.audit_callback;
            self.mutex.unlock();
        }
        defer self.allocator.free(claimed_username);
        defer self.allocator.free(claimed_email);

        // Hash and update password outside the mutex
        var hasher = password_mod.PasswordHasher.init(self.allocator);
        const password_hash = hasher.hashPassword(new_password) catch |err| {
            self.mutex.lock();
            if (self.tokens.getPtr(&hash_hex)) |tp| tp.used = false;
            self.mutex.unlock();
            return err;
        };
        defer self.allocator.free(password_hash);

        self.db.updateUserPassword(claimed_username, password_hash) catch |err| {
            self.mutex.lock();
            if (self.tokens.getPtr(&hash_hex)) |tp| tp.used = false;
            self.mutex.unlock();
            if (cb) |callback| {
                callback(.{
                    .event_type = .reset_failed,
                    .username = claimed_username,
                    .email = claimed_email,
                    .ip_address = ip_address,
                    .success = false,
                    .details = "Database update failed",
                    .timestamp = now,
                });
            }
            return err;
        };

        // Clear rate limiting for this email under mutex
        {
            self.mutex.lock();
            defer self.mutex.unlock();
            self.rate_limiter.clearAttempts(claimed_email);
        }

        if (cb) |callback| {
            callback(.{
                .event_type = .reset_completed,
                .username = claimed_username,
                .email = claimed_email,
                .ip_address = ip_address,
                .success = true,
                .details = null,
                .timestamp = now,
            });
        }

        return ResetCompleteResult{
            .success = true,
            .error_code = null,
        };
    }

    /// Validate password against policy
    pub fn validatePassword(self: *PasswordResetManager, password: []const u8) PasswordValidation {
        var issues: std.ArrayList([]const u8) = .empty;
        errdefer issues.deinit(self.allocator);

        if (password.len < self.config.min_password_length) {
            issues.append(self.allocator, "Password too short") catch {};
        }

        if (self.config.require_uppercase) {
            var has_upper = false;
            for (password) |c| {
                if (c >= 'A' and c <= 'Z') {
                    has_upper = true;
                    break;
                }
            }
            if (!has_upper) {
                issues.append(self.allocator, "Requires uppercase letter") catch {};
            }
        }

        if (self.config.require_number) {
            var has_number = false;
            for (password) |c| {
                if (c >= '0' and c <= '9') {
                    has_number = true;
                    break;
                }
            }
            if (!has_number) {
                issues.append(self.allocator, "Requires number") catch {};
            }
        }

        if (self.config.require_special_char) {
            var has_special = false;
            const special_chars = "!@#$%^&*()_+-=[]{}|;':\",./<>?`~";
            for (password) |c| {
                if (std.mem.indexOfScalar(u8, special_chars, c) != null) {
                    has_special = true;
                    break;
                }
            }
            if (!has_special) {
                issues.append(self.allocator, "Requires special character") catch {};
            }
        }

        return PasswordValidation{
            .valid = issues.items.len == 0,
            .issues = issues.toOwnedSlice(self.allocator) catch &[_][]const u8{},
        };
    }

    /// Clean up expired tokens
    pub fn cleanupExpiredTokens(self: *PasswordResetManager) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.cleanupExpiredTokensLocked();
    }

    fn cleanupExpiredTokensLocked(self: *PasswordResetManager) usize {
        const now = getCurrentTimestamp();
        var removed: usize = 0;

        var iter = self.tokens.iterator();
        var to_remove: std.ArrayList([]const u8) = .empty;
        defer to_remove.deinit(self.allocator);

        while (iter.next()) |entry| {
            if (entry.value_ptr.isExpired(now) or entry.value_ptr.used) {
                to_remove.append(self.allocator, entry.key_ptr.*) catch continue;
            }
        }

        for (to_remove.items) |key| {
            if (self.tokens.fetchRemove(key)) |entry| {
                self.allocator.free(entry.key);
                var token = entry.value;
                token.deinit(self.allocator);
                removed += 1;
            }
        }

        return removed;
    }

    /// Emit audit event
    fn emitAudit(self: *PasswordResetManager, event: AuditEvent) void {
        if (self.audit_callback) |callback| {
            callback(event);
        }
    }
};

pub const ResetRequestResult = struct {
    success: bool,
    token: ?[32]u8, // Only returned for email sending
    error_code: ?ResetErrorCode,
    retry_after: u32, // seconds
};

pub const ResetCompleteResult = struct {
    success: bool,
    error_code: ?ResetErrorCode,
};

pub const ResetErrorCode = enum {
    rate_limited,
    invalid_token,
    token_expired,
    token_used,
    weak_password,
    user_not_found,
    database_error,
};

pub const PasswordValidation = struct {
    valid: bool,
    issues: []const []const u8,
};

/// Email notification for password reset
pub const ResetEmailNotifier = struct {
    allocator: std.mem.Allocator,
    smtp_host: []const u8,
    smtp_port: u16,
    from_address: []const u8,
    base_url: []const u8,

    pub fn init(
        allocator: std.mem.Allocator,
        smtp_host: []const u8,
        smtp_port: u16,
        from_address: []const u8,
        base_url: []const u8,
    ) ResetEmailNotifier {
        return .{
            .allocator = allocator,
            .smtp_host = smtp_host,
            .smtp_port = smtp_port,
            .from_address = from_address,
            .base_url = base_url,
        };
    }

    /// Send password reset email
    pub fn sendResetEmail(
        self: *ResetEmailNotifier,
        to_email: []const u8,
        username: []const u8,
        token: [32]u8,
        expiry_minutes: u32,
    ) !void {
        var token_hex: [64]u8 = undefined;
        bytesToHex(&token, &token_hex);

        const reset_link = try std.fmt.allocPrint(self.allocator, "{s}/reset-password?token={s}", .{
            self.base_url,
            &token_hex,
        });
        defer self.allocator.free(reset_link);

        const body = try std.fmt.allocPrint(self.allocator,
            \\Hello {s},
            \\
            \\You have requested a password reset for your account.
            \\
            \\Click the link below to reset your password:
            \\{s}
            \\
            \\This link will expire in {d} minutes.
            \\
            \\If you did not request this reset, please ignore this email.
            \\
            \\Security Notice: Never share this link with anyone.
        , .{ username, reset_link, expiry_minutes });
        defer self.allocator.free(body);

        // In a real implementation, this would send via SMTP
        // For now, the body is formatted but not sent
        _ = to_email;
    }

    /// Send confirmation email after password change
    pub fn sendConfirmationEmail(
        self: *ResetEmailNotifier,
        to_email: []const u8,
        username: []const u8,
        ip_address: ?[]const u8,
    ) !void {
        const body = try std.fmt.allocPrint(self.allocator,
            \\Hello {s},
            \\
            \\Your password has been successfully changed.
            \\
            \\If you did not make this change, please contact support immediately.
            \\
            \\IP Address: {s}
            \\Time: {d}
        , .{
            username,
            ip_address orelse "Unknown",
            getCurrentTimestamp(),
        });
        defer self.allocator.free(body);

        // Would send via SMTP - body is formatted but not sent in this stub
        _ = to_email;
    }
};

// Tests
test "rate limiter" {
    const testing = std.testing;

    var limiter = ResetRateLimiter.init(testing.allocator, 3, 60);
    defer limiter.deinit();

    // First 3 attempts should be allowed
    try testing.expect(limiter.checkAllowed("test@example.com").allowed);
    try limiter.recordAttempt("test@example.com");
    try testing.expect(limiter.checkAllowed("test@example.com").allowed);
    try limiter.recordAttempt("test@example.com");
    try testing.expect(limiter.checkAllowed("test@example.com").allowed);
    try limiter.recordAttempt("test@example.com");

    // 4th attempt should be rate limited
    const result = limiter.checkAllowed("test@example.com");
    try testing.expect(!result.allowed);
    try testing.expectEqual(RateLimitResult.RateLimitReason.too_many_attempts, result.reason);
}

test "reset token validation" {
    var token = ResetToken{
        .token = undefined,
        .token_hash = undefined,
        .username = "testuser",
        .email = "test@example.com",
        .created_at = 1000,
        .expires_at = 2000,
        .used = false,
        .ip_address = null,
    };

    // Valid token
    try std.testing.expect(token.isValid(1500));

    // Expired token
    try std.testing.expect(!token.isValid(2500));

    // Used token
    token.used = true;
    try std.testing.expect(!token.isValid(1500));
}

test "security: password Basic and Digest authentication share one peer budget" {
    const a = std.testing.allocator;
    var db = try database.Database.init(a, ":memory:");
    defer db.deinit();
    var backend = AuthBackend.init(a, &db);
    defer backend.deinit();
    backend.login_limiter.max_auth_attempts = 2;
    try std.testing.expect((try backend.verifyBasicAuthForPeer("192.0.2.1", "invalid")) == null);
    try std.testing.expect((try backend.verifyDigestAuthForPeer("192.0.2.1", "invalid", "GET", "/", "test")) == null);
    try std.testing.expectError(error.AuthenticationRateLimited, backend.verifyCredentialsForPeer("192.0.2.1", "unknown", "wrong"));
    try std.testing.expect((try backend.verifyBasicAuthForPeer("192.0.2.2", "invalid")) == null);
}

test "security: authentication budget allocation failures fail closed" {
    const a = std.testing.allocator;
    var db = try database.Database.init(a, ":memory:");
    defer db.deinit();
    var backend = AuthBackend.init(a, &db);
    defer backend.deinit();
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    backend.login_limiter.deinit();
    backend.login_limiter = security.RateLimiter.init(failing.allocator(), 300, 10, 10, 300);
    try std.testing.expectError(error.OutOfMemory, backend.verifyCredentialsForPeer("192.0.2.1", "unknown", "wrong"));
    try std.testing.expectEqual(@as(u32, 0), backend.login_limiter.auth_counters.count());
}

test "security: Digest authentication retains a fully qualified mailbox identity" {
    const a = std.testing.allocator;
    var db = try database.Database.init(a, ":memory:");
    defer db.deinit();
    _ = try db.createUser("Mufasa@one.test", "unused", "Mufasa@one.test");
    _ = try db.createUser("Mufasa", "unused", "Mufasa@legacy.test");
    try db.exec("UPDATE users SET digest_ha1 = 'ea5418ab5855d8e098da9e77629d7761' WHERE username = 'Mufasa@one.test'");
    var backend = AuthBackend.init(a, &db);
    defer backend.deinit();
    try backend.nonce_manager.nonces.put(try a.dupe(u8, "dcd98b7102dd2f0e8b11d0f600bfb0c093"), .{ .created = getCurrentTimestamp() });
    const header = "Digest username=\"Mufasa@one.test\", realm=\"CalDAV/CardDAV Server\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", uri=\"/dir/index.html\", qop=auth, nc=00000001, cnonce=\"0a4f113b\", response=\"ae9f986653b0bf85d9c348cdf314c2ec\"";
    try std.testing.expect((try backend.verifyDigestAuth(header, "GET", "/elsewhere", "CalDAV/CardDAV Server")) == null);
    try std.testing.expect((try backend.verifyDigestAuth(header, "GET", "/dir/index.html?changed=1", "CalDAV/CardDAV Server")) == null);
    const result = (try backend.verifyDigestAuth(header, "GET", "/dir/index.html", "CalDAV/CardDAV Server")) orelse return error.TestExpectedAuthentication;
    defer a.free(result);
    try std.testing.expectEqualStrings("Mufasa@one.test", result);
    try std.testing.expect((try backend.verifyDigestAuth(header, "GET", "/dir/index.html", "CalDAV/CardDAV Server")) == null);
}

test "security: Digest nonces have one concurrent consumer" {
    const a = std.testing.allocator;
    var manager = NonceManager.init(a);
    defer manager.deinit();
    const generated = try manager.generateNonce();
    const nonce: []const u8 = &generated;
    var winners = std.atomic.Value(usize).init(0);
    var ready = std.atomic.Value(bool).init(false);
    const Worker = struct {
        fn run(m: *NonceManager, n: []const u8, count: *std.atomic.Value(usize), gate: *std.atomic.Value(bool)) void {
            while (!gate.load(.acquire)) std.atomic.spinLoopHint();
            if (m.consumeNonce(n, 1) catch false) _ = count.fetchAdd(1, .monotonic);
        }
    };
    var workers: [8]std.Thread = undefined;
    var spawned: usize = 0;
    defer {
        ready.store(true, .release);
        for (workers[0..spawned]) |worker| worker.join();
    }
    for (&workers) |*worker| {
        worker.* = try std.Thread.spawn(.{}, Worker.run, .{ &manager, nonce, &winners, &ready });
        spawned += 1;
    }
    ready.store(true, .release);
    for (workers) |worker| worker.join();
    spawned = 0;
    try std.testing.expectEqual(@as(usize, 1), winners.load(.monotonic));
    try std.testing.expect(manager.validateNonce(nonce));
    try std.testing.expect(try manager.consumeNonce(nonce, 3));
    try std.testing.expect(try manager.consumeNonce(nonce, 2));
    try std.testing.expect(!try manager.consumeNonce(nonce, 2));
    try std.testing.expect(try manager.consumeNonce(nonce, null));
    try std.testing.expect(!manager.validateNonce(nonce));
}

test "security: Digest nonce insertion failure releases its allocation" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 1 });
    var manager = NonceManager.init(failing.allocator());
    defer manager.deinit();
    try std.testing.expectError(error.OutOfMemory, manager.generateNonce());
}

// A client-side MD5 proof fixture, independent of the verifier's HA2 path.
fn testDigestHeader(allocator: std.mem.Allocator, nonce: []const u8, count: u32) ![]u8 {
    var count_buf: [8]u8 = undefined;
    const nc = try std.fmt.bufPrint(&count_buf, "{x:0>8}", .{count});
    const material = try std.fmt.allocPrint(allocator, "ea5418ab5855d8e098da9e77629d7761:{s}:{s}:0a4f113b:auth:39aff3a2bab6126f332b942af96d3366", .{ nonce, nc });
    defer allocator.free(material);
    var digest: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(material, &digest, .{});
    var hex: [32]u8 = undefined;
    bytesToHex(&digest, &hex);
    return std.fmt.allocPrint(allocator, "Digest username=\"Mufasa@one.test\", realm=\"CalDAV/CardDAV Server\", nonce=\"{s}\", uri=\"/dir/index.html\", qop=auth, nc={s}, cnonce=\"0a4f113b\", response=\"{s}\"", .{ nonce, nc, hex });
}

test "security: repeated Digest requests and stale challenges do not exhaust failed logins" {
    const a = std.testing.allocator;
    var db = try database.Database.init(a, ":memory:");
    defer db.deinit();
    _ = try db.createUser("Mufasa@one.test", "unused", "Mufasa@one.test");
    try db.exec("UPDATE users SET digest_ha1 = 'ea5418ab5855d8e098da9e77629d7761' WHERE username = 'Mufasa@one.test'");
    var backend = AuthBackend.init(a, &db);
    defer backend.deinit();
    backend.login_limiter.max_auth_attempts = 1;
    const nonce = try backend.generateNonce();
    for (1..21) |count| {
        const header = try testDigestHeader(a, &nonce, @intCast(count));
        defer a.free(header);
        const user = (try backend.verifyDigestAuthForPeer("192.0.2.1", header, "GET", "/dir/index.html", "CalDAV/CardDAV Server")) orelse return error.TestExpectedAuthentication;
        a.free(user);
    }
    const expired = try testDigestHeader(a, &nonce, 21);
    defer a.free(expired);
    backend.nonce_manager.nonces.getPtr(&nonce).?.created -= backend.nonce_manager.max_age_seconds;
    for (0..20) |_| {
        try std.testing.expectError(error.StaleDigestNonce, backend.verifyDigestAuthForPeer("192.0.2.1", expired, "GET", "/dir/index.html", "CalDAV/CardDAV Server"));
    }
    // A fresh challenge still works after repeated stale refreshes.
    const fresh = try backend.generateNonce();
    const header = try testDigestHeader(a, &fresh, 1);
    defer a.free(header);
    const user = (try backend.verifyDigestAuthForPeer("192.0.2.1", header, "GET", "/dir/index.html", "CalDAV/CardDAV Server")) orelse return error.TestExpectedAuthentication;
    a.free(user);
}

test "security: Digest nonce expiry between validation and consumption stays stale" {
    var manager = NonceManager.init(std.testing.allocator);
    defer manager.deinit();
    const nonce = try manager.generateNonce();
    try std.testing.expect(manager.validateNonce(&nonce));
    manager.nonces.getPtr(&nonce).?.created -= manager.max_age_seconds;
    try std.testing.expectError(error.StaleDigestNonce, manager.consumeNonce(&nonce, 1));
}

test "security: Digest header duplicates and allocation failures release all parameters" {
    const a = std.testing.allocator;
    try std.testing.expectError(error.InvalidAuthFormat, parseDigestAuthHeader(a, "username=a,username=b,realm=r,nonce=n,uri=/,response=x"));
    const Fixture = struct {
        fn parse(allocator: std.mem.Allocator) !void {
            var params = try parseDigestAuthHeader(allocator, "username=a,realm=r,nonce=n,uri=/,response=x,qop=auth,nc=00000001,cnonce=c,algorithm=MD5");
            defer params.deinit(allocator);
        }
    };
    try std.testing.checkAllAllocationFailures(a, Fixture.parse, .{});
}
