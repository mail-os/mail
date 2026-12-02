const std = @import("std");
const crypto = std.crypto;
const io_compat = @import("../core/io_compat.zig");

/// Password hashing using Argon2id (more secure than bcrypt, built into Zig std)
pub const PasswordHasher = struct {
    allocator: std.mem.Allocator,

    const hash_len = 32;
    const salt_len = 16; // Standard Argon2 uses 16-byte salt (Bun's default)
    const encoded_len = 128; // Enough for argon2id encoded format

    pub fn init(allocator: std.mem.Allocator) PasswordHasher {
        return .{ .allocator = allocator };
    }

    /// Hash a password using Argon2id
    pub fn hashPassword(self: *PasswordHasher, password: []const u8) ![]u8 {
        // Generate random salt
        var salt: [salt_len]u8 = undefined;
        io_compat.randomBytes(&salt);

        // Hash the password with Argon2id
        var hash: [hash_len]u8 = undefined;
        try crypto.pwhash.argon2.kdf(
            self.allocator,
            &hash,
            password,
            &salt,
            .{
                .t = 3, // 3 iterations
                .m = 65536, // 64 MB memory
                .p = 1, // single-threaded (avoids async I/O requirement)
            },
            .argon2id,
            io_compat.getIo(),
        );

        // Encode salt and hash as base64 (no padding - standard for Argon2)
        const encoder = std.base64.standard_no_pad.Encoder;
        const salt_b64_len = encoder.calcSize(salt.len);
        const hash_b64_len = encoder.calcSize(hash.len);

        const salt_b64 = try self.allocator.alloc(u8, salt_b64_len);
        defer self.allocator.free(salt_b64);
        const salt_encoded = encoder.encode(salt_b64, &salt);

        const hash_b64 = try self.allocator.alloc(u8, hash_b64_len);
        defer self.allocator.free(hash_b64);
        const hash_encoded = encoder.encode(hash_b64, &hash);

        // Format: $argon2id$v=19$m=65536,t=3,p=1$<salt_b64>$<hash_b64>
        const encoded = try std.fmt.allocPrint(
            self.allocator,
            "$argon2id$v=19$m=65536,t=3,p=1${s}${s}",
            .{ salt_encoded, hash_encoded },
        );

        return encoded;
    }

    /// Verify a password against a hash
    pub fn verifyPassword(self: *PasswordHasher, password: []const u8, hash_str: []const u8) !bool {
        // Parse the hash string
        // Format: $argon2id$v=19$m=65536,t=3,p=1$<salt_b64>$<hash_b64>
        var parts = std.mem.splitSequence(u8, hash_str, "$");

        // Must start with leading '$'
        const leading = parts.next() orelse return error.InvalidHashFormat;
        if (leading.len != 0) return error.InvalidHashFormat;

        // Check algorithm
        const algo = parts.next() orelse return error.InvalidHashFormat;
        if (!std.mem.eql(u8, algo, "argon2id")) {
            return error.UnsupportedAlgorithm;
        }

        // Verify version (Argon2 v1.3 = 0x13 = 19)
        const version = parts.next() orelse return error.InvalidHashFormat;
        if (!std.mem.eql(u8, version, "v=19")) {
            return error.InvalidHashFormat;
        }

        // Parse parameters (m=65536,t=3,p=1) strictly without silent fallbacks
        const params_str = parts.next() orelse return error.InvalidHashFormat;
        var m: ?u32 = null;
        var t: ?u32 = null;
        var p: ?u24 = null;

        var param_parts = std.mem.splitScalar(u8, params_str, ',');
        while (param_parts.next()) |param| {
            if (std.mem.startsWith(u8, param, "m=")) {
                if (m != null) return error.InvalidHashFormat;
                m = std.fmt.parseInt(u32, param[2..], 10) catch return error.InvalidHashFormat;
            } else if (std.mem.startsWith(u8, param, "t=")) {
                if (t != null) return error.InvalidHashFormat;
                t = std.fmt.parseInt(u32, param[2..], 10) catch return error.InvalidHashFormat;
            } else if (std.mem.startsWith(u8, param, "p=")) {
                if (p != null) return error.InvalidHashFormat;
                p = std.fmt.parseInt(u24, param[2..], 10) catch return error.InvalidHashFormat;
            } else {
                return error.InvalidHashFormat;
            }
        }

        const m_val = m orelse return error.InvalidHashFormat;
        const t_val = t orelse return error.InvalidHashFormat;
        const p_val = p orelse return error.InvalidHashFormat;
        // Enforce Argon2 RFC 9106 minimums and sane DoS upper bounds.
        if (p_val < 1 or p_val > 4 or t_val < 1 or t_val > 20 or m_val < @as(u32, p_val) * 8 or m_val > 262144) {
            return error.InvalidHashFormat;
        }

        // Get salt base64
        const salt_b64 = parts.next() orelse return error.InvalidHashFormat;

        // Get hash base64
        const hash_b64 = parts.next() orelse return error.InvalidHashFormat;

        // Reject trailing '$' segments
        if (parts.next() != null) return error.InvalidHashFormat;

        // Validate exact decoded lengths before decoding into fixed stack buffers
        // to prevent stack buffer overflows or uninitialized trailing bytes.
        const decoder = std.base64.standard_no_pad.Decoder;
        const decoded_salt_len = decoder.calcSizeForSlice(salt_b64) catch return error.InvalidHashFormat;
        if (decoded_salt_len != salt_len) return error.InvalidHashFormat;

        const decoded_hash_len = decoder.calcSizeForSlice(hash_b64) catch return error.InvalidHashFormat;
        if (decoded_hash_len != hash_len) return error.InvalidHashFormat;

        var salt: [salt_len]u8 = undefined;
        defer crypto.secureZero(u8, &salt);
        decoder.decode(&salt, salt_b64) catch return error.InvalidHashFormat;

        var expected_hash: [hash_len]u8 = undefined;
        defer crypto.secureZero(u8, &expected_hash);
        decoder.decode(&expected_hash, hash_b64) catch return error.InvalidHashFormat;

        // Hash the provided password with the same salt and parsed parameters
        var computed_hash: [hash_len]u8 = undefined;
        defer crypto.secureZero(u8, &computed_hash);
        try crypto.pwhash.argon2.kdf(
            self.allocator,
            &computed_hash,
            password,
            &salt,
            .{
                .t = t_val,
                .m = m_val,
                .p = p_val,
            },
            .argon2id,
            io_compat.getIo(),
        );

        // Constant-time comparison
        return crypto.timing_safe.eql([hash_len]u8, expected_hash, computed_hash);
    }
};

test "password hashing and verification" {
    const testing = std.testing;
    var hasher = PasswordHasher.init(testing.allocator);

    const password = "test_password_123!";

    // Hash the password
    const hash = try hasher.hashPassword(password);
    defer testing.allocator.free(hash);

    // Verify correct password
    try testing.expect(try hasher.verifyPassword(password, hash));

    // Verify incorrect password
    try testing.expect(!try hasher.verifyPassword("wrong_password", hash));
}

test "hash format" {
    const testing = std.testing;
    var hasher = PasswordHasher.init(testing.allocator);

    const password = "test";
    const hash = try hasher.hashPassword(password);
    defer testing.allocator.free(hash);

    // Should start with $argon2id$
    try testing.expect(std.mem.startsWith(u8, hash, "$argon2id$"));
}

test "verifyPassword rejects oversized, truncated, and malformed hashes" {
    const testing = std.testing;
    var hasher = PasswordHasher.init(testing.allocator);

    // Oversized base64 salt (> 16 bytes) must fail cleanly without overflowing stack buffer
    try testing.expectError(
        error.InvalidHashFormat,
        hasher.verifyPassword("pw", "$argon2id$v=19$m=8,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    // Oversized base64 hash (> 32 bytes)
    try testing.expectError(
        error.InvalidHashFormat,
        hasher.verifyPassword("pw", "$argon2id$v=19$m=8,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    // Truncated salt (< 16 bytes) and truncated hash (< 32 bytes)
    try testing.expectError(
        error.InvalidHashFormat,
        hasher.verifyPassword("pw", "$argon2id$v=19$m=8,t=1,p=1$AAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    try testing.expectError(
        error.InvalidHashFormat,
        hasher.verifyPassword("pw", "$argon2id$v=19$m=8,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAA"),
    );
    // Malformed version, params, out-of-bounds memory/parallelism, and trailing segments
    try testing.expectError(
        error.InvalidHashFormat,
        hasher.verifyPassword("pw", "$argon2id$v=16$m=8,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    try testing.expectError(
        error.InvalidHashFormat,
        hasher.verifyPassword("pw", "$argon2id$v=19$m=8,t=1,p=bad$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    try testing.expectError(
        error.InvalidHashFormat,
        hasher.verifyPassword("pw", "$argon2id$v=19$m=99999999,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    );
    try testing.expectError(
        error.InvalidHashFormat,
        hasher.verifyPassword("pw", "$argon2id$v=19$m=8,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA$extra"),
    );
}
