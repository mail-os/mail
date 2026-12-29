const std = @import("std");
const tls = @import("tls");
const io_compat = @import("../core/io_compat.zig");
const mutex_compat = @import("../core/mutex_compat.zig");
const time_compat = @import("../core/time_compat.zig");
const socket = @import("../core/socket_compat.zig");
const webmail_tls = @import("../api/webmail_tls.zig");

// ManageSieve Protocol (RFC 5804) - remote Sieve script management on port 4190

pub const ManageSieveConfig = struct {
    port: u16 = 4190,
    max_connections: usize = 100,
    enable_tls: bool = true,
    cert_path: ?[]const u8 = null,
    key_path: ?[]const u8 = null,
    hostname: []const u8 = "localhost",
    connection_timeout_seconds: u64 = 1800,
    max_script_size: usize = 1024 * 1024,
    max_scripts_per_user: usize = 100,
    sieve_extensions: []const u8 = "fileinto reject envelope vacation imapflags notify subaddress relational comparator-i;ascii-numeric body regex",
    max_redirects: u32 = 5,
    implementation_name: []const u8 = "Zig Mail ManageSieve v1.0",
    script_dir: []const u8 = "/var/sieve",
};

pub const ManageSieveCommand = enum {
    AUTHENTICATE,
    CAPABILITY,
    HAVESPACE,
    PUTSCRIPT,
    LISTSCRIPTS,
    SETACTIVE,
    GETSCRIPT,
    DELETESCRIPT,
    RENAMESCRIPT,
    CHECKSCRIPT,
    NOOP,
    LOGOUT,
    STARTTLS,

    pub fn fromString(str: []const u8) ?ManageSieveCommand {
        if (str.len == 0 or str.len > 16) return null;
        var buf: [16]u8 = undefined;
        const u = buf[0..str.len];
        _ = std.ascii.upperString(u, str);
        if (std.mem.eql(u8, u, "AUTHENTICATE")) return .AUTHENTICATE;
        if (std.mem.eql(u8, u, "CAPABILITY")) return .CAPABILITY;
        if (std.mem.eql(u8, u, "HAVESPACE")) return .HAVESPACE;
        if (std.mem.eql(u8, u, "PUTSCRIPT")) return .PUTSCRIPT;
        if (std.mem.eql(u8, u, "LISTSCRIPTS")) return .LISTSCRIPTS;
        if (std.mem.eql(u8, u, "SETACTIVE")) return .SETACTIVE;
        if (std.mem.eql(u8, u, "GETSCRIPT")) return .GETSCRIPT;
        if (std.mem.eql(u8, u, "DELETESCRIPT")) return .DELETESCRIPT;
        if (std.mem.eql(u8, u, "RENAMESCRIPT")) return .RENAMESCRIPT;
        if (std.mem.eql(u8, u, "CHECKSCRIPT")) return .CHECKSCRIPT;
        if (std.mem.eql(u8, u, "NOOP")) return .NOOP;
        if (std.mem.eql(u8, u, "LOGOUT")) return .LOGOUT;
        if (std.mem.eql(u8, u, "STARTTLS")) return .STARTTLS;
        return null;
    }

    pub fn toString(self: ManageSieveCommand) []const u8 {
        return switch (self) {
            .AUTHENTICATE => "AUTHENTICATE",
            .CAPABILITY => "CAPABILITY",
            .HAVESPACE => "HAVESPACE",
            .PUTSCRIPT => "PUTSCRIPT",
            .LISTSCRIPTS => "LISTSCRIPTS",
            .SETACTIVE => "SETACTIVE",
            .GETSCRIPT => "GETSCRIPT",
            .DELETESCRIPT => "DELETESCRIPT",
            .RENAMESCRIPT => "RENAMESCRIPT",
            .CHECKSCRIPT => "CHECKSCRIPT",
            .NOOP => "NOOP",
            .LOGOUT => "LOGOUT",
            .STARTTLS => "STARTTLS",
        };
    }
};

pub const ManageSieveState = enum { connected, tls_negotiating, authenticated, closing };

pub const ResponseCode = enum {
    AUTH_TOO_WEAK,
    ENCRYPT_NEEDED,
    QUOTA,
    QUOTA_MAXSCRIPTS,
    QUOTA_MAXSIZE,
    REFERRAL,
    SASL,
    TRANSITION_NEEDED,
    TRYLATER,
    ACTIVE,
    NONEXISTENT,
    ALREADYEXISTS,
    TAG,

    pub fn toString(self: ResponseCode) []const u8 {
        return switch (self) {
            .AUTH_TOO_WEAK => "AUTH-TOO-WEAK",
            .ENCRYPT_NEEDED => "ENCRYPT-NEEDED",
            .QUOTA => "QUOTA",
            .QUOTA_MAXSCRIPTS => "QUOTA/MAXSCRIPTS",
            .QUOTA_MAXSIZE => "QUOTA/MAXSIZE",
            .REFERRAL => "REFERRAL",
            .SASL => "SASL",
            .TRANSITION_NEEDED => "TRANSITION-NEEDED",
            .TRYLATER => "TRYLATER",
            .ACTIVE => "ACTIVE",
            .NONEXISTENT => "NONEXISTENT",
            .ALREADYEXISTS => "ALREADYEXISTS",
            .TAG => "TAG",
        };
    }
};

pub const ManageSieveCapability = struct {
    implementation: []const u8,
    sasl_mechanisms: []const u8,
    sieve_extensions: []const u8,
    starttls: bool,
    notify_methods: ?[]const u8,
    max_redirects: ?u32,
    version: []const u8,

    pub fn init(config: *const ManageSieveConfig) ManageSieveCapability {
        return .{
            .implementation = config.implementation_name,
            .sasl_mechanisms = "PLAIN",
            .sieve_extensions = config.sieve_extensions,
            .starttls = config.enable_tls,
            .notify_methods = "mailto",
            .max_redirects = config.max_redirects,
            .version = "1.0",
        };
    }

    pub fn format(self: *const ManageSieveCapability, allocator: std.mem.Allocator) ![]const u8 {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(allocator);
        try buf.print(allocator, "\"IMPLEMENTATION\" \"{s}\"\r\n", .{self.implementation});
        try buf.print(allocator, "\"SASL\" \"{s}\"\r\n", .{self.sasl_mechanisms});
        try buf.print(allocator, "\"SIEVE\" \"{s}\"\r\n", .{self.sieve_extensions});
        if (self.starttls) try buf.appendSlice(allocator, "\"STARTTLS\"\r\n");
        if (self.notify_methods) |m| try buf.print(allocator, "\"NOTIFY\" \"{s}\"\r\n", .{m});
        if (self.max_redirects) |n| try buf.print(allocator, "\"MAXREDIRECTS\" \"{d}\"\r\n", .{n});
        try buf.print(allocator, "\"VERSION\" \"{s}\"\r\n", .{self.version});
        return try allocator.dupe(u8, buf.items);
    }
};

pub const SieveScript = struct {
    name: []const u8,
    content: []const u8,
    active: bool,
    size: usize,
    created_at: i64,
    modified_at: i64,

    pub fn deinit(self: *SieveScript, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.content);
    }
};

/// SASL PLAIN credentials (RFC 4616): [authzid] NUL authcid NUL passwd
pub const SaslPlainCredentials = struct {
    authzid: []const u8,
    authcid: []const u8,
    passwd: []const u8,

    pub fn decode(allocator: std.mem.Allocator, b64: []const u8) !?SaslPlainCredentials {
        const len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return null;
        const dec = try allocator.alloc(u8, len);
        defer {
            std.crypto.secureZero(u8, dec);
            allocator.free(dec);
        }
        std.base64.standard.Decoder.decode(dec, b64) catch return null;
        const n1 = std.mem.indexOfScalar(u8, dec, 0) orelse return null;
        if (n1 + 1 >= dec.len) return null;
        const rest = dec[n1 + 1 ..];
        const n2 = std.mem.indexOfScalar(u8, rest, 0) orelse return null;
        if (n2 + 1 > rest.len) return null;
        const authcid = rest[0..n2];
        const passwd = rest[n2 + 1 ..];
        if (authcid.len == 0 or passwd.len == 0) return null;
        const authzid_copy = try allocator.dupe(u8, dec[0..n1]);
        errdefer allocator.free(authzid_copy);
        const authcid_copy = try allocator.dupe(u8, authcid);
        errdefer allocator.free(authcid_copy);
        const passwd_copy = try allocator.dupe(u8, passwd);
        return .{
            .authzid = authzid_copy,
            .authcid = authcid_copy,
            .passwd = passwd_copy,
        };
    }

    pub fn deinit(self: *SaslPlainCredentials, allocator: std.mem.Allocator) void {
        if (self.passwd.len > 0) {
            const p: []u8 = @constCast(self.passwd);
            std.crypto.secureZero(u8, p);
            allocator.free(p);
        }
        if (self.authcid.len > 0) allocator.free(self.authcid);
        if (self.authzid.len > 0) allocator.free(self.authzid);
    }
};

pub const ResponseFormatter = struct {
    pub fn ok(a: std.mem.Allocator, code: ?ResponseCode, msg: ?[]const u8) ![]const u8 {
        return fmtResp(a, "OK", code, msg);
    }
    pub fn no(a: std.mem.Allocator, code: ?ResponseCode, msg: ?[]const u8) ![]const u8 {
        return fmtResp(a, "NO", code, msg);
    }
    pub fn bye(a: std.mem.Allocator, code: ?ResponseCode, msg: ?[]const u8) ![]const u8 {
        return fmtResp(a, "BYE", code, msg);
    }

    fn fmtResp(a: std.mem.Allocator, tag: []const u8, code: ?ResponseCode, msg: ?[]const u8) ![]const u8 {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(a);
        try buf.appendSlice(a, tag);
        if (code) |c| try buf.print(a, " ({s})", .{c.toString()});
        if (msg) |m| try buf.print(a, " \"{s}\"", .{m});
        try buf.appendSlice(a, "\r\n");
        return try a.dupe(u8, buf.items);
    }

    pub fn encodeLiteral(a: std.mem.Allocator, data: []const u8) ![]const u8 {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(a);
        try buf.print(a, "{{{d}+}}\r\n{s}", .{ data.len, data });
        return try a.dupe(u8, buf.items);
    }

    /// Encode a server-to-client literal per RFC 5804 §4 (`literal-s2c = "{" number "}" CRLF *OCTET`),
    /// which omits the `+` marker used only in client-to-server literals.
    pub fn encodeServerLiteral(a: std.mem.Allocator, data: []const u8) ![]const u8 {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(a);
        try buf.print(a, "{{{d}}}\r\n{s}", .{ data.len, data });
        return try a.dupe(u8, buf.items);
    }

    pub fn encodeQuoted(a: std.mem.Allocator, data: []const u8) ![]const u8 {
        if (!std.unicode.utf8ValidateSlice(data)) return error.InvalidQuotedString;
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(a);
        try buf.append(a, '"');
        for (data) |c| {
            // RFC 5804 §4: quoted-safe forbids CR, LF, and NUL.
            if (c == '\r' or c == '\n' or c == 0) return error.InvalidQuotedString;
            if (c == '\\' or c == '"') try buf.append(a, '\\');
            try buf.append(a, c);
        }
        try buf.append(a, '"');
        return try a.dupe(u8, buf.items);
    }
};

pub const LiteralParser = struct {
    length: usize,
    non_sync: bool,
    prefix_len: usize,

    pub fn parse(input: []const u8) ?LiteralParser {
        if (input.len < 4 or input[0] != '{') return null;
        var i: usize = 1;
        const ds = i;
        while (i < input.len and input[i] >= '0' and input[i] <= '9') : (i += 1) {}
        if (i == ds) return null;
        const length = std.fmt.parseInt(usize, input[ds..i], 10) catch return null;
        var ns = false;
        if (i < input.len and input[i] == '+') {
            ns = true;
            i += 1;
        }
        if (i >= input.len or input[i] != '}') return null;
        i += 1;
        if (i + 1 >= input.len or input[i] != '\r' or input[i + 1] != '\n') return null;
        i += 2;
        return .{ .length = length, .non_sync = ns, .prefix_len = i };
    }
};

const QStr = struct { value: []const u8, end: usize };

fn extractQuotedString(input: []const u8) ?QStr {
    const tr = std.mem.trimStart(u8, input, " \t");
    if (tr.len == 0 or tr[0] != '"') return null;
    const off = @intFromPtr(tr.ptr) - @intFromPtr(input.ptr);
    var i: usize = 1;
    while (i < tr.len) {
        const c = tr[i];
        // RFC 5804 §4: quoted-safe forbids CR, LF, and NUL.
        if (c == '\r' or c == '\n' or c == 0) return null;
        if (c == '\\' and i + 1 < tr.len) {
            const next = tr[i + 1];
            if (next == '\r' or next == '\n' or next == 0) return null;
            i += 2;
            continue;
        }
        if (c == '"') {
            const val = tr[1..i];
            if (!std.unicode.utf8ValidateSlice(val)) return null;
            return .{ .value = val, .end = off + i + 1 };
        }
        i += 1;
    }
    return null;
}

fn validateSieveScript(script: []const u8) bool {
    if (script.len == 0 or !std.unicode.utf8ValidateSlice(script)) return false;
    var depth: i32 = 0;
    var i: usize = 0;
    while (i < script.len) {
        const c = script[i];
        // Skip # line comments (RFC 5228 §2.3)
        if (c == '#') {
            while (i < script.len and script[i] != '\n') : (i += 1) {}
            continue;
        }
        // Skip /* ... */ bracketed comments
        if (c == '/' and i + 1 < script.len and script[i + 1] == '*') {
            i += 2;
            var closed = false;
            while (i + 1 < script.len) : (i += 1) {
                if (script[i] == '*' and script[i + 1] == '/') {
                    i += 2;
                    closed = true;
                    break;
                }
            }
            if (!closed) return false;
            continue;
        }
        // Skip quoted strings (handling \" and \\)
        if (c == '"') {
            i += 1;
            var closed = false;
            while (i < script.len) {
                if (script[i] == '\\' and i + 1 < script.len) {
                    i += 2;
                    continue;
                }
                if (script[i] == '"') {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if (!closed) return false;
            continue;
        }
        // Skip multiline text: blocks (terminated by ".\r\n" or ".\n" on its own line)
        if ((c == 't' or c == 'T') and i + 5 <= script.len and
            std.ascii.eqlIgnoreCase(script[i .. i + 5], "text:") and
            (i == 0 or !std.ascii.isAlphanumeric(script[i - 1])))
        {
            var j = i + 5;
            while (j < script.len and (script[j] == ' ' or script[j] == '\t')) : (j += 1) {}
            if (j < script.len and script[j] == '#') {
                while (j < script.len and script[j] != '\n') : (j += 1) {}
            }
            if (j < script.len and (script[j] == '\r' or script[j] == '\n')) {
                if (script[j] == '\r' and j + 1 < script.len and script[j + 1] == '\n') j += 2 else j += 1;
                var terminated = false;
                while (j < script.len) {
                    const line_end = std.mem.indexOfScalarPos(u8, script, j, '\n') orelse script.len;
                    const line = std.mem.trimEnd(u8, script[j..line_end], "\r");
                    j = if (line_end < script.len) line_end + 1 else script.len;
                    if (std.mem.eql(u8, line, ".")) {
                        terminated = true;
                        break;
                    }
                }
                if (!terminated) return false;
                i = j;
                continue;
            }
        }
        if (c == '{') depth += 1;
        if (c == '}') {
            depth -= 1;
            if (depth < 0) return false;
        }
        i += 1;
    }
    return depth == 0;
}

pub fn checkScriptSize(size: usize, max: usize) bool {
    return size <= max;
}

const max_command_line_bytes: usize = 64 * 1024;

/// If `line` ends with an RFC 5804 literal count (`{N+}` or `{N}`), return `N`.
fn parseTrailingLiteralLength(line: []const u8) ?usize {
    const trimmed = std.mem.trimEnd(u8, line, " \t");
    if (trimmed.len < 3 or trimmed[trimmed.len - 1] != '}') return null;
    const open = std.mem.lastIndexOfScalar(u8, trimmed, '{') orelse return null;
    if (open > 0 and trimmed[open - 1] != ' ' and trimmed[open - 1] != '\t') return null;
    var digits = trimmed[open + 1 .. trimmed.len - 1];
    if (digits.len > 0 and digits[digits.len - 1] == '+') {
        digits = digits[0 .. digits.len - 1];
    }
    if (digits.len == 0) return null;
    for (digits) |c| if (!std.ascii.isDigit(c)) return null;
    return std.fmt.parseInt(usize, digits, 10) catch null;
}

pub const ManageSieveSession = struct {
    allocator: std.mem.Allocator,
    stream: webmail_tls.Stream,
    server: *ManageSieveServer,
    state: ManageSieveState,
    username: ?[]const u8,
    tls_active: bool,
    reset_read_buf: bool,
    scripts: std.StringHashMap(SieveScript),
    active_script: ?[]const u8,

    pub fn init(allocator: std.mem.Allocator, connection: socket.Connection, server: *ManageSieveServer) ManageSieveSession {
        return .{
            .allocator = allocator,
            .stream = webmail_tls.Stream.plain(connection),
            .server = server,
            .state = .connected,
            .username = null,
            .tls_active = false,
            .reset_read_buf = false,
            .scripts = std.StringHashMap(SieveScript).init(allocator),
            .active_script = null,
        };
    }

    pub fn deinit(self: *ManageSieveSession) void {
        self.stream.closeTls();
        if (self.username) |u| self.allocator.free(u);
        if (self.active_script) |a| self.allocator.free(a);
        var it = self.scripts.iterator();
        while (it.next()) |e| {
            var s = e.value_ptr.*;
            s.deinit(self.allocator);
        }
        self.scripts.deinit();
    }

    fn send(self: *ManageSieveSession, data: []const u8) !void {
        self.stream.writeAll(data) catch return error.BrokenPipe;
    }

    fn sendOk(self: *ManageSieveSession, code: ?ResponseCode, msg: ?[]const u8) !void {
        const r = try ResponseFormatter.ok(self.allocator, code, msg);
        defer self.allocator.free(r);
        try self.send(r);
    }
    fn sendNo(self: *ManageSieveSession, code: ?ResponseCode, msg: ?[]const u8) !void {
        const r = try ResponseFormatter.no(self.allocator, code, msg);
        defer self.allocator.free(r);
        try self.send(r);
    }
    fn sendBye(self: *ManageSieveSession, code: ?ResponseCode, msg: ?[]const u8) !void {
        const r = try ResponseFormatter.bye(self.allocator, code, msg);
        defer self.allocator.free(r);
        try self.send(r);
    }

    fn sendCapabilities(self: *ManageSieveSession) !void {
        var cap = ManageSieveCapability.init(&self.server.config);
        if (self.tls_active or self.server.cert_key_pair == null) cap.starttls = false;
        // RFC 5804 §1.7: do not advertise cleartext SASL PLAIN before STARTTLS when TLS is enabled.
        if (self.server.config.enable_tls and !self.tls_active) cap.sasl_mechanisms = "";
        const s = try cap.format(self.allocator);
        defer self.allocator.free(s);
        try self.send(s);
        try self.sendOk(null, null);
    }

    pub fn handleConnection(self: *ManageSieveSession) !void {
        try self.sendCapabilities();
        var rbuf: [8192]u8 = undefined;
        var lbuf: std.ArrayList(u8) = .empty;
        defer lbuf.deinit(self.allocator);
        while (self.state != .closing) {
            const n = self.stream.read(&rbuf) catch |err| {
                std.log.err("ManageSieve read: {}", .{err});
                break;
            };
            if (n == 0) break;
            try lbuf.appendSlice(self.allocator, rbuf[0..n]);
            while (self.state != .closing) {
                const end = std.mem.indexOf(u8, lbuf.items, "\r\n") orelse {
                    if (lbuf.items.len > max_command_line_bytes) {
                        try self.sendBye(null, "Line too long");
                        self.state = .closing;
                    }
                    break;
                };
                if (end > max_command_line_bytes) {
                    try self.sendBye(null, "Line too long");
                    self.state = .closing;
                    break;
                }

                const header_line = lbuf.items[0..end];
                var command_end = end;
                var consumed = end + 2;
                if (parseTrailingLiteralLength(header_line)) |lit_len| {
                    if (lit_len > self.server.config.max_script_size) {
                        try self.sendBye(.QUOTA_MAXSIZE, "Script too large");
                        self.state = .closing;
                        break;
                    }
                    const payload_end = std.math.add(usize, end + 2, lit_len) catch {
                        try self.sendBye(.QUOTA_MAXSIZE, "Script too large");
                        self.state = .closing;
                        break;
                    };
                    const total_needed = std.math.add(usize, payload_end, 2) catch {
                        try self.sendBye(.QUOTA_MAXSIZE, "Script too large");
                        self.state = .closing;
                        break;
                    };
                    if (lbuf.items.len < total_needed) {
                        // Wait for more bytes to complete the literal and trailing CRLF.
                        break;
                    }
                    if (lbuf.items[payload_end] != '\r' or lbuf.items[payload_end + 1] != '\n') {
                        try self.sendBye(null, "Malformed literal terminator");
                        self.state = .closing;
                        break;
                    }
                    command_end = payload_end;
                    consumed = total_needed;
                }

                const cont = try self.processLine(lbuf.items[0..command_end]);
                if (self.reset_read_buf) {
                    // Discard any pipelined pre-TLS bytes after STARTTLS upgrade.
                    self.reset_read_buf = false;
                    lbuf.clearRetainingCapacity();
                } else {
                    if (consumed < lbuf.items.len) std.mem.copyForwards(u8, lbuf.items[0..], lbuf.items[consumed..]);
                    lbuf.shrinkRetainingCapacity(lbuf.items.len - consumed);
                }
                if (!cont) {
                    self.state = .closing;
                    break;
                }
            }
        }
    }

    fn processLine(self: *ManageSieveSession, line: []const u8) !bool {
        // Trim only leading whitespace so trailing spaces inside a literal
        // script payload (PUTSCRIPT / CHECKSCRIPT) are preserved intact.
        const t = std.mem.trimStart(u8, line, " \t");
        if (t.len == 0) return true;
        var parts = std.mem.splitScalar(u8, t, ' ');
        const cs = parts.next() orelse return true;
        const rest = if (parts.next()) |f| blk: {
            break :blk t[@intFromPtr(f.ptr) - @intFromPtr(t.ptr) ..];
        } else "";
        const cmd = ManageSieveCommand.fromString(cs) orelse {
            try self.sendNo(null, "Unknown command");
            return true;
        };
        switch (cmd) {
            .CAPABILITY => {
                try self.sendCapabilities();
                return true;
            },
            .LOGOUT => {
                try self.handleLogout();
                return false;
            },
            .STARTTLS => {
                try self.handleStartTls();
                return true;
            },
            .AUTHENTICATE => {
                try self.handleAuthenticate(rest);
                return true;
            },
            .NOOP => {
                try self.handleNoop(rest);
                return true;
            },
            else => {},
        }
        if (self.state != .authenticated) {
            try self.sendNo(null, "Authenticate first");
            return true;
        }
        switch (cmd) {
            .HAVESPACE => try self.handleHaveSpace(rest),
            .PUTSCRIPT => try self.handlePutScript(rest),
            .LISTSCRIPTS => try self.handleListScripts(),
            .SETACTIVE => try self.handleSetActive(rest),
            .GETSCRIPT => try self.handleGetScript(rest),
            .DELETESCRIPT => try self.handleDeleteScript(rest),
            .RENAMESCRIPT => try self.handleRenameScript(rest),
            .CHECKSCRIPT => try self.handleCheckScript(rest),
            .CAPABILITY, .LOGOUT, .STARTTLS, .AUTHENTICATE, .NOOP => unreachable,
        }
        return true;
    }

    fn handleAuthenticate(self: *ManageSieveSession, args: []const u8) !void {
        if (self.state == .authenticated) {
            try self.sendNo(null, "Already authenticated");
            return;
        }
        // RFC 5804 §1.7 / §2.1: require TLS before accepting cleartext PLAIN credentials.
        if (self.server.config.enable_tls and !self.tls_active) {
            try self.sendNo(.ENCRYPT_NEEDED, "TLS required before authentication");
            return;
        }
        const mech = extractQuotedString(args) orelse {
            try self.sendNo(null, "Missing authentication mechanism");
            return;
        };
        var mb: [16]u8 = undefined;
        if (mech.value.len > 16) {
            try self.sendNo(.AUTH_TOO_WEAK, "Unsupported mechanism");
            return;
        }
        const mu = mb[0..mech.value.len];
        _ = std.ascii.upperString(mu, mech.value);
        if (!std.mem.eql(u8, mu, "PLAIN")) {
            try self.sendNo(.AUTH_TOO_WEAK, "Only PLAIN is supported");
            return;
        }
        const rem = std.mem.trim(u8, args[mech.end..], " \t");
        const cs = extractQuotedString(rem) orelse {
            try self.sendNo(null, "SASL PLAIN initial response required");
            return;
        };
        var creds = (try SaslPlainCredentials.decode(self.allocator, cs.value)) orelse {
            try self.sendNo(null, "Invalid SASL PLAIN credentials");
            return;
        };
        defer creds.deinit(self.allocator);
        // RFC 4616 §2: reject proxy authorization identities that differ from authcid.
        if (creds.authzid.len > 0 and !std.mem.eql(u8, creds.authzid, creds.authcid)) {
            try self.sendNo(null, "Proxy authorization not permitted");
            return;
        }
        const auth = self.server.auth_backend orelse {
            try self.sendNo(.TRYLATER, "No auth backend configured");
            return;
        };
        const valid = auth.verifyCredentialsForPeer(self.stream.peerIp(), creds.authcid, creds.passwd) catch {
            try self.sendNo(.TRYLATER, "Auth backend unavailable");
            return;
        };
        if (!valid) {
            std.log.warn("ManageSieve auth failed: {s}", .{creds.authcid});
            try self.sendNo(null, "Authentication failed");
            return;
        }
        self.username = try self.allocator.dupe(u8, creds.authcid);
        self.state = .authenticated;
        std.log.info("ManageSieve authenticated: {s}", .{creds.authcid});
        try self.sendOk(null, "Authentication successful");
    }

    fn handleStartTls(self: *ManageSieveSession) !void {
        if (self.tls_active) {
            try self.sendNo(null, "TLS already active");
            return;
        }
        if (!self.server.config.enable_tls or self.server.cert_key_pair == null) {
            try self.sendNo(null, "STARTTLS not available");
            return;
        }
        if (self.state == .authenticated) {
            try self.sendNo(null, "STARTTLS not allowed after auth");
            return;
        }
        try self.sendOk(null, "Begin TLS negotiation now");
        const cert = &(self.server.cert_key_pair.?);
        self.stream = webmail_tls.handshake(self.stream.conn, cert) catch {
            self.state = .closing;
            return error.HandshakeFailed;
        };
        self.tls_active = true;
        self.reset_read_buf = true;
        self.state = .connected; // client must re-authenticate
        try self.sendCapabilities();
    }

    fn handleHaveSpace(self: *ManageSieveSession, args: []const u8) !void {
        const nm = extractQuotedString(args) orelse {
            try self.sendNo(null, "Missing script name");
            return;
        };
        const rem = std.mem.trim(u8, args[nm.end..], " \t");
        const sz = std.fmt.parseInt(usize, rem, 10) catch {
            try self.sendNo(null, "Invalid size");
            return;
        };
        if (sz > self.server.config.max_script_size) {
            try self.sendNo(.QUOTA_MAXSIZE, "Script too large");
            return;
        }
        if (self.scripts.count() >= self.server.config.max_scripts_per_user and !self.scripts.contains(nm.value)) {
            try self.sendNo(.QUOTA_MAXSCRIPTS, "Too many scripts");
            return;
        }
        try self.sendOk(null, "Space available");
    }

    fn handlePutScript(self: *ManageSieveSession, args: []const u8) !void {
        const nm = extractQuotedString(args) orelse {
            try self.sendNo(null, "Missing script name");
            return;
        };
        if (nm.value.len == 0) {
            try self.sendNo(null, "Script name must not be empty");
            return;
        }
        const rem = std.mem.trimStart(u8, args[nm.end..], " \t");
        var content: []const u8 = undefined;
        if (LiteralParser.parse(rem)) |lit| {
            if (lit.prefix_len + lit.length > rem.len) {
                try self.sendNo(null, "Incomplete literal");
                return;
            }
            content = rem[lit.prefix_len .. lit.prefix_len + lit.length];
        } else if (extractQuotedString(rem)) |qs| {
            content = qs.value;
        } else {
            try self.sendNo(null, "Missing script content");
            return;
        }
        if (content.len > self.server.config.max_script_size) {
            try self.sendNo(.QUOTA_MAXSIZE, "Script too large");
            return;
        }
        if (!self.scripts.contains(nm.value) and self.scripts.count() >= self.server.config.max_scripts_per_user) {
            try self.sendNo(.QUOTA_MAXSCRIPTS, "Too many scripts");
            return;
        }
        if (!validateSieveScript(content)) {
            try self.sendNo(null, "Script validation failed");
            return;
        }
        const now = time_compat.timestamp();
        const nc = try self.allocator.dupe(u8, nm.value);
        errdefer self.allocator.free(nc);
        const cc = try self.allocator.dupe(u8, content);
        errdefer self.allocator.free(cc);
        // Reserve capacity BEFORE removing any existing script so OOM cannot destroy it.
        try self.scripts.ensureUnusedCapacity(1);
        // RFC 5804 §2.6: overwriting an existing script preserves its active
        // status and original creation timestamp.
        var was_active = false;
        var created_at = now;
        if (self.scripts.fetchRemove(nm.value)) |old| {
            was_active = old.value.active;
            created_at = old.value.created_at;
            var s = old.value;
            s.deinit(self.allocator);
        }
        self.scripts.putAssumeCapacity(nc, .{ .name = nc, .content = cc, .active = was_active, .size = cc.len, .created_at = created_at, .modified_at = now });
        try self.sendOk(null, "Script stored");
    }

    fn handleListScripts(self: *ManageSieveSession) !void {
        var it = self.scripts.iterator();
        while (it.next()) |e| {
            const s = e.value_ptr.*;
            const q = try ResponseFormatter.encodeQuoted(self.allocator, s.name);
            defer self.allocator.free(q);
            if (s.active) {
                const l = try std.fmt.allocPrint(self.allocator, "{s} ACTIVE\r\n", .{q});
                defer self.allocator.free(l);
                try self.send(l);
            } else {
                const l = try std.fmt.allocPrint(self.allocator, "{s}\r\n", .{q});
                defer self.allocator.free(l);
                try self.send(l);
            }
        }
        try self.sendOk(null, null);
    }

    fn handleSetActive(self: *ManageSieveSession, args: []const u8) !void {
        const nm = extractQuotedString(args) orelse {
            try self.sendNo(null, "Missing script name");
            return;
        };
        if (nm.value.len == 0) {
            var it = self.scripts.iterator();
            while (it.next()) |e| e.value_ptr.*.active = false;
            if (self.active_script) |a| {
                self.allocator.free(a);
                self.active_script = null;
            }
            try self.sendOk(null, "All scripts deactivated");
            return;
        }
        if (!self.scripts.contains(nm.value)) {
            try self.sendNo(.NONEXISTENT, "Script does not exist");
            return;
        }
        const new_active = try self.allocator.dupe(u8, nm.value);
        var it = self.scripts.iterator();
        while (it.next()) |e| e.value_ptr.*.active = false;
        if (self.scripts.getPtr(nm.value)) |s| s.active = true;
        if (self.active_script) |a| self.allocator.free(a);
        self.active_script = new_active;
        try self.sendOk(null, "Script activated");
    }

    fn handleGetScript(self: *ManageSieveSession, args: []const u8) !void {
        const nm = extractQuotedString(args) orelse {
            try self.sendNo(null, "Missing script name");
            return;
        };
        const sc = self.scripts.get(nm.value) orelse {
            try self.sendNo(.NONEXISTENT, "No such script");
            return;
        };
        const lit = try ResponseFormatter.encodeServerLiteral(self.allocator, sc.content);
        defer self.allocator.free(lit);
        try self.send(lit);
        try self.send("\r\n");
        try self.sendOk(null, null);
    }

    fn handleDeleteScript(self: *ManageSieveSession, args: []const u8) !void {
        const nm = extractQuotedString(args) orelse {
            try self.sendNo(null, "Missing script name");
            return;
        };
        const sc = self.scripts.get(nm.value) orelse {
            try self.sendNo(.NONEXISTENT, "No such script");
            return;
        };
        if (sc.active) {
            try self.sendNo(.ACTIVE, "Cannot delete active script");
            return;
        }
        if (self.scripts.fetchRemove(nm.value)) |old| {
            var s = old.value;
            s.deinit(self.allocator);
        }
        try self.sendOk(null, "Script deleted");
    }

    fn handleRenameScript(self: *ManageSieveSession, args: []const u8) !void {
        const on = extractQuotedString(args) orelse {
            try self.sendNo(null, "Missing old name");
            return;
        };
        const rem = std.mem.trim(u8, args[on.end..], " \t");
        const nn = extractQuotedString(rem) orelse {
            try self.sendNo(null, "Missing new name");
            return;
        };
        if (nn.value.len == 0) {
            try self.sendNo(null, "New name must not be empty");
            return;
        }
        const old = self.scripts.get(on.value) orelse {
            try self.sendNo(.NONEXISTENT, "No such script");
            return;
        };
        if (self.scripts.contains(nn.value)) {
            try self.sendNo(.ALREADYEXISTS, "Name already in use");
            return;
        }
        const nk = try self.allocator.dupe(u8, nn.value);
        errdefer self.allocator.free(nk);
        const cc = try self.allocator.dupe(u8, old.content);
        errdefer self.allocator.free(cc);
        const wa = old.active;
        const cr = old.created_at;
        const new_active = if (wa) try self.allocator.dupe(u8, nn.value) else null;
        errdefer if (new_active) |na| self.allocator.free(na);
        // Reserve capacity BEFORE removing the old script so OOM cannot lose it.
        try self.scripts.ensureUnusedCapacity(1);
        if (self.scripts.fetchRemove(on.value)) |o| {
            var s = o.value;
            s.deinit(self.allocator);
        }
        self.scripts.putAssumeCapacity(nk, .{ .name = nk, .content = cc, .active = wa, .size = cc.len, .created_at = cr, .modified_at = time_compat.timestamp() });
        if (new_active) |na| {
            if (self.active_script) |a| self.allocator.free(a);
            self.active_script = na;
        }
        try self.sendOk(null, "Script renamed");
    }

    fn handleCheckScript(self: *ManageSieveSession, args: []const u8) !void {
        const tr = std.mem.trimStart(u8, args, " \t");
        var content: []const u8 = undefined;
        if (LiteralParser.parse(tr)) |lit| {
            if (lit.prefix_len + lit.length > tr.len) {
                try self.sendNo(null, "Incomplete literal");
                return;
            }
            content = tr[lit.prefix_len .. lit.prefix_len + lit.length];
        } else if (extractQuotedString(tr)) |qs| {
            content = qs.value;
        } else {
            try self.sendNo(null, "Missing script content");
            return;
        }
        if (!validateSieveScript(content)) {
            try self.sendNo(null, "Script validation failed");
            return;
        }
        try self.sendOk(null, "Script is valid");
    }

    fn handleNoop(self: *ManageSieveSession, args: []const u8) !void {
        const tr = std.mem.trim(u8, args, " \t");
        if (tr.len > 0) {
            if (extractQuotedString(tr)) |tag| {
                const quoted = try ResponseFormatter.encodeQuoted(self.allocator, tag.value);
                defer self.allocator.free(quoted);
                const r = try std.fmt.allocPrint(self.allocator, "OK (TAG {s}) \"NOOP completed\"\r\n", .{quoted});
                defer self.allocator.free(r);
                try self.send(r);
                return;
            }
        }
        try self.sendOk(null, "NOOP completed");
    }

    fn handleLogout(self: *ManageSieveSession) !void {
        try self.sendOk(null, "Logging out");
        self.state = .closing;
    }
};

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub const ManageSieveServer = struct {
    allocator: std.mem.Allocator,
    config: ManageSieveConfig,
    listener: ?socket.Server,
    cert_key_pair: ?tls.config.CertKeyPair = null,
    running: std.atomic.Value(bool),
    accept_active: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    mutex: mutex_compat.Mutex,
    active_sessions: usize,
    auth_backend: ?*AuthBackendInterface,

    pub const AuthBackendInterface = struct {
        ptr: *anyopaque,
        verifyFn: *const fn (ptr: *anyopaque, username: []const u8, password: []const u8) VerifyError!bool,
        verifyPeerFn: ?*const fn (ptr: *anyopaque, peer: []const u8, username: []const u8, password: []const u8) VerifyError!bool = null,
        pub const VerifyError = error{ DatabaseError, PasswordHashError, OutOfMemory, Unexpected };

        pub fn verifyCredentialsForPeer(self: *AuthBackendInterface, peer: []const u8, u: []const u8, p: []const u8) VerifyError!bool {
            if (self.verifyPeerFn) |verify| return verify(self.ptr, peer, u, p);
            // Custom authentication providers retain responsibility for their policy.
            return self.verifyCredentials(u, p);
        }

        pub fn verifyCredentials(self: *AuthBackendInterface, u: []const u8, p: []const u8) VerifyError!bool {
            return self.verifyFn(self.ptr, u, p);
        }
        pub fn from(backend: anytype) AuthBackendInterface {
            const Ptr = @TypeOf(backend);
            const gen = struct {
                fn verifyPeer(ptr: *anyopaque, peer: []const u8, user: []const u8, pass: []const u8) VerifyError!bool {
                    const s: Ptr = @ptrCast(@alignCast(ptr));
                    if (@hasDecl(@typeInfo(Ptr).pointer.child, "verifyCredentialsForPeer"))
                        return s.verifyCredentialsForPeer(peer, user, pass) catch return VerifyError.Unexpected;
                    return verify(ptr, user, pass);
                }
                fn verify(ptr: *anyopaque, user: []const u8, pass: []const u8) VerifyError!bool {
                    const s: Ptr = @ptrCast(@alignCast(ptr));
                    return s.verifyCredentials(user, pass) catch return VerifyError.Unexpected;
                }
            };
            return .{ .ptr = @ptrCast(backend), .verifyFn = &gen.verify, .verifyPeerFn = &gen.verifyPeer };
        }
    };

    pub fn init(allocator: std.mem.Allocator, config: ManageSieveConfig, auth_backend: ?*AuthBackendInterface) ManageSieveServer {
        return .{
            .allocator = allocator,
            .config = config,
            .listener = null,
            .running = std.atomic.Value(bool).init(false),
            .mutex = .{},
            .active_sessions = 0,
            .auth_backend = auth_backend,
        };
    }

    pub fn deinit(self: *ManageSieveServer) void {
        self.stop();
        // Wait for the accept loop and active TLS/session workers to finish
        // before closing the listener or freeing cert_key_pair.
        var waited_ms: usize = 0;
        while ((self.accept_active.load(.acquire) or self.getActiveSessionCount() > 0) and waited_ms < 5000) : (waited_ms += 10) {
            time_compat.sleepMs(10);
        }
        self.mutex.lock();
        if (self.listener) |*l| {
            l.close();
            self.listener = null;
        }
        self.mutex.unlock();
        if (self.cert_key_pair) |*ckp| {
            ckp.deinit(self.allocator);
            self.cert_key_pair = null;
        }
    }

    pub fn start(self: *ManageSieveServer) !void {
        if (self.config.enable_tls and self.config.cert_path != null and self.config.key_path != null and self.cert_key_pair == null) {
            self.cert_key_pair = try tls.config.CertKeyPair.fromFilePathAbsolute(
                self.allocator,
                io_compat.getIo(),
                self.config.cert_path.?,
                self.config.key_path.?,
            );
        }
        const addr = try socket.Address.parseIp("0.0.0.0", self.config.port);
        var listener = try socket.Server.listen(addr, .{ .reuse_address = true });
        errdefer listener.close();
        try listener.setNonBlocking(true);
        self.mutex.lock();
        self.listener = listener;
        self.mutex.unlock();
        self.accept_active.store(true, .release);
        self.running.store(true, .release);
        defer {
            self.running.store(false, .release);
            self.mutex.lock();
            if (self.listener) |*l| {
                l.close();
                self.listener = null;
            }
            self.mutex.unlock();
            while (self.getActiveSessionCount() > 0) time_compat.sleepMs(10);
            self.accept_active.store(false, .release);
        }
        std.log.info("ManageSieve listening on port {d}", .{self.config.port});
        while (self.running.load(.acquire)) {
            const conn = listener.accept() catch |err| {
                if (!self.running.load(.acquire)) break;
                if (err == error.OperationCancelled or err == error.WouldBlock) {
                    listener.waitReadable(1000);
                    continue;
                }
                std.log.warn("ManageSieve accept: {}", .{err});
                time_compat.sleepMs(500);
                continue;
            };
            self.mutex.lock();
            if (self.active_sessions >= self.config.max_connections) {
                self.mutex.unlock();
                const b = ResponseFormatter.bye(self.allocator, .TRYLATER, "Too many connections") catch {
                    conn.close();
                    continue;
                };
                defer self.allocator.free(b);
                _ = conn.write(b) catch {};
                conn.close();
                continue;
            }
            self.active_sessions += 1;
            self.mutex.unlock();
            const thread = std.Thread.spawn(.{}, handleConnThread, .{ self, conn }) catch |err| {
                std.log.err("ManageSieve spawn error: {}", .{err});
                conn.close();
                self.mutex.lock();
                self.active_sessions -|= 1;
                self.mutex.unlock();
                continue;
            };
            thread.detach();
        }
    }

    pub fn stop(self: *ManageSieveServer) void {
        self.running.store(false, .release);
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.listener) |*l| {
            _ = std.c.shutdown(l.fd, std.posix.SHUT.RDWR);
        }
    }

    fn handleConnThread(self: *ManageSieveServer, stream: socket.Connection) void {
        stream.setBlocking();
        const timeout_secs: isize = @intCast(std.math.clamp(self.config.connection_timeout_seconds, 1, 3600));
        const tv: std.posix.timeval = .{ .sec = timeout_secs, .usec = 0 };
        std.posix.setsockopt(stream.fd, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
        std.posix.setsockopt(stream.fd, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};

        var sess = ManageSieveSession.init(self.allocator, stream, self);
        defer {
            sess.deinit();
            stream.close();
            self.mutex.lock();
            self.active_sessions -|= 1;
            self.mutex.unlock();
        }
        sess.handleConnection() catch |err| {
            std.log.err("ManageSieve session: {}", .{err});
            if (sess.state != .closing) {
                sess.sendBye(.TRYLATER, "Internal error") catch {};
            }
        };
    }

    pub fn getActiveSessionCount(self: *ManageSieveServer) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.active_sessions;
    }
};

// ===========================================================================
// Tests
// ===========================================================================

test "command parsing - all valid commands" {
    const T = std.testing;
    try T.expectEqual(ManageSieveCommand.AUTHENTICATE, ManageSieveCommand.fromString("AUTHENTICATE").?);
    try T.expectEqual(ManageSieveCommand.CAPABILITY, ManageSieveCommand.fromString("CAPABILITY").?);
    try T.expectEqual(ManageSieveCommand.HAVESPACE, ManageSieveCommand.fromString("HAVESPACE").?);
    try T.expectEqual(ManageSieveCommand.PUTSCRIPT, ManageSieveCommand.fromString("PUTSCRIPT").?);
    try T.expectEqual(ManageSieveCommand.LISTSCRIPTS, ManageSieveCommand.fromString("LISTSCRIPTS").?);
    try T.expectEqual(ManageSieveCommand.SETACTIVE, ManageSieveCommand.fromString("SETACTIVE").?);
    try T.expectEqual(ManageSieveCommand.GETSCRIPT, ManageSieveCommand.fromString("GETSCRIPT").?);
    try T.expectEqual(ManageSieveCommand.DELETESCRIPT, ManageSieveCommand.fromString("DELETESCRIPT").?);
    try T.expectEqual(ManageSieveCommand.RENAMESCRIPT, ManageSieveCommand.fromString("RENAMESCRIPT").?);
    try T.expectEqual(ManageSieveCommand.CHECKSCRIPT, ManageSieveCommand.fromString("CHECKSCRIPT").?);
    try T.expectEqual(ManageSieveCommand.NOOP, ManageSieveCommand.fromString("NOOP").?);
    try T.expectEqual(ManageSieveCommand.LOGOUT, ManageSieveCommand.fromString("LOGOUT").?);
    try T.expectEqual(ManageSieveCommand.STARTTLS, ManageSieveCommand.fromString("STARTTLS").?);
}

test "command parsing - case insensitive" {
    const T = std.testing;
    try T.expectEqual(ManageSieveCommand.AUTHENTICATE, ManageSieveCommand.fromString("authenticate").?);
    try T.expectEqual(ManageSieveCommand.CAPABILITY, ManageSieveCommand.fromString("Capability").?);
    try T.expectEqual(ManageSieveCommand.STARTTLS, ManageSieveCommand.fromString("startTLS").?);
    try T.expectEqual(ManageSieveCommand.NOOP, ManageSieveCommand.fromString("nOoP").?);
}

test "command parsing - unknown returns null" {
    const T = std.testing;
    try T.expect(ManageSieveCommand.fromString("INVALID") == null);
    try T.expect(ManageSieveCommand.fromString("") == null);
    try T.expect(ManageSieveCommand.fromString("THIS_IS_WAY_TOO_LONG_CMD") == null);
}

test "command toString round-trips" {
    inline for (@typeInfo(ManageSieveCommand).@"enum".field_values) |value| {
        const c: ManageSieveCommand = @fromBackingInt(@intCast(value));
        try std.testing.expectEqual(c, ManageSieveCommand.fromString(c.toString()).?);
    }
}

test "response formatting - OK" {
    const T = std.testing;
    const r1 = try ResponseFormatter.ok(T.allocator, null, null);
    defer T.allocator.free(r1);
    try T.expectEqualStrings("OK\r\n", r1);
    const r2 = try ResponseFormatter.ok(T.allocator, null, "Done");
    defer T.allocator.free(r2);
    try T.expectEqualStrings("OK \"Done\"\r\n", r2);
    const r3 = try ResponseFormatter.ok(T.allocator, .SASL, "Auth ok");
    defer T.allocator.free(r3);
    try T.expectEqualStrings("OK (SASL) \"Auth ok\"\r\n", r3);
}

test "response formatting - NO" {
    const T = std.testing;
    const r1 = try ResponseFormatter.no(T.allocator, .QUOTA_MAXSIZE, "Too large");
    defer T.allocator.free(r1);
    try T.expectEqualStrings("NO (QUOTA/MAXSIZE) \"Too large\"\r\n", r1);
    const r2 = try ResponseFormatter.no(T.allocator, null, "Failed");
    defer T.allocator.free(r2);
    try T.expectEqualStrings("NO \"Failed\"\r\n", r2);
}

test "response formatting - BYE" {
    const T = std.testing;
    const r1 = try ResponseFormatter.bye(T.allocator, .TRYLATER, "Shutting down");
    defer T.allocator.free(r1);
    try T.expectEqualStrings("BYE (TRYLATER) \"Shutting down\"\r\n", r1);
    const r2 = try ResponseFormatter.bye(T.allocator, null, null);
    defer T.allocator.free(r2);
    try T.expectEqualStrings("BYE\r\n", r2);
}

test "response formatting - literal encoding" {
    const T = std.testing;
    const e = try ResponseFormatter.encodeLiteral(T.allocator, "require \"fileinto\";");
    defer T.allocator.free(e);
    try T.expectEqualStrings("{19+}\r\nrequire \"fileinto\";", e);
    const e2 = try ResponseFormatter.encodeLiteral(T.allocator, "");
    defer T.allocator.free(e2);
    try T.expectEqualStrings("{0+}\r\n", e2);
}

test "response formatting - quoted encoding" {
    const T = std.testing;
    const e = try ResponseFormatter.encodeQuoted(T.allocator, "my-script");
    defer T.allocator.free(e);
    try T.expectEqualStrings("\"my-script\"", e);
    const e2 = try ResponseFormatter.encodeQuoted(T.allocator, "a\\b\"c");
    defer T.allocator.free(e2);
    try T.expectEqualStrings("\"a\\\\b\\\"c\"", e2);
}

test "response formatting - CRLF endings" {
    const T = std.testing;
    inline for (.{ ResponseFormatter.ok, ResponseFormatter.no, ResponseFormatter.bye }) |func| {
        const r = try func(T.allocator, null, "x");
        defer T.allocator.free(r);
        try T.expect(std.mem.endsWith(u8, r, "\r\n"));
    }
}

test "capability generation" {
    const T = std.testing;
    const cfg = ManageSieveConfig{ .implementation_name = "Test v1", .sieve_extensions = "fileinto", .enable_tls = true, .max_redirects = 3 };
    var cap = ManageSieveCapability.init(&cfg);
    const o = try cap.format(T.allocator);
    defer T.allocator.free(o);
    try T.expect(std.mem.indexOf(u8, o, "\"IMPLEMENTATION\" \"Test v1\"") != null);
    try T.expect(std.mem.indexOf(u8, o, "\"SASL\" \"PLAIN\"") != null);
    try T.expect(std.mem.indexOf(u8, o, "\"SIEVE\" \"fileinto\"") != null);
    try T.expect(std.mem.indexOf(u8, o, "\"STARTTLS\"") != null);
    try T.expect(std.mem.indexOf(u8, o, "\"MAXREDIRECTS\" \"3\"") != null);
    try T.expect(std.mem.indexOf(u8, o, "\"VERSION\" \"1.0\"") != null);
}

test "capability - TLS disabled hides STARTTLS" {
    const T = std.testing;
    const cfg = ManageSieveConfig{ .enable_tls = false };
    var cap = ManageSieveCapability.init(&cfg);
    const o = try cap.format(T.allocator);
    defer T.allocator.free(o);
    try T.expect(std.mem.indexOf(u8, o, "\"STARTTLS\"") == null);
}

test "capability - deterministic output" {
    const T = std.testing;
    const cfg = ManageSieveConfig{};
    var cap = ManageSieveCapability.init(&cfg);
    const a = try cap.format(T.allocator);
    defer T.allocator.free(a);
    const b = try cap.format(T.allocator);
    defer T.allocator.free(b);
    try T.expectEqualStrings(a, b);
}

test "SASL PLAIN - valid credentials" {
    const T = std.testing;
    var c = (try SaslPlainCredentials.decode(T.allocator, "AHRlc3R1c2VyAHRlc3RwYXNz")).?;
    defer c.deinit(T.allocator);
    try T.expectEqualStrings("", c.authzid);
    try T.expectEqualStrings("testuser", c.authcid);
    try T.expectEqualStrings("testpass", c.passwd);
}

test "SASL PLAIN - with authzid" {
    const T = std.testing;
    var c = (try SaslPlainCredentials.decode(T.allocator, "YWRtaW4AdGVzdHVzZXIAdGVzdHBhc3M=")).?;
    defer c.deinit(T.allocator);
    try T.expectEqualStrings("admin", c.authzid);
    try T.expectEqualStrings("testuser", c.authcid);
    try T.expectEqualStrings("testpass", c.passwd);
}

test "SASL PLAIN - rejects empty authcid" {
    try std.testing.expect((try SaslPlainCredentials.decode(std.testing.allocator, "AAB0ZXN0cGFzcw==")) == null);
}

test "SASL PLAIN - rejects empty passwd" {
    try std.testing.expect((try SaslPlainCredentials.decode(std.testing.allocator, "AHRlc3R1c2VyAA==")) == null);
}

test "SASL PLAIN - rejects invalid base64" {
    try std.testing.expect((try SaslPlainCredentials.decode(std.testing.allocator, "not-valid!!!")) == null);
}

test "SASL PLAIN - rejects missing NUL" {
    try std.testing.expect((try SaslPlainCredentials.decode(std.testing.allocator, "bm90aGluZ2hlcmU=")) == null);
}

test "literal parsing - non-sync" {
    const r = LiteralParser.parse("{25+}\r\nrequire [\"fileinto\"];\r\n").?;
    try std.testing.expectEqual(@as(usize, 25), r.length);
    try std.testing.expect(r.non_sync);
    try std.testing.expectEqual(@as(usize, 7), r.prefix_len);
}

test "literal parsing - sync" {
    const r = LiteralParser.parse("{100}\r\ncontent...").?;
    try std.testing.expectEqual(@as(usize, 100), r.length);
    try std.testing.expect(!r.non_sync);
}

test "literal parsing - zero length" {
    const r = LiteralParser.parse("{0+}\r\n").?;
    try std.testing.expectEqual(@as(usize, 0), r.length);
}

test "literal parsing - invalid inputs" {
    try std.testing.expect(LiteralParser.parse("\"q\"") == null);
    try std.testing.expect(LiteralParser.parse("") == null);
    try std.testing.expect(LiteralParser.parse("{abc}") == null);
    try std.testing.expect(LiteralParser.parse("{10}\n") == null);
}

test "literal round-trip" {
    const T = std.testing;
    const orig = "require \"fileinto\";\nif true { keep; }";
    const enc = try ResponseFormatter.encodeLiteral(T.allocator, orig);
    defer T.allocator.free(enc);
    const p = LiteralParser.parse(enc).?;
    try T.expectEqual(orig.len, p.length);
    try T.expectEqualStrings(orig, enc[p.prefix_len .. p.prefix_len + p.length]);
}

test "script size validation" {
    const max: usize = 1024 * 1024;
    try std.testing.expect(checkScriptSize(0, max));
    try std.testing.expect(checkScriptSize(max, max));
    try std.testing.expect(!checkScriptSize(max + 1, max));
}

test "sieve validation - valid" {
    try std.testing.expect(validateSieveScript("require \"fileinto\";"));
    try std.testing.expect(validateSieveScript("if true { keep; } else { discard; }"));
}

test "sieve validation - invalid" {
    try std.testing.expect(!validateSieveScript(""));
    try std.testing.expect(!validateSieveScript("if true { {"));
    try std.testing.expect(!validateSieveScript("}}"));
}

test "extractQuotedString - basic" {
    const r = extractQuotedString("\"my-script\"").?;
    try std.testing.expectEqualStrings("my-script", r.value);
    try std.testing.expectEqual(@as(usize, 11), r.end);
}

test "extractQuotedString - empty" {
    try std.testing.expectEqualStrings("", extractQuotedString("\"\"").?.value);
}

test "extractQuotedString - invalid" {
    try std.testing.expect(extractQuotedString("no-quotes") == null);
    try std.testing.expect(extractQuotedString("") == null);
    try std.testing.expect(extractQuotedString("\"unterminated") == null);
}

test "ResponseCode.toString" {
    const T = std.testing;
    try T.expectEqualStrings("AUTH-TOO-WEAK", ResponseCode.AUTH_TOO_WEAK.toString());
    try T.expectEqualStrings("QUOTA/MAXSCRIPTS", ResponseCode.QUOTA_MAXSCRIPTS.toString());
    try T.expectEqualStrings("NONEXISTENT", ResponseCode.NONEXISTENT.toString());
    try T.expectEqualStrings("ALREADYEXISTS", ResponseCode.ALREADYEXISTS.toString());
    try T.expectEqualStrings("TRYLATER", ResponseCode.TRYLATER.toString());
}

test "config defaults" {
    const c = ManageSieveConfig{};
    try std.testing.expectEqual(@as(u16, 4190), c.port);
    try std.testing.expectEqual(@as(usize, 100), c.max_connections);
    try std.testing.expect(c.enable_tls);
    try std.testing.expect(c.cert_path == null);
    try std.testing.expectEqual(@as(usize, 1024 * 1024), c.max_script_size);
}

test "SieveScript lifecycle" {
    const T = std.testing;
    const nm = try T.allocator.dupe(u8, "test");
    const ct = try T.allocator.dupe(u8, "keep;");
    var s = SieveScript{ .name = nm, .content = ct, .active = false, .size = ct.len, .created_at = 0, .modified_at = 0 };
    try T.expectEqualStrings("test", s.name);
    try T.expectEqual(@as(usize, 5), s.size);
    s.deinit(T.allocator);
}

test "security: native ManageSieve adapters retain the shared login budget" {
    const a = std.testing.allocator;
    const database = @import("../storage/database.zig");
    const native_auth = @import("../auth/auth.zig");
    var db = try database.Database.init(a, ":memory:");
    defer db.deinit();
    var backend = native_auth.AuthBackend.init(a, &db);
    defer backend.deinit();
    backend.login_limiter.max_auth_attempts = 1;
    _ = try backend.verifyBasicAuthForPeer("192.0.2.1", "invalid");
    var adapter = ManageSieveServer.AuthBackendInterface.from(&backend);
    try std.testing.expectError(ManageSieveServer.AuthBackendInterface.VerifyError.Unexpected, adapter.verifyCredentialsForPeer("192.0.2.1", "unknown", "wrong"));
}

test "parseTrailingLiteralLength parses RFC 5804 literal prefixes" {
    try std.testing.expectEqual(@as(?usize, 25), parseTrailingLiteralLength("PUTSCRIPT \"default\" {25+}"));
    try std.testing.expectEqual(@as(?usize, 10), parseTrailingLiteralLength("CHECKSCRIPT {10}"));
    try std.testing.expectEqual(@as(?usize, 0), parseTrailingLiteralLength("PUTSCRIPT \"empty\" {0+}"));
    try std.testing.expectEqual(@as(?usize, null), parseTrailingLiteralLength("PUTSCRIPT \"default\" \"keep;\""));
    try std.testing.expectEqual(@as(?usize, null), parseTrailingLiteralLength("PUTSCRIPT \"default\"{10+}"));
    try std.testing.expectEqual(@as(?usize, null), parseTrailingLiteralLength("PUTSCRIPT \"default\" {abc+}"));
}

test "STARTTLS is not advertised and is rejected when no TLS cert is loaded" {
    const a = std.testing.allocator;
    var server = ManageSieveServer.init(a, .{ .enable_tls = true }, null);
    defer server.deinit();
    var fds: [2]c_int = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, @intCast(@as(u32, std.posix.SOCK.STREAM)), 0, &fds) != 0) return error.SocketPairFailed;
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);
    var sess = ManageSieveSession.init(a, .{ .fd = fds[0] }, &server);
    defer sess.deinit();

    try sess.sendCapabilities();
    try sess.handleStartTls();
    try std.testing.expect(!sess.tls_active);

    var buf: [4096]u8 = undefined;
    const n = std.c.read(fds[1], &buf, buf.len);
    try std.testing.expect(n > 0);
    const out = buf[0..@intCast(n)];
    try std.testing.expect(std.mem.indexOf(u8, out, "\"STARTTLS\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "NO \"STARTTLS not available\"") != null);
}

test "ManageSieve server literals omit +, trailing literal spaces survive, and overwrite keeps active" {
    const a = std.testing.allocator;
    const lit = try ResponseFormatter.encodeServerLiteral(a, "keep;");
    defer a.free(lit);
    try std.testing.expectEqualStrings("{5}\r\nkeep;", lit);

    var server = ManageSieveServer.init(a, .{ .enable_tls = false }, null);
    defer server.deinit();
    var fds: [2]c_int = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, @intCast(@as(u32, std.posix.SOCK.STREAM)), 0, &fds) != 0) return error.SocketPairFailed;
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);
    var sess = ManageSieveSession.init(a, .{ .fd = fds[0] }, &server);
    defer sess.deinit();
    sess.state = .authenticated;

    // Script with trailing space must not fail with "Incomplete literal".
    _ = try sess.processLine("PUTSCRIPT \"main\" {6+}\r\nkeep; ");
    try std.testing.expect(sess.scripts.contains("main"));
    _ = try sess.processLine("SETACTIVE \"main\"");
    try std.testing.expect(sess.scripts.get("main").?.active);

    // Overwriting active script must preserve active flag and created_at.
    _ = try sess.processLine("PUTSCRIPT \"main\" {5+}\r\nstop;");
    try std.testing.expect(sess.scripts.get("main").?.active);
    try std.testing.expectEqualStrings("stop;", sess.scripts.get("main").?.content);

    // GETSCRIPT must emit RFC 5804 §4 server-to-client literal `{5}\r\n` (no `+`).
    _ = try sess.processLine("GETSCRIPT \"main\"");
    var buf: [4096]u8 = undefined;
    const n = std.c.read(fds[1], &buf, buf.len);
    try std.testing.expect(n > 0);
    const out = buf[0..@intCast(n)];
    try std.testing.expect(std.mem.indexOf(u8, out, "{5}\r\nstop;\r\nOK\r\n") != null);
}
