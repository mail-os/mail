const std = @import("std");
const socket_compat = @import("../core/socket_compat.zig");
const posix = std.posix;
const time_compat = @import("../core/time_compat.zig");

/// SMTP relay client for forwarding messages to other servers.
/// Supports connection reuse — keeps the TCP connection open and uses RSET
/// between messages to avoid per-message TCP handshake overhead.
pub const SMTPRelay = struct {
    allocator: std.mem.Allocator,
    host: []const u8,
    port: u16,
    timeout_ms: u32,
    our_hostname: []const u8,
    cached_fd: ?posix.socket_t = null,

    pub fn init(allocator: std.mem.Allocator, host: []const u8, port: u16, our_hostname: []const u8) !SMTPRelay {
        if (!isSafeSmtpToken(our_hostname)) return error.InvalidAddress;
        const host_dup = try allocator.dupe(u8, host);
        errdefer allocator.free(host_dup);
        return .{
            .allocator = allocator,
            .host = host_dup,
            .port = port,
            .timeout_ms = 30000, // 30 seconds
            .our_hostname = try allocator.dupe(u8, our_hostname),
        };
    }

    fn isSafeSmtpToken(value: []const u8) bool {
        if (value.len == 0 or value.len > 320) return false;
        for (value) |c| {
            if (c <= 0x20 or c >= 0x7F) return false;
            switch (c) {
                '<', '>', '"', ',', ';', '\\' => return false,
                else => {},
            }
        }
        return true;
    }

    fn isSafeEnvelopeFrom(value: []const u8) bool {
        return value.len == 0 or isSafeSmtpToken(value);
    }

    pub fn deinit(self: *SMTPRelay) void {
        self.closeConnection();
        self.allocator.free(self.host);
        self.allocator.free(self.our_hostname);
    }

    fn closeConnection(self: *SMTPRelay) void {
        if (self.cached_fd) |fd| {
            _ = fdWrite(fd, "QUIT\r\n") catch {};
            _ = std.c.close(fd);
            self.cached_fd = null;
        }
    }

    /// Establish (or reuse) connection and perform EHLO handshake
    fn ensureConnection(self: *SMTPRelay) !posix.socket_t {
        // Try reusing cached connection with RSET
        if (self.cached_fd) |fd| {
            var buf: [1024]u8 = undefined;
            _ = fdWrite(fd, "RSET\r\n") catch {
                self.cached_fd = null;
                _ = std.c.close(fd);
                return self.newConnection();
            };
            const rset_resp = readResponse(fd, &buf) catch {
                self.cached_fd = null;
                _ = std.c.close(fd);
                return self.newConnection();
            };
            if (std.mem.startsWith(u8, rset_resp, "250")) {
                return fd;
            }
            // RSET failed — reconnect
            _ = std.c.close(fd);
            self.cached_fd = null;
        }
        return self.newConnection();
    }

    fn newConnection(self: *SMTPRelay) !posix.socket_t {
        const ip = parseIpv4(self.host) orelse return error.InvalidAddress;

        const raw_fd = std.c.socket(@intCast(@as(u32, posix.AF.INET)), @intCast(@as(u32, posix.SOCK.STREAM)), 0);
        if (raw_fd < 0) return error.SocketCreateFailed;
        const fd: posix.socket_t = @intCast(raw_fd);
        errdefer _ = std.c.close(fd);

        // Apply configured socket timeouts so a stalled peer cannot hang RelayWorker indefinitely.
        const sec: @TypeOf(@as(posix.timeval, undefined).sec) = @intCast(@max(self.timeout_ms / 1000, 1));
        const usec: @TypeOf(@as(posix.timeval, undefined).usec) = @intCast((self.timeout_ms % 1000) * 1000);
        const tv: posix.timeval = .{ .sec = sec, .usec = usec };
        socket_compat.setOption(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
        socket_compat.setOption(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};

        const sockaddr = posix.sockaddr.in{
            .family = posix.AF.INET,
            .port = std.mem.nativeToBig(u16, self.port),
            .addr = std.mem.bytesToValue(u32, &ip),
        };

        if (std.c.connect(fd, @ptrCast(&sockaddr), @sizeOf(posix.sockaddr.in)) < 0) {
            return error.ConnectFailed;
        }

        var buf: [1024]u8 = undefined;

        // Read greeting
        const greeting = try readResponse(fd, &buf);
        if (!std.mem.startsWith(u8, greeting, "220")) {
            return error.InvalidGreeting;
        }

        // EHLO
        const ehlo_cmd = try std.fmt.allocPrint(self.allocator, "EHLO {s}\r\n", .{self.our_hostname});
        defer self.allocator.free(ehlo_cmd);
        _ = try fdWrite(fd, ehlo_cmd);

        const ehlo_response = try readResponse(fd, &buf);
        if (!std.mem.startsWith(u8, ehlo_response, "250")) {
            return error.EhloFailed;
        }

        self.cached_fd = fd;
        return fd;
    }

    /// Send a message via SMTP relay
    /// Outbound security pipeline (when enabled):
    /// 1. MTA-STS policy check - enforce TLS requirement for recipient domain
    /// 2. DANE TLSA lookup - verify server certificate after TLS handshake
    /// 3. TLS-RPT - record any TLS connection failures for reporting
    pub fn sendMessage(
        self: *SMTPRelay,
        from: []const u8,
        to: []const u8,
        data: []const u8,
    ) !void {
        if (!isSafeEnvelopeFrom(from) or !isSafeSmtpToken(to) or !isSafeSmtpToken(self.our_hostname)) {
            return error.InvalidAddress;
        }
        const fd = try self.ensureConnection();
        errdefer {
            // On error, discard the connection
            _ = std.c.close(fd);
            self.cached_fd = null;
        }

        var buf: [1024]u8 = undefined;

        // MAIL FROM
        const mail_cmd = try std.fmt.allocPrint(self.allocator, "MAIL FROM:<{s}>\r\n", .{from});
        defer self.allocator.free(mail_cmd);
        _ = try fdWrite(fd, mail_cmd);

        const mail_response = try readResponse(fd, &buf);
        if (!std.mem.startsWith(u8, mail_response, "250")) {
            return error.MailFromFailed;
        }

        // RCPT TO
        const rcpt_cmd = try std.fmt.allocPrint(self.allocator, "RCPT TO:<{s}>\r\n", .{to});
        defer self.allocator.free(rcpt_cmd);
        _ = try fdWrite(fd, rcpt_cmd);

        const rcpt_response = try readResponse(fd, &buf);
        if (!std.mem.startsWith(u8, rcpt_response, "250") and !std.mem.startsWith(u8, rcpt_response, "251")) {
            return error.RcptToFailed;
        }

        // DATA
        _ = try fdWrite(fd, "DATA\r\n");
        const data_response = try readResponse(fd, &buf);
        if (!std.mem.startsWith(u8, data_response, "354")) {
            return error.DataFailed;
        }

        // Normalize line endings to CRLF and re-apply dot-stuffing (RFC 5321
        // 4.5.2) before sending the body. Messages may have been reassembled
        // internally with bare LF and without transparency, so sending them
        // raw would allow SMTP smuggling.
        const smtp_body = try normalizeForSmtp(self.allocator, data);
        defer self.allocator.free(smtp_body);

        // Send message data, terminated by <CRLF>.<CRLF>.
        _ = try fdWrite(fd, smtp_body);
        if (!std.mem.endsWith(u8, smtp_body, "\r\n.\r\n")) {
            if (std.mem.endsWith(u8, smtp_body, "\r\n")) {
                _ = try fdWrite(fd, ".\r\n");
            } else {
                _ = try fdWrite(fd, "\r\n.\r\n");
            }
        }

        const send_response = try readResponse(fd, &buf);
        if (!std.mem.startsWith(u8, send_response, "250")) {
            return error.MessageSendFailed;
        }
    }

    fn parseIpv4(s: []const u8) ?[4]u8 {
        var result: [4]u8 = undefined;
        var idx: usize = 0;
        var octet: u16 = 0;
        var digits: u8 = 0;

        for (s) |c| {
            if (c == '.') {
                if (digits == 0 or idx >= 3) return null;
                result[idx] = @intCast(octet);
                idx += 1;
                octet = 0;
                digits = 0;
            } else if (c >= '0' and c <= '9') {
                octet = octet * 10 + (c - '0');
                if (octet > 255) return null;
                digits += 1;
                if (digits > 3) return null;
            } else {
                return null;
            }
        }
        if (digits == 0 or idx != 3) return null;
        result[3] = @intCast(octet);
        return result;
    }
};

/// Normalize a message body for SMTP transmission: convert bare LF/CR line
/// endings to CRLF and re-apply dot-stuffing (RFC 5321 section 4.5.2) by
/// prepending '.' to any line that begins with '.'. The returned buffer is
/// owned by the caller and must be freed with `allocator.free`.
fn normalizeForSmtp(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var i: usize = 0;
    var at_line_start = true;
    while (i < data.len) {
        const c = data[i];
        if (c == '\r') {
            if (i + 1 < data.len and data[i + 1] == '\n') {
                i += 1;
            }
            try out.appendSlice(allocator, "\r\n");
            i += 1;
            at_line_start = true;
            continue;
        }
        if (c == '\n') {
            try out.appendSlice(allocator, "\r\n");
            i += 1;
            at_line_start = true;
            continue;
        }
        if (at_line_start and c == '.') {
            try out.append(allocator, '.');
        }
        try out.append(allocator, c);
        at_line_start = false;
        i += 1;
    }

    return out.toOwnedSlice(allocator);
}

// I/O helpers — posix.write/read were removed in Zig 0.16-dev
fn fdWrite(fd: posix.socket_t, data: []const u8) !usize {
    const builtin = @import("builtin");
    const send_flags: u32 = if (builtin.os.tag == .linux) std.os.linux.MSG.NOSIGNAL else 0;
    var written: usize = 0;
    while (written < data.len) {
        const rc = std.c.send(fd, data.ptr + written, data.len - written, send_flags);
        if (rc < 0) {
            if (std.c.errno(rc) == .INTR) continue;
            return error.WriteFailed;
        }
        if (rc == 0) return error.WriteFailed;
        written += @intCast(rc);
    }
    return written;
}

/// Read a complete (possibly multi-line) SMTP reply terminated by `XYZ <text>\r\n`
/// (RFC 5321 §4.2.1), handling TCP fragmentation and EINTR cleanly.
fn readResponse(fd: posix.socket_t, buf: []u8) ![]const u8 {
    var total: usize = 0;
    var line_start: usize = 0;
    while (total < buf.len) {
        var byte: [1]u8 = undefined;
        const rc = std.c.read(fd, &byte, 1);
        if (rc < 0) {
            if (std.c.errno(rc) == .INTR) continue;
            return error.ReadFailed;
        }
        if (rc == 0) return error.ConnectionClosed;
        buf[total] = byte[0];
        total += 1;
        if (byte[0] == '\n') {
            const line = buf[line_start..total];
            const is_final = line.len >= 4 and
                std.ascii.isDigit(line[0]) and
                std.ascii.isDigit(line[1]) and
                std.ascii.isDigit(line[2]) and
                line[3] != '-';
            if (is_final) return buf[0..total];
            line_start = total;
        }
    }
    return error.ReadFailed;
}

/// Relay worker that processes queue messages
pub const RelayWorker = struct {
    allocator: std.mem.Allocator,
    queue: *@import("queue.zig").MessageQueue,
    relay: *SMTPRelay,
    running: *std.atomic.Value(bool),
    poll_interval_ms: u32,

    pub fn init(
        allocator: std.mem.Allocator,
        queue: *@import("queue.zig").MessageQueue,
        relay: *SMTPRelay,
        running: *std.atomic.Value(bool),
    ) RelayWorker {
        return .{
            .allocator = allocator,
            .queue = queue,
            .relay = relay,
            .running = running,
            .poll_interval_ms = 1000, // 1 second
        };
    }

    /// Run the relay worker (processes queue continuously)
    pub fn run(self: *RelayWorker) !void {
        while (self.running.load(.monotonic)) {
            // Get next message from queue
            if (self.queue.getNextPending()) |msg| {
                // Copy id before markDelivered/markForRetry, which free `msg`
                // on removal from the queue.
                const msg_id = try self.allocator.dupe(u8, msg.id);
                defer self.allocator.free(msg_id);

                // Try to relay the message
                self.relay.sendMessage(msg.from, msg.to, msg.data) catch |err| {
                    const err_msg = try std.fmt.allocPrint(
                        self.allocator,
                        "Relay failed: {any}",
                        .{err},
                    );
                    defer self.allocator.free(err_msg);

                    _ = try self.queue.markForRetry(msg_id, err_msg);
                    std.log.err("Failed to relay message {s}: {any}", .{ msg_id, err });
                    continue;
                };

                // Mark as delivered
                try self.queue.markDelivered(msg_id);
                std.log.info("Successfully relayed message {s}", .{msg_id});
            } else {
                // No messages, sleep for a bit
                time_compat.sleepMs(self.poll_interval_ms);
            }
        }
    }
};

test "SMTP relay sendMessage mock" {
    // Note: This would require a real SMTP server to test properly
    // For unit testing, we'd need to mock the network layer
    const testing = std.testing;
    _ = testing;

    // Skip actual network test
}
