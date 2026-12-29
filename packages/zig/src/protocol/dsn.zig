const std = @import("std");
const io_compat = @import("../core/io_compat.zig");
const time_compat = @import("../core/time_compat.zig");

/// DSN (Delivery Status Notification) extension (RFC 3461)
/// Allows senders to request notification of delivery status
pub const DSNHandler = struct {
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) DSNHandler {
        return .{
            .allocator = allocator,
        };
    }

    /// Parse MAIL FROM DSN parameters
    /// Format: MAIL FROM:<address> RET=FULL|HDRS ENVID=<envelope-id>
    pub fn parseMailParams(self: *DSNHandler, params: []const u8) !DSNMailParams {
        var result = DSNMailParams{
            .ret = .headers_only,
            .envid = null,
        };

        var parts = std.mem.splitScalar(u8, params, ' ');
        while (parts.next()) |part| {
            if (std.ascii.startsWithIgnoreCase(part, "RET=")) {
                const ret_value = part[4..];
                if (std.ascii.eqlIgnoreCase(ret_value, "FULL")) {
                    result.ret = .full_message;
                } else if (std.ascii.eqlIgnoreCase(ret_value, "HDRS")) {
                    result.ret = .headers_only;
                }
            } else if (std.ascii.startsWithIgnoreCase(part, "ENVID=")) {
                const envid = part[6..];
                const copy = try self.allocator.dupe(u8, envid);
                if (result.envid) |old| self.allocator.free(old);
                result.envid = copy;
            }
        }

        return result;
    }

    /// Parse RCPT TO DSN parameters
    /// Format: RCPT TO:<address> NOTIFY=NEVER|SUCCESS|FAILURE|DELAY ORCPT=<original-recipient>
    pub fn parseRcptParams(self: *DSNHandler, params: []const u8) !DSNRcptParams {
        var result = DSNRcptParams{
            .notify = .{},
            .orcpt = null,
        };

        var parts = std.mem.splitScalar(u8, params, ' ');
        while (parts.next()) |part| {
            if (std.ascii.startsWithIgnoreCase(part, "NOTIFY=")) {
                const notify_value = part[7..];
                result.notify = try self.parseNotifyValue(notify_value);
            } else if (std.ascii.startsWithIgnoreCase(part, "ORCPT=")) {
                const orcpt = part[6..];
                const copy = try self.allocator.dupe(u8, orcpt);
                if (result.orcpt) |old| self.allocator.free(old);
                result.orcpt = copy;
            }
        }

        return result;
    }

    fn parseNotifyValue(self: *DSNHandler, value: []const u8) !DSNNotify {
        _ = self;

        var notify = DSNNotify{};

        if (std.ascii.eqlIgnoreCase(value, "NEVER")) {
            notify.never = true;
            return notify;
        }

        var conditions = std.mem.splitScalar(u8, value, ',');
        while (conditions.next()) |condition| {
            if (std.ascii.eqlIgnoreCase(condition, "SUCCESS")) {
                notify.success = true;
            } else if (std.ascii.eqlIgnoreCase(condition, "FAILURE")) {
                notify.failure = true;
            } else if (std.ascii.eqlIgnoreCase(condition, "DELAY")) {
                notify.delay = true;
            }
        }

        return notify;
    }

    fn appendSanitized(self: *DSNHandler, out: *std.ArrayList(u8), s: []const u8) !void {
        for (s) |c| {
            if (c == '\r' or c == '\n' or c == 0) continue;
            try out.append(self.allocator, c);
        }
    }

    fn makeBoundary() [36]u8 {
        var nonce: [16]u8 = undefined;
        io_compat.randomBytes(&nonce);
        var buf: [36]u8 = undefined;
        @memcpy(buf[0..4], "DSN_");
        const hex = std.fmt.bytesToHex(nonce, .lower);
        @memcpy(buf[4..36], &hex);
        return buf;
    }

    /// Generate DSN success notification
    pub fn generateSuccessDSN(
        self: *DSNHandler,
        params: DSNMailParams,
        recipient: []const u8,
        original_message: ?[]const u8,
    ) ![]const u8 {
        var dsn: std.ArrayList(u8) = .empty;
        errdefer dsn.deinit(self.allocator);

        const now = time_compat.timestamp();
        const date = try time_compat.formatRfc5322Date(self.allocator, now);
        defer self.allocator.free(date);
        const boundary_arr = makeBoundary();
        const boundary = boundary_arr[0..];

        // Headers
        try dsn.appendSlice(self.allocator, "From: Mail Delivery System <MAILER-DAEMON>\r\n");
        try dsn.print(self.allocator, "Date: {s}\r\n", .{date});
        try dsn.appendSlice(self.allocator, "To: ");
        try self.appendSanitized(&dsn, recipient);
        try dsn.appendSlice(self.allocator, "\r\n");
        try dsn.appendSlice(self.allocator, "Subject: Delivery Status Notification (Success)\r\n");
        try dsn.appendSlice(self.allocator, "Auto-Submitted: auto-replied\r\n");
        try dsn.appendSlice(self.allocator, "MIME-Version: 1.0\r\n");
        try dsn.print(self.allocator, "Content-Type: multipart/report; report-type=delivery-status; boundary=\"{s}\"\r\n\r\n", .{boundary});

        // Human-readable part
        try dsn.print(self.allocator, "--{s}\r\n", .{boundary});
        try dsn.appendSlice(self.allocator, "Content-Type: text/plain; charset=UTF-8\r\n\r\n");
        try dsn.appendSlice(self.allocator, "This is a delivery status notification.\r\n\r\n");
        try dsn.appendSlice(self.allocator, "Your message was successfully delivered to ");
        try self.appendSanitized(&dsn, recipient);
        try dsn.appendSlice(self.allocator, ".\r\n\r\n");

        // Machine-readable DSN part
        try dsn.print(self.allocator, "--{s}\r\n", .{boundary});
        try dsn.appendSlice(self.allocator, "Content-Type: message/delivery-status\r\n\r\n");

        // Per-Message DSN fields
        try dsn.appendSlice(self.allocator, "Reporting-MTA: dns; mail\r\n");
        if (params.envid) |envid| {
            try dsn.appendSlice(self.allocator, "Original-Envelope-Id: ");
            try self.appendSanitized(&dsn, envid);
            try dsn.appendSlice(self.allocator, "\r\n");
        }
        try dsn.appendSlice(self.allocator, "\r\n");

        // Per-Recipient DSN fields
        try dsn.appendSlice(self.allocator, "Final-Recipient: rfc822; ");
        try self.appendSanitized(&dsn, recipient);
        try dsn.appendSlice(self.allocator, "\r\n");
        try dsn.appendSlice(self.allocator, "Action: delivered\r\n");
        try dsn.appendSlice(self.allocator, "Status: 2.0.0\r\n\r\n");

        // Original message (full or headers only per RFC 3464 §2.1)
        if (original_message) |msg| {
            try dsn.print(self.allocator, "--{s}\r\n", .{boundary});
            if (params.ret == .headers_only) {
                try dsn.appendSlice(self.allocator, "Content-Type: text/rfc822-headers\r\n\r\n");
                const headers = try self.extractHeaders(msg);
                defer self.allocator.free(headers);
                try dsn.appendSlice(self.allocator, headers);
            } else {
                try dsn.appendSlice(self.allocator, "Content-Type: message/rfc822\r\n\r\n");
                try dsn.appendSlice(self.allocator, msg);
            }
            try dsn.appendSlice(self.allocator, "\r\n");
        }

        try dsn.print(self.allocator, "--{s}--\r\n", .{boundary});

        return try dsn.toOwnedSlice(self.allocator);
    }

    /// Generate DSN failure notification
    pub fn generateFailureDSN(
        self: *DSNHandler,
        params: DSNMailParams,
        recipient: []const u8,
        error_message: []const u8,
        original_message: ?[]const u8,
    ) ![]const u8 {
        var dsn: std.ArrayList(u8) = .empty;
        errdefer dsn.deinit(self.allocator);

        const now = time_compat.timestamp();
        const date = try time_compat.formatRfc5322Date(self.allocator, now);
        defer self.allocator.free(date);
        const boundary_arr = makeBoundary();
        const boundary = boundary_arr[0..];

        // Headers
        try dsn.appendSlice(self.allocator, "From: Mail Delivery System <MAILER-DAEMON>\r\n");
        try dsn.print(self.allocator, "Date: {s}\r\n", .{date});
        try dsn.appendSlice(self.allocator, "To: ");
        try self.appendSanitized(&dsn, recipient);
        try dsn.appendSlice(self.allocator, "\r\n");
        try dsn.appendSlice(self.allocator, "Subject: Delivery Status Notification (Failure)\r\n");
        try dsn.appendSlice(self.allocator, "Auto-Submitted: auto-replied\r\n");
        try dsn.appendSlice(self.allocator, "MIME-Version: 1.0\r\n");
        try dsn.print(self.allocator, "Content-Type: multipart/report; report-type=delivery-status; boundary=\"{s}\"\r\n\r\n", .{boundary});

        // Human-readable part
        try dsn.print(self.allocator, "--{s}\r\n", .{boundary});
        try dsn.appendSlice(self.allocator, "Content-Type: text/plain; charset=UTF-8\r\n\r\n");
        try dsn.appendSlice(self.allocator, "This is a delivery status notification.\r\n\r\n");
        try dsn.appendSlice(self.allocator, "Delivery to ");
        try self.appendSanitized(&dsn, recipient);
        try dsn.appendSlice(self.allocator, " failed.\r\n\r\n");
        try dsn.appendSlice(self.allocator, "Error: ");
        try self.appendSanitized(&dsn, error_message);
        try dsn.appendSlice(self.allocator, "\r\n\r\n");

        // Machine-readable DSN part
        try dsn.print(self.allocator, "--{s}\r\n", .{boundary});
        try dsn.appendSlice(self.allocator, "Content-Type: message/delivery-status\r\n\r\n");

        // Per-Message DSN fields
        try dsn.appendSlice(self.allocator, "Reporting-MTA: dns; mail\r\n");
        if (params.envid) |envid| {
            try dsn.appendSlice(self.allocator, "Original-Envelope-Id: ");
            try self.appendSanitized(&dsn, envid);
            try dsn.appendSlice(self.allocator, "\r\n");
        }
        try dsn.appendSlice(self.allocator, "\r\n");

        // Per-Recipient DSN fields
        try dsn.appendSlice(self.allocator, "Final-Recipient: rfc822; ");
        try self.appendSanitized(&dsn, recipient);
        try dsn.appendSlice(self.allocator, "\r\n");
        try dsn.appendSlice(self.allocator, "Action: failed\r\n");
        try dsn.appendSlice(self.allocator, "Status: 5.0.0\r\n");
        try dsn.appendSlice(self.allocator, "Diagnostic-Code: smtp; ");
        try self.appendSanitized(&dsn, error_message);
        try dsn.appendSlice(self.allocator, "\r\n\r\n");

        // Original message
        if (original_message) |msg| {
            try dsn.print(self.allocator, "--{s}\r\n", .{boundary});
            if (params.ret == .headers_only) {
                try dsn.appendSlice(self.allocator, "Content-Type: text/rfc822-headers\r\n\r\n");
                const headers = try self.extractHeaders(msg);
                defer self.allocator.free(headers);
                try dsn.appendSlice(self.allocator, headers);
            } else {
                try dsn.appendSlice(self.allocator, "Content-Type: message/rfc822\r\n\r\n");
                try dsn.appendSlice(self.allocator, msg);
            }
            try dsn.appendSlice(self.allocator, "\r\n");
        }

        try dsn.print(self.allocator, "--{s}--\r\n", .{boundary});

        return try dsn.toOwnedSlice(self.allocator);
    }

    /// Generate DSN delay notification
    pub fn generateDelayDSN(
        self: *DSNHandler,
        params: DSNMailParams,
        recipient: []const u8,
        delay_reason: []const u8,
    ) ![]const u8 {
        var dsn: std.ArrayList(u8) = .empty;
        errdefer dsn.deinit(self.allocator);

        const now = time_compat.timestamp();
        const date = try time_compat.formatRfc5322Date(self.allocator, now);
        defer self.allocator.free(date);
        const boundary_arr = makeBoundary();
        const boundary = boundary_arr[0..];

        try dsn.appendSlice(self.allocator, "From: Mail Delivery System <MAILER-DAEMON>\r\n");
        try dsn.print(self.allocator, "Date: {s}\r\n", .{date});
        try dsn.appendSlice(self.allocator, "To: ");
        try self.appendSanitized(&dsn, recipient);
        try dsn.appendSlice(self.allocator, "\r\n");
        try dsn.appendSlice(self.allocator, "Subject: Delivery Status Notification (Delay)\r\n");
        try dsn.appendSlice(self.allocator, "Auto-Submitted: auto-replied\r\n");
        try dsn.appendSlice(self.allocator, "MIME-Version: 1.0\r\n");
        try dsn.print(self.allocator, "Content-Type: multipart/report; report-type=delivery-status; boundary=\"{s}\"\r\n\r\n", .{boundary});

        try dsn.print(self.allocator, "--{s}\r\n", .{boundary});
        try dsn.appendSlice(self.allocator, "Content-Type: text/plain; charset=UTF-8\r\n\r\n");
        try dsn.appendSlice(self.allocator, "This is a delivery status notification.\r\n\r\n");
        try dsn.appendSlice(self.allocator, "Delivery to ");
        try self.appendSanitized(&dsn, recipient);
        try dsn.appendSlice(self.allocator, " has been delayed.\r\n\r\n");
        try dsn.appendSlice(self.allocator, "Reason: ");
        try self.appendSanitized(&dsn, delay_reason);
        try dsn.appendSlice(self.allocator, "\r\n\r\n");

        try dsn.print(self.allocator, "--{s}\r\n", .{boundary});
        try dsn.appendSlice(self.allocator, "Content-Type: message/delivery-status\r\n\r\n");

        try dsn.appendSlice(self.allocator, "Reporting-MTA: dns; mail\r\n");
        if (params.envid) |envid| {
            try dsn.appendSlice(self.allocator, "Original-Envelope-Id: ");
            try self.appendSanitized(&dsn, envid);
            try dsn.appendSlice(self.allocator, "\r\n");
        }
        try dsn.appendSlice(self.allocator, "\r\n");

        try dsn.appendSlice(self.allocator, "Final-Recipient: rfc822; ");
        try self.appendSanitized(&dsn, recipient);
        try dsn.appendSlice(self.allocator, "\r\n");
        try dsn.appendSlice(self.allocator, "Action: delayed\r\n");
        try dsn.appendSlice(self.allocator, "Status: 4.0.0\r\n");
        try dsn.appendSlice(self.allocator, "Diagnostic-Code: smtp; ");
        try self.appendSanitized(&dsn, delay_reason);
        try dsn.appendSlice(self.allocator, "\r\n\r\n");

        try dsn.print(self.allocator, "--{s}--\r\n", .{boundary});

        return try dsn.toOwnedSlice(self.allocator);
    }

    fn extractHeaders(self: *DSNHandler, message: []const u8) ![]const u8 {
        // Find the end of headers (blank line)
        if (std.mem.indexOf(u8, message, "\r\n\r\n")) |pos| {
            return try self.allocator.dupe(u8, message[0 .. pos + 2]);
        } else if (std.mem.indexOf(u8, message, "\n\n")) |pos| {
            return try self.allocator.dupe(u8, message[0 .. pos + 1]);
        }

        // No body separator found, return entire message
        return try self.allocator.dupe(u8, message);
    }

    pub fn freeParams(self: *DSNHandler, params: *DSNMailParams) void {
        if (params.envid) |envid| {
            self.allocator.free(envid);
        }
    }

    pub fn freeRcptParams(self: *DSNHandler, params: *DSNRcptParams) void {
        if (params.orcpt) |orcpt| {
            self.allocator.free(orcpt);
        }
    }
};

pub const DSNMailParams = struct {
    ret: DSNReturnType,
    envid: ?[]const u8, // Envelope ID for tracking
};

pub const DSNReturnType = enum {
    full_message,
    headers_only,
};

pub const DSNRcptParams = struct {
    notify: DSNNotify,
    orcpt: ?[]const u8, // Original recipient
};

pub const DSNNotify = struct {
    never: bool = false,
    success: bool = false,
    failure: bool = false,
    delay: bool = false,

    pub fn shouldNotify(self: *const DSNNotify, event: DSNEvent) bool {
        if (self.never) return false;

        return switch (event) {
            .success => self.success,
            .failure => self.failure,
            .delay => self.delay,
        };
    }
};

pub const DSNEvent = enum {
    success,
    failure,
    delay,
};

test "parse MAIL FROM DSN params" {
    const testing = std.testing;
    var handler = DSNHandler.init(testing.allocator);

    const params_str = "RET=FULL ENVID=abc123";
    var params = try handler.parseMailParams(params_str);
    defer handler.freeParams(&params);

    try testing.expectEqual(DSNReturnType.full_message, params.ret);
    try testing.expect(params.envid != null);
    try testing.expectEqualStrings("abc123", params.envid.?);
}

test "parse RCPT TO DSN params" {
    const testing = std.testing;
    var handler = DSNHandler.init(testing.allocator);

    const params_str = "NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;original@example.com";
    var params = try handler.parseRcptParams(params_str);
    defer handler.freeRcptParams(&params);

    try testing.expect(params.notify.success);
    try testing.expect(params.notify.failure);
    try testing.expect(!params.notify.delay);
    try testing.expect(params.orcpt != null);
}

test "DSN notify conditions" {
    const testing = std.testing;

    var notify = DSNNotify{
        .success = true,
        .failure = true,
        .delay = false,
    };

    try testing.expect(notify.shouldNotify(.success));
    try testing.expect(notify.shouldNotify(.failure));
    try testing.expect(!notify.shouldNotify(.delay));

    var never_notify = DSNNotify{ .never = true };
    try testing.expect(!never_notify.shouldNotify(.success));
    try testing.expect(!never_notify.shouldNotify(.failure));
}

test "generate success DSN" {
    const testing = std.testing;
    var handler = DSNHandler.init(testing.allocator);

    const params = DSNMailParams{
        .ret = .headers_only,
        .envid = try testing.allocator.dupe(u8, "test-123"),
    };
    defer testing.allocator.free(params.envid.?);

    const dsn = try handler.generateSuccessDSN(params, "recipient@example.com", null);
    defer testing.allocator.free(dsn);

    try testing.expect(std.mem.indexOf(u8, dsn, "Action: delivered") != null);
    try testing.expect(std.mem.indexOf(u8, dsn, "Status: 2.0.0") != null);
    try testing.expect(std.mem.indexOf(u8, dsn, "test-123") != null);
}

test "generate failure DSN" {
    const testing = std.testing;
    var handler = DSNHandler.init(testing.allocator);

    const params = DSNMailParams{
        .ret = .headers_only,
        .envid = null,
    };

    const dsn = try handler.generateFailureDSN(params, "recipient@example.com", "Mailbox full", null);
    defer testing.allocator.free(dsn);

    try testing.expect(std.mem.indexOf(u8, dsn, "Action: failed") != null);
    try testing.expect(std.mem.indexOf(u8, dsn, "Status: 5.0.0") != null);
    try testing.expect(std.mem.indexOf(u8, dsn, "Mailbox full") != null);
}
