//! Extract one unambiguous author for authenticated SMTP submission.
//! Inbound messages and forwarding keep their existing author semantics.
const std = @import("std");
const address_header = @import("address_header.zig");

pub fn validMailbox(value: []const u8) bool {
    const at = std.mem.indexOfScalar(u8, value, '@') orelse return false;
    if (at == 0 or at + 1 == value.len) return false;
    for (value, 0..) |byte, index| {
        if (byte <= 32 or byte == 127 or std.mem.indexOfScalar(u8, "<>\"\\,():;", byte) != null) return false;
        if (byte == '@' and index != at) return false;
    }
    return true;
}

pub fn mailbox(value: []const u8) ![]const u8 {
    const trimmed = std.mem.trim(u8, value, " \t\r");
    if (std.mem.indexOfScalar(u8, trimmed, '<')) |open| {
        const close = std.mem.indexOfScalarPos(u8, trimmed, open + 1, '>') orelse return error.InvalidFrom;
        if (std.mem.trim(u8, trimmed[close + 1 ..], " \t").len != 0) return error.InvalidFrom;
        const display = std.mem.trim(u8, trimmed[0..open], " \t");
        // Quotes in a display name do not delimit additional mailboxes.
        var quoted = false;
        var escaped = false;
        for (display) |byte| {
            if (escaped) {
                escaped = false;
                continue;
            }
            if (quoted and byte == '\\') {
                escaped = true;
                continue;
            }
            if (byte == '"') {
                quoted = !quoted;
                continue;
            }
            if (!quoted and std.mem.indexOfScalar(u8, ",:;<>@()", byte) != null) return error.InvalidFrom;
        }
        if (quoted or escaped) return error.InvalidFrom;
        const address = std.mem.trim(u8, trimmed[open + 1 .. close], " \t");
        if (!validMailbox(address)) return error.InvalidFrom;
        return address;
    }
    if (!validMailbox(trimmed)) return error.InvalidFrom;
    return trimmed;
}

/// Caller owns a returned author. Null means there was no From header.
pub fn author(allocator: std.mem.Allocator, message: []const u8) !?[]u8 {
    var value: std.ArrayList(u8) = .empty;
    defer value.deinit(allocator);
    var found = false;
    var collecting = false;
    var lines = std.mem.splitScalar(u8, message, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len == 0) break;
        if (line[0] == ' ' or line[0] == '\t') {
            if (collecting) {
                try value.append(allocator, ' ');
                try value.appendSlice(allocator, std.mem.trim(u8, line, " \t"));
            }
            continue;
        }
        collecting = false;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidFrom;
        if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " \t"), "from")) continue;
        if (found) return error.InvalidFrom;
        found = true;
        collecting = true;
        try value.appendSlice(allocator, line[colon + 1 ..]);
    }
    if (!found) return null;
    return try allocator.dupe(u8, try mailbox(value.items));
}

/// Whether an address header names more than one mailbox. Readers show the
/// first one, or all; a check of any single one would vouch for the others.
pub fn listsSeveralMailboxes(value: []const u8) bool {
    var mailboxes: usize = 0;
    var has_address = false;
    var quoted = false;
    var comment: usize = 0;
    var i: usize = 0;
    while (i < value.len) : (i += 1) switch (value[i]) {
        '\\' => i += 1,
        '"' => quoted = !quoted and comment == 0,
        '(' => if (!quoted) {
            comment += 1;
        },
        ')' => if (!quoted) {
            comment -|= 1;
        },
        '@' => if (!quoted and comment == 0) {
            has_address = true;
        },
        ',', ';' => if (!quoted and comment == 0) {
            if (has_address) mailboxes += 1;
            has_address = false;
        },
        else => {},
    };
    return mailboxes + @intFromBool(has_address) > 1;
}

test "a From header with several mailboxes is recognized" {
    const t = std.testing;
    for ([_][]const u8{ "ceo@bank.test, x@evil.test", "\"A, B\" <a@x.test>, b@y.test", "team: a@x.test, b@y.test;" }) |value|
        try t.expect(listsSeveralMailboxes(value));
    for ([_][]const u8{ "a@x.test", "Doe, Jane <jane@x.test>", "\"a@x.test, b@y.test\" <c@z.test>", "a@x.test (b@y.test, c)", "me@x.test <me@x.test>", "" }) |value|
        try t.expect(!listsSeveralMailboxes(value));
}

/// Whether the header block has a CR that does not end a line.
///
/// Readers disagree about such a byte: `author` and most parsers see one long
/// line, others start a new header after it. A sender could show this server
/// one From and the recipient another, so no message may carry one.
pub fn headerHasBareCr(message: []const u8) bool {
    var lines = std.mem.splitScalar(u8, message, '\n');
    while (lines.next()) |raw| {
        const line = if (std.mem.endsWith(u8, raw, "\r")) raw[0 .. raw.len - 1] else raw;
        if (line.len == 0) return false;
        if (std.mem.indexOfScalar(u8, line, '\r') != null) return true;
    }
    return false;
}

pub const ClientMime = struct {
    archive: []const u8,
    recipients: [][]const u8,
    has_bcc: bool = false,
};

/// Read the envelope from the top-level To/Cc/Bcc fields and bind From to
/// the authenticated account. Keep the MIME body, attachments and private
/// Bcc header intact for the requested Sent copy. Outputs use the caller arena.
pub fn prepareClientMime(a: std.mem.Allocator, raw: []const u8, sender: []const u8) !ClientMime {
    if (!validMailbox(sender)) return error.InvalidFrom;
    var archive: std.ArrayList(u8) = .empty;
    var address_value: std.ArrayList(u8) = .empty;
    var recipients: std.ArrayList([]const u8) = .empty;
    try archive.print(a, "From: {s}\r\n", .{sender});

    var collecting = false;
    var has_bcc = false;
    var keep = false;
    var at_start = true;
    var pos: usize = 0;
    while (std.mem.indexOfScalarPos(u8, raw, pos, '\n')) |newline| {
        const line = std.mem.trimEnd(u8, raw[pos..newline], "\r");
        pos = newline + 1;
        for (line) |byte| {
            if ((byte < 32 and byte != '\t') or byte == 127) return error.InvalidMime;
        }
        if (line.len == 0) {
            if (collecting) try appendMailboxes(a, address_value.items, &recipients);
            try archive.appendSlice(a, "\r\n");
            try archive.appendSlice(a, raw[pos..]);
            return .{ .archive = try archive.toOwnedSlice(a), .recipients = try recipients.toOwnedSlice(a), .has_bcc = has_bcc };
        }
        const continuation = line[0] == ' ' or line[0] == '\t';
        if (continuation) {
            if (at_start) return error.InvalidMime;
            if (collecting) {
                try address_value.append(a, ' ');
                try address_value.appendSlice(a, std.mem.trim(u8, line, " \t"));
            }
        } else {
            at_start = false;
            if (collecting) try appendMailboxes(a, address_value.items, &recipients);
            address_value.clearRetainingCapacity();
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidMime;
            const name = line[0..colon];
            if (name.len == 0) return error.InvalidMime;
            for (name) |byte| {
                if (byte < 33 or byte > 126) return error.InvalidMime;
            }
            collecting = std.ascii.eqlIgnoreCase(name, "To") or std.ascii.eqlIgnoreCase(name, "Cc") or std.ascii.eqlIgnoreCase(name, "Bcc");
            has_bcc = has_bcc or std.ascii.eqlIgnoreCase(name, "Bcc");
            if (collecting) try address_value.appendSlice(a, line[colon + 1 ..]);
            keep = !std.ascii.eqlIgnoreCase(name, "From") and !std.ascii.eqlIgnoreCase(name, "Sender") and
                !std.ascii.eqlIgnoreCase(name, "Return-Path") and !std.ascii.startsWithIgnoreCase(name, "Resent-");
        }
        if (keep) {
            try archive.appendSlice(a, line);
            try archive.appendSlice(a, "\r\n");
        }
    }
    return error.InvalidMime;
}

/// Add each address of an address list, including the members of groups such
/// as "Team: a@example.com, b@example.com;" or "undisclosed-recipients:;".
pub fn appendMailboxes(a: std.mem.Allocator, list: []const u8, out: *std.ArrayList([]const u8)) !void {
    if (std.mem.trim(u8, list, " \t").len == 0) return;
    var parts: address_header.Iterator = .{ .value = list };
    var in_group = false;
    var may_be_empty = false;
    while (parts.next()) |part| {
        const text = std.mem.trim(u8, part.text, " \t");
        if (part.separator == ':') {
            if (in_group or text.len == 0) return error.InvalidAddress;
            in_group = true;
            may_be_empty = true;
            continue;
        }
        if (part.separator == ';' and !in_group) return error.InvalidAddress;
        if (text.len > 0) {
            const address = mailbox(text) catch return error.InvalidAddress;
            try out.append(a, try a.dupe(u8, address));
            may_be_empty = false;
        } else if (!may_be_empty) return error.InvalidAddress;
        // An empty group has no members, and nothing need follow a group.
        if (part.separator == ';') {
            in_group = false;
            may_be_empty = true;
        }
    }
    if (in_group) return error.InvalidAddress;
}

/// Bcc lives only in the stored copy. Remove the field and any folded lines
/// from a draft before submitting its MIME to recipients.
pub fn withoutBcc(a: std.mem.Allocator, raw: []const u8) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(a);
    var dropping = false;
    var pos: usize = 0;
    while (pos < raw.len) {
        const end = if (std.mem.indexOfScalarPos(u8, raw, pos, '\n')) |newline| newline + 1 else raw.len;
        const line = raw[pos..end];
        if (std.mem.trimEnd(u8, line, "\r\n").len == 0) {
            // Reached header/body boundary (handles CRLF/LF and mixed EOLs);
            // copy the blank line and entire body untouched.
            try buf.appendSlice(a, raw[pos..]);
            return buf.toOwnedSlice(a);
        }
        const continuation = line[0] == ' ' or line[0] == '\t';
        if (!continuation) {
            // Strip both "Bcc:" and RFC 5322 obs-field "Bcc :" with whitespace before ':'
            dropping = if (std.mem.indexOfScalar(u8, line, ':')) |colon|
                std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, line[0..colon], " \t"), "Bcc")
            else
                false;
        }
        if (!dropping) try buf.appendSlice(a, line);
        pos = end;
    }
    return buf.toOwnedSlice(a);
}

test "security: submission From has one unambiguous author" {
    const a = std.testing.allocator;
    for ([_][]const u8{ "From: user@example.com\r\n\r\nbody", "From: \"Doe, Jane\" <user@example.com>\n\nbody", "From:\r\n user@example.com\r\n\r\n" }) |message| {
        const address = (try author(a, message)).?;
        defer a.free(address);
        try std.testing.expectEqualStrings("user@example.com", address);
    }
    for ([_][]const u8{ "From: a@example.com\nFrom: b@example.com\n\n", "From: a@example.com, b@example.com\n\n", "From: victim@example.com, Alice <user@example.com>\n\n", "From: a@example.com\rBcc: b@example.com\n\n" }) |bad|
        try std.testing.expectError(error.InvalidFrom, author(a, bad));
}

test "security: a CR inside a header line is not a line ending" {
    const t = std.testing;
    try t.expect(headerHasBareCr("X-Note: a\rFrom: ceo@test.local\r\rforged\r\nFrom: me@test.local\r\n\r\nbody"));
    try t.expect(headerHasBareCr("X-Note: a\rFrom: ceo@test.local\nFrom: me@test.local\n\nbody"));
    try t.expect(headerHasBareCr("Subject: a\n\r\r\nFrom: ceo@test.local\n\nbody"));
    try t.expect(headerHasBareCr("Subject: no body\rFrom: ceo@test.local"));
    try t.expect(!headerHasBareCr("From: me@test.local\r\nSubject: ok\r\n\r\nbody with\ra bare CR"));
    try t.expect(!headerHasBareCr("From: me@test.local\n\nbody\r"));
    try t.expect(!headerHasBareCr("\nbody\rtext"));
    try t.expect(!headerHasBareCr(""));
}

test "withoutBcc preserves body when LF headers precede CRLF blank line in body" {
    const a = std.testing.allocator;
    const raw = "From: u@example.com\nBcc: secret@example.com\n\nBcc: not-a-header\r\n\r\nrest";
    const stripped = try withoutBcc(a, raw);
    defer a.free(stripped);
    try std.testing.expectEqualStrings("From: u@example.com\n\nBcc: not-a-header\r\n\r\nrest", stripped);

    const mixed = "From: u@example.com\r\nBcc: secret@example.com\r\n\nBcc: keep-in-body\r\n";
    const stripped_mixed = try withoutBcc(a, mixed);
    defer a.free(stripped_mixed);
    try std.testing.expectEqualStrings("From: u@example.com\r\n\nBcc: keep-in-body\r\n", stripped_mixed);
}
