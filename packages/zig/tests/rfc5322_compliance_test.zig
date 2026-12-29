//! RFC 5322 (Internet Message Format) checks against the server's own code.
//! https://datatracker.ietf.org/doc/html/rfc5322
//!
//! Where the server is deliberately stricter than the RFC, the test says so.

const std = @import("std");
const testing = std.testing;
const mail = @import("mail");
const repeat = @import("test_util.zig").repeat;

const submission = mail.submission;
const date = mail.message_date;

const Arena = std.heap.ArenaAllocator;

fn expectAddresses(list: []const u8, expected: []const []const u8) !void {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    var found: std.ArrayList([]const u8) = .empty;
    try submission.appendMailboxes(arena.allocator(), list, &found);
    try testing.expectEqual(expected.len, found.items.len);
    for (expected, found.items) |want, got| try testing.expectEqualStrings(want, got);
}

fn expectHeader(raw: []const u8, name: []const u8, expected: []const u8) !void {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqualStrings(expected, try mail.webmail_maildir.mimeHeader(arena.allocator(), raw, name));
}

fn expectAuthor(raw: []const u8, expected: []const u8) !void {
    const found = (try submission.author(testing.allocator, raw)) orelse return error.TestExpectedAuthor;
    defer testing.allocator.free(found);
    try testing.expectEqualStrings(expected, found);
}

// Section 2.1: lines, and the empty line that ends the header section

test "2.1: fields after the empty line belong to the body" {
    const raw = "From: a@example.com\r\n\r\nSubject: body text\r\nMessage-ID: <body@example.com>\r\n";
    try expectHeader(raw, "Subject", "");
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    try testing.expect((try mail.thread_ids.parse(arena.allocator(), raw)).own == null);
    const stripped = try submission.withoutBcc(arena.allocator(), "From: a@example.com\r\n\r\nBcc: body text\r\n");
    try testing.expectEqualStrings("From: a@example.com\r\n\r\nBcc: body text\r\n", stripped);
}

test "2.1: a submitted message needs the empty line, and its body may be empty" {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectError(error.InvalidMime, submission.prepareClientMime(a, "To: b@example.com\r\nSubject: x\r\n", "a@example.com"));
    const prepared = try submission.prepareClientMime(a, "To: b@example.com\r\n\r\n", "a@example.com");
    try testing.expectEqualStrings("From: a@example.com\r\nTo: b@example.com\r\n\r\n", prepared.archive);
}

test "2.1: submitted header lines leave with CRLF endings" {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const prepared = try submission.prepareClientMime(arena.allocator(), "To: b@example.com\nSubject: x\n\nbody", "a@example.com");
    try testing.expectEqualStrings("From: a@example.com\r\nTo: b@example.com\r\nSubject: x\r\n\r\nbody", prepared.archive);
}

// Section 2.2: header fields

test "2.2: field names match in any case and any order" {
    for ([_][]const u8{ "Subject", "subject", "SUBJECT", "sUbJeCt" }) |name| {
        const raw = try std.fmt.allocPrint(testing.allocator, "To: b@example.com\r\n{s}: Hello\r\nFROM: a@example.com\r\n\r\n", .{name});
        defer testing.allocator.free(raw);
        try expectHeader(raw, "Subject", "Hello");
        try expectAuthor(raw, "a@example.com");
    }
}

test "2.2: a submitted field name holds only printable characters" {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    for ([_][]const u8{ "Bad Name: x\r\n\r\n", ": x\r\n\r\n", "no colon\r\n\r\n", "N\xc3\xa4me: x\r\n\r\n", " folded first\r\n\r\n" }) |raw|
        try testing.expectError(error.InvalidMime, submission.prepareClientMime(arena.allocator(), raw, "a@example.com"));
}

test "2.2.3: folded fields are unfolded" {
    const raw = "From: \"Jane Doe\"\r\n <jane@example.com>\r\nSubject: One\r\n two\r\n\tthree\r\n" ++
        "Message-ID:\r\n <own@example.com>\r\nReferences: <first@example.com>\r\n <second@example.com>\r\n\r\n";
    try expectHeader(raw, "Subject", "One two\tthree");
    try expectAuthor(raw, "jane@example.com");
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const ids = try mail.thread_ids.parse(arena.allocator(), raw);
    try testing.expectEqualStrings("<own@example.com>", ids.own.?);
    try testing.expectEqual(@as(usize, 2), ids.parents.len);
}

// Section 3.3: date and time

test "3.3: current dates" {
    const cases = [_]struct { []const u8, i64 }{
        .{ "Fri, 24 Oct 2025 10:00:00 +0000", 1761300000 },
        .{ "24 Oct 2025 10:00:00 +0000", 1761300000 },
        .{ "Fri, 24 Oct 2025 05:00:00 -0500", 1761300000 },
        .{ "Fri, 24 Oct 2025 15:30:00 +0530", 1761300000 },
        .{ "Fri, 24 Oct 2025 10:00 +0000", 1761300000 },
        .{ "Fri, 24 Oct 2025 10:00:00 +0000 (UTC)", 1761300000 },
        .{ "1 Jan 1970 00:00:00 +0000", 0 },
        // Appendix A.5
        .{ "Thu,\r\n      13\r\n        Feb\r\n          1969\r\n      23:32\r\n               -0330 (Newfoundland Time)", -27723480 },
    };
    for (cases) |case| try testing.expectEqual(@as(?i64, case[1]), date.parse(case[0]));
}

test "3.3: a date the server writes is one it can read" {
    for ([_]i64{ 0, 951782400, 1700000000, 4102444799 }) |stamp| {
        const text = try mail.time_compat.formatRfc5322Date(testing.allocator, stamp);
        defer testing.allocator.free(text);
        try testing.expectEqual(@as(?i64, stamp), date.parse(text));
    }
}

test "3.3: a malformed date falls back to the arrival time" {
    try testing.expectEqual(@as(i64, 1700000000), mail.webmail_maildir.messageTimestamp("yesterday", "1700000000000.0.eml"));
    try testing.expectEqual(@as(i64, 1761300000), mail.webmail_maildir.messageTimestamp("24 Oct 2025 10:00 GMT", "1700000000000.0.eml"));
}

// Section 3.4: addresses

test "3.4: one mailbox" {
    try expectAddresses("user@example.com", &.{"user@example.com"});
    try expectAddresses("user.name+tag@example.com", &.{"user.name+tag@example.com"});
    try expectAddresses("<user@example.com>", &.{"user@example.com"});
    try expectAddresses("John Doe <john@example.com>", &.{"john@example.com"});
    try expectAddresses("\"Doe, John: \\\"JD\\\"\" <john@example.com>", &.{"john@example.com"});
}

test "3.4: mailbox lists" {
    try expectAddresses("a@example.com, B <b@example.com>,\"C, D\" <c@example.com>", &.{ "a@example.com", "b@example.com", "c@example.com" });
    try expectAddresses("  ", &.{});
}

test "3.4: groups" {
    try expectAddresses("undisclosed-recipients:;", &.{});
    try expectAddresses("Undisclosed recipients: ;", &.{});
    try expectAddresses("Team: a@example.com, \"B; C\" <b@example.com>;", &.{ "a@example.com", "b@example.com" });
    try expectAddresses("x@example.com, Team: a@example.com;, y@example.com", &.{ "x@example.com", "a@example.com", "y@example.com" });
}

test "3.4: malformed lists are refused" {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    for ([_][]const u8{
        "user",
        "@example.com",
        "user@",
        "a@b@example.com",
        "a@example.com,",
        "a@example.com,,b@example.com",
        "a@example.com;",
        "Team: a@example.com",
        "Team: a@example.com,;",
        "Team: Inner: a@example.com;;",
        ": a@example.com;",
        "<a@example.com",
        "\"open <a@example.com>",
    }) |list| {
        var found: std.ArrayList([]const u8) = .empty;
        try testing.expectError(error.InvalidAddress, submission.appendMailboxes(arena.allocator(), list, &found));
    }
}

test "3.4: a message may go only to blind copies" {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const raw = "To: undisclosed-recipients:;\r\nBcc: b@example.com\r\n\r\nbody";
    const prepared = try submission.prepareClientMime(arena.allocator(), raw, "a@example.com");
    try testing.expectEqual(@as(usize, 1), prepared.recipients.len);
    try testing.expectEqualStrings("b@example.com", prepared.recipients[0]);
}

// Stricter than sections 3.2.2 and 3.4.1: accounts here never have a quoted
// local part or a comment, and allowing them makes the address ambiguous.
test "3.4.1: quoted local parts and comments are refused in submitted addresses" {
    for ([_][]const u8{ "\"john doe\"@example.com", "\"a@b\"@example.com", "user(comment)@example.com" }) |address|
        try testing.expect(!submission.validMailbox(address));
}

// Section 3.6: field definitions

// Stricter than section 3.6.2, which allows several authors with a Sender
// field: an authenticated account sends only as itself.
test "3.6.2: a submission has exactly one author" {
    for ([_][]const u8{
        "From: a@example.com, b@example.com\r\n\r\n",
        "From: a@example.com\r\nFrom: b@example.com\r\n\r\n",
    }) |raw| try testing.expectError(error.InvalidFrom, submission.author(testing.allocator, raw));
    try testing.expectEqual(@as(?[]u8, null), try submission.author(testing.allocator, "To: b@example.com\r\n\r\n"));
}

test "3.6.2: the author is replaced by the account and other fields stay" {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const raw = "From: other@example.com\r\nSender: other@example.com\r\nReply-To: replies@example.com\r\nTo: b@example.com\r\n\r\n";
    const prepared = try submission.prepareClientMime(arena.allocator(), raw, "a@example.com");
    try testing.expectEqualStrings("From: a@example.com\r\nReply-To: replies@example.com\r\nTo: b@example.com\r\n\r\n", prepared.archive);
}

test "3.6.3: To, Cc and Bcc are all recipients, and Bcc is not sent" {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const raw = "To: b@example.com\r\nCc: c@example.com\r\nBcc: d@example.com,\r\n e@example.com\r\n\r\nbody";
    const prepared = try submission.prepareClientMime(a, raw, "a@example.com");
    try testing.expectEqual(@as(usize, 4), prepared.recipients.len);
    try testing.expect(prepared.has_bcc);
    try testing.expectEqualStrings("From: a@example.com\r\nTo: b@example.com\r\nCc: c@example.com\r\n\r\nbody", try submission.withoutBcc(a, prepared.archive));
}

test "3.6.4: identification fields" {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const raw = "Message-ID: <own@example.com>\r\nIn-Reply-To: <parent@example.com>\r\n" ++
        "References: <root@example.com> <parent@example.com>\r\n\r\n";
    const ids = try mail.thread_ids.parse(arena.allocator(), raw);
    try testing.expectEqualStrings("<own@example.com>", ids.own.?);
    try testing.expectEqualStrings("<parent@example.com>", ids.reply_parent.?);
    try testing.expectEqual(@as(usize, 3), ids.parents.len);
    const malformed = try mail.thread_ids.parse(arena.allocator(), "Message-ID: own@example.com\r\n\r\n");
    try testing.expect(malformed.own == null);
}

test "3.6.5: an encoded subject is decoded (RFC 2047)" {
    try expectHeader("Subject: =?UTF-8?B?VGVzdCBTdWJqZWN0?=\r\n\r\n", "Subject", "Test Subject");
    try expectHeader("Subject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?=\r\n\r\n", "Subject", "Gr\xc3\xbc\xc3\x9fe");
}

// Sections 2.1.1, 2.3 and 3.6: messages the server writes itself

fn expectWellFormed(raw: []const u8) !void {
    const end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.TestExpectedBlankLine;
    var lines = std.mem.splitSequence(u8, raw, "\r\n");
    while (lines.next()) |line| {
        try testing.expect(line.len <= 998);
        try testing.expect(std.mem.indexOfAny(u8, line, "\r\n") == null);
    }
    for ([_][]const u8{ "From", "To", "Date", "Message-ID", "Subject" }) |name| {
        var count: usize = 0;
        var fields = std.mem.splitSequence(u8, raw[0..end], "\r\n");
        while (fields.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            if (std.ascii.eqlIgnoreCase(line[0..colon], name)) count += 1;
        }
        try testing.expectEqual(@as(usize, 1), count);
    }
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expect(date.parse(try mail.webmail_maildir.mimeHeader(a, raw, "Date")) != null);
    try testing.expect((try mail.thread_ids.parse(a, raw)).own != null);
}

test "3.6: a forwarded message is well formed" {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const long = repeat("word ", 48);
    try expectWellFormed(try mail.forwarding.wrap(arena.allocator(), "no-reply@example.com", "b@example.net", long, "Subject: x\r\n\r\nbody"));
}

test "3.6: an automatic reply is well formed" {
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const subject = repeat("Gr\xc3\xbc\xc3\x9fe ", 40);
    const raw = try mail.vacation.render(a, "a@example.com", "b@example.net", subject, "I am away.\nBack soon.", "<parent@example.net>", 1761300000);
    try expectWellFormed(raw);
    try expectHeader(raw, "Date", "Fri, 24 Oct 2025 10:00:00 +0000");
    try testing.expectEqualStrings("<parent@example.net>", (try mail.thread_ids.parse(a, raw)).reply_parent.?);
}

// Section 4: obsolete syntax that a receiver must still accept

test "4.2: white space before the colon" {
    const raw = "From : a@example.com\r\nSubject : Hello\r\nMessage-ID : <own@example.com>\r\nBcc : c@example.com\r\n\r\n";
    try expectAuthor(raw, "a@example.com");
    try expectHeader(raw, "Subject", "Hello");
    var arena: Arena = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("<own@example.com>", (try mail.thread_ids.parse(a, raw)).own.?);
    try testing.expect(mail.thread_ids.containsOwnId(raw, "<own@example.com>"));
    try testing.expect(std.mem.indexOf(u8, try submission.withoutBcc(a, raw), "c@example.com") == null);
}

test "4.3: obsolete years and zones" {
    const cases = [_]struct { []const u8, i64 }{
        .{ "Fri, 24 Oct 25 10:00:00 +0000", 1761300000 },
        .{ "Fri, 24 Oct 125 10:00:00 +0000", 1761300000 },
        .{ "21 Nov 97 09:55:06 -0600", 880127706 },
        .{ "Fri, 24 Oct 2025 10:00:00 GMT", 1761300000 },
        .{ "Fri, 24 Oct 2025 10:00:00 UT", 1761300000 },
        .{ "Fri, 24 Oct 2025 06:00:00 EDT", 1761300000 },
        .{ "Fri, 24 Oct 2025 05:00:00 EST", 1761300000 },
        .{ "Fri, 24 Oct 2025 03:00:00 PDT", 1761300000 },
        .{ "Fri, 24 Oct 2025 02:00:00 PST", 1761300000 },
        .{ "Fri, 24 Oct 2025 10:00:00 A", 1761300000 },
        .{ "Fri (day), 24 Oct 2025 10 (hour) :00 (minute (nested)) :00 +0000", 1761300000 },
    };
    for (cases) |case| try testing.expectEqual(@as(?i64, case[1]), date.parse(case[0]));
}
