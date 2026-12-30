const std = @import("std");
const testing = std.testing;
const protocol = @import("protocol.zig");

test "commands are recognised by their whole first word, in any case" {
    const cases = [_]struct { []const u8, protocol.SMTPCommand }{
        .{ "HELO example.com", .HELO },
        .{ "EHLO example.com", .EHLO },
        .{ "MAIL FROM:<sender@example.com>", .MAIL },
        .{ "rcpt to:<recipient@example.com>", .RCPT },
        .{ "Data", .DATA },
        .{ "BDAT 1000 LAST", .BDAT },
        .{ "RSET", .RSET },
        .{ "noop", .NOOP },
        .{ "qUiT", .QUIT },
        .{ "AUTH PLAIN dGVzdA==", .AUTH },
        .{ "STARTTLS", .STARTTLS },
        .{ "VRFY someone", .VRFY },
        .{ "HELP", .HELP },
        .{ "INVALID", .UNKNOWN },
        .{ "DATAX", .UNKNOWN },
        .{ "QUITE now", .UNKNOWN },
        .{ "HI", .UNKNOWN },
        .{ "", .UNKNOWN },
    };
    for (cases) |case| try testing.expectEqual(case[1], protocol.Session.parseCommandStatic(case[0]));
}

test "security: a value written into a header cannot end the line" {
    var buf: [256]u8 = undefined;
    const cases = [_][2][]const u8{
        .{ "Hello\rWorld", "HelloWorld" },
        .{ "Hello\nWorld", "HelloWorld" },
        .{ "mail.example\r\nBcc: other@example.com", "mail.exampleBcc: other@example.com" },
        .{ "Normal text", "Normal text" },
        .{ "\r\n\r\n", "" },
        .{ "", "" },
    };
    for (cases) |case| try testing.expectEqualStrings(case[1], protocol.Session.sanitizeForHeader(case[0], &buf));
}

test "a relay's signature speaks for its own domain and what is beneath it" {
    try testing.expect(protocol.relayDomainAligned("votescape.org", "votescape.org"));
    try testing.expect(protocol.relayDomainAligned("Votescape.ORG", "votescape.org"));
    try testing.expect(protocol.relayDomainAligned("mail.votescape.org", "votescape.org"));
    // Not a parent, a look-alike ending, another domain, or nothing.
    try testing.expect(!protocol.relayDomainAligned("votescape.org", "mail.votescape.org"));
    try testing.expect(!protocol.relayDomainAligned("notvotescape.org", "votescape.org"));
    try testing.expect(!protocol.relayDomainAligned("stacksjs.com", "votescape.org"));
    try testing.expect(!protocol.relayDomainAligned("votescape.org", ""));
    try testing.expect(!protocol.relayDomainAligned("", "votescape.org"));
}
