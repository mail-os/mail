const std = @import("std");
const time_compat = @import("time_compat.zig");
const io_compat = @import("io_compat.zig");
const fs_compat = @import("fs_compat.zig");
const socket = @import("socket_compat.zig");
const config = @import("config.zig");
const auth = @import("../auth/auth.zig");
const logger = @import("logger.zig");
const security = @import("../auth/security.zig");
const greylist_mod = @import("../antispam/greylist.zig");
const spf_mod = @import("../antispam/spf.zig");
const dkim_mod = @import("../antispam/dkim.zig");
const dmarc_mod = @import("../antispam/dmarc.zig");
const arc_mod = @import("../antispam/arc.zig");
const dnsbl_mod = @import("../antispam/dnsbl.zig");
const spam_filter = @import("../antispam/spam_filter.zig");
const clamav = @import("../antispam/clamav.zig");
const tls_mod = @import("tls.zig");
const chunking = @import("../protocol/chunking.zig");
const tls = @import("tls");
const aliases = @import("../delivery/aliases.zig");
const routing = @import("../delivery/local_routing.zig");
const database = @import("../storage/database.zig");
const client_passwords = @import("../storage/client_passwords.zig");
const maildir_path = @import("maildir_path.zig");
const submission_headers = @import("../message/submission.zig");
const smtp_sent = @import("../message/smtp_sent.zig");
const sent_replies = @import("../delivery/smtp_sent_replies.zig");

fn shouldRunInboundPipeline(authenticated: bool, antispam_check: bool, spam_filter_enabled: bool) bool {
    return !authenticated and (antispam_check or spam_filter_enabled);
}

/// Sanitize a string for safe logging — strip control characters that could
/// inject fake log entries (newlines, carriage returns, null bytes).
fn sanitizeForLog(input: []const u8) [256]u8 {
    var buf: [256]u8 = undefined;
    const limit = @min(input.len, 255);
    var i: usize = 0;
    for (input[0..limit]) |c| {
        if (c == '\n' or c == '\r' or c == 0) {
            buf[i] = '?';
        } else {
            buf[i] = c;
        }
        i += 1;
    }
    buf[i] = 0; // null-terminate just for safety
    return buf;
}

fn sanitizedSlice(buf: *const [256]u8, len: usize) []const u8 {
    return buf[0..@min(len, 255)];
}

/// The stored verdict comes from this server. Drop any supplied verdict fields
/// and their continuation lines while leaving the MIME body untouched.
fn removeScanHeaders(message: *std.ArrayList(u8)) void {
    removeUntrustedInboundHeaders(message, null);
}

/// Strip untrusted inbound spam/virus verdict headers and any pre-existing
/// `Authentication-Results` header naming this server's authserv-id (RFC 8601 §5)
/// so remote senders cannot forge clean verdicts or poison downstream parsers.
fn removeUntrustedInboundHeaders(message: *std.ArrayList(u8), our_hostname: ?[]const u8) void {
    const bytes = message.items;
    var read: usize = 0;
    var kept: usize = 0;
    var dropping = false;
    while (read < bytes.len) {
        const end = if (std.mem.indexOfScalarPos(u8, bytes, read, '\n')) |newline| newline + 1 else bytes.len;
        const line = bytes[read..end];
        const field = std.mem.trimEnd(u8, line, "\r\n");
        if (field.len == 0) break;
        if (field[0] != ' ' and field[0] != '\t') {
            dropping = if (std.mem.indexOfScalar(u8, field, ':')) |colon| blk: {
                const name = std.mem.trimEnd(u8, field[0..colon], " \t");
                if (std.ascii.eqlIgnoreCase(name, "X-Virus-Scanned")) break :blk true;
                if (our_hostname != null) {
                    if (std.ascii.eqlIgnoreCase(name, "X-Spam-Flag") or
                        std.ascii.eqlIgnoreCase(name, "X-Spam-Score") or
                        std.ascii.eqlIgnoreCase(name, "X-Spam-Status")) break :blk true;
                    if (std.ascii.eqlIgnoreCase(name, "Authentication-Results")) {
                        // The server name may be folded onto the next line.
                        const val = std.mem.trimStart(u8, bytes[read + colon + 1 ..], " \t\r\n");
                        if (std.ascii.startsWithIgnoreCase(val, our_hostname.?)) {
                            const after = val[our_hostname.?.len..];
                            if (after.len == 0 or after[0] == ';' or after[0] == ' ' or after[0] == '\t' or after[0] == '\r' or after[0] == '\n' or after[0] == '(') {
                                break :blk true;
                            }
                        }
                    }
                }
                break :blk false;
            } else false;
        }
        if (!dropping) {
            if (kept != read) std.mem.copyForwards(u8, bytes[kept .. kept + line.len], line);
            kept += line.len;
        }
        read = end;
    }
    if (kept != read) {
        const rest = bytes[read..];
        std.mem.copyForwards(u8, bytes[kept .. kept + rest.len], rest);
        message.shrinkRetainingCapacity(kept + rest.len);
    }
}

/// The base64 of a SASL response, with "=" (RFC 4954 §4: a response of
/// zero length) mapped to the empty string.
pub fn saslPayload(response: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, response, " \t\r\n");
    return if (std.mem.eql(u8, trimmed, "=")) "" else trimmed;
}

/// Decode one base64 SASL field (an AUTH LOGIN username or password) into
/// `buf`. Null when it is not base64 or does not fit.
pub fn decodeSaslField(buf: []u8, b64: []const u8) ?[]const u8 {
    const decoder = std.base64.standard.Decoder;
    const len = decoder.calcSizeForSlice(b64) catch return null;
    if (len > buf.len) return null;
    decoder.decode(buf[0..len], b64) catch return null;
    return buf[0..len];
}

/// Domain part of an address like `<user@example.com>` or `user@example.com`.
fn domainOf(addr: []const u8) []const u8 {
    const at = std.mem.lastIndexOfScalar(u8, addr, '@') orelse return "";
    var d = addr[at + 1 ..];
    while (d.len > 0 and (d[d.len - 1] == '>' or d[d.len - 1] == ' ' or d[d.len - 1] == '\t' or d[d.len - 1] == '\r')) {
        d = d[0 .. d.len - 1];
    }
    return d;
}

/// Whether the text after `MAIL FROM:` is the null reverse-path `<>`,
/// optionally followed by ESMTP parameters (`<> SIZE=1234`).
fn isNullReversePath(addr_part: []const u8) bool {
    const trimmed = std.mem.trimStart(u8, addr_part, " \t");
    return std.mem.startsWith(u8, trimmed, "<>");
}

/// Whether a recipient on a local domain reaches a mailbox. This is the
/// resolution `saveMessage` performs, asked before the message is accepted:
///
///   - the full address is a user (a per-domain mailbox, `hi@example.com`),
///   - the local part is `postmaster`, which RFC 5321 4.5.1 requires every
///     domain to accept,
///   - the local part is an alias (`abuse`, `tlsrpt`, ... in the aliases file),
///   - or the local part is itself a user (the legacy single-namespace path).
///
/// Anything else used to be accepted and written to a maildir no account can
/// open. `users` is anything with `userExists(name) !bool`; a lookup error
/// counts as known, so a database fault never turns into a hard bounce.
fn localRecipientKnown(users: anytype, rcpt: []const u8, hasAlias: *const fn ([]const u8) bool) bool {
    if (users.userExists(rcpt) catch return true) return true;

    const local = if (std.mem.indexOfScalar(u8, rcpt, '@')) |at| rcpt[0..at] else rcpt;
    if (local.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(local, "postmaster")) return true;
    if (hasAlias(local)) return true;

    return users.userExists(local) catch true;
}

/// Extract the domain from the first unfolded `From:` header, ignoring
/// RFC 5322 comments and quoted display names.
fn extractFromDomain(headers: []const u8, out_buf: []u8) ?[]const u8 {
    return spam_filter.domainOfHeaderValue(fromHeaderValue(headers, out_buf) orelse return null);
}

/// The unfolded value of the first From header, cut to fit `out_buf`.
fn fromHeaderValue(headers: []const u8, out_buf: []u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, headers, '\n');
    var found = false;
    var len: usize = 0;
    while (it.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        if (!found) {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            if (std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, line[0..colon], " \t"), "From")) {
                const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
                const n = @min(value.len, out_buf.len);
                @memcpy(out_buf[0..n], value[0..n]);
                len = n;
                found = true;
            }
            continue;
        }
        if (line.len == 0 or (line[0] != ' ' and line[0] != '\t')) break;
        const cont = std.mem.trim(u8, line, " \t");
        if (cont.len == 0 or len >= out_buf.len) continue;
        if (len > 0) {
            out_buf[len] = ' ';
            len += 1;
        }
        const n = @min(cont.len, out_buf.len - len);
        @memcpy(out_buf[len .. len + n], cont[0..n]);
        len += n;
    }
    return if (found) out_buf[0..len] else null;
}

fn mapDmarcPolicy(p: dmarc_mod.DMARCPolicy) spam_filter.DmarcPolicy {
    return switch (p) {
        .none => .none,
        .quarantine => .quarantine,
        .reject => .reject,
    };
}

fn isValidEnvelopeAddress(addr: []const u8, allow_postmaster: bool) bool {
    if (addr.len == 0 or addr.len > 320) return false;
    for (addr) |c| {
        if (c <= 0x20 or c >= 0x7F) return false;
        switch (c) {
            '<', '>', '"', ',', ';', '\\' => return false,
            else => {},
        }
    }
    if (allow_postmaster and std.ascii.eqlIgnoreCase(addr, "postmaster")) return true;
    const at = std.mem.indexOfScalar(u8, addr, '@') orelse return false;
    if (at == 0 or at + 1 >= addr.len) return false;
    if (std.mem.indexOfScalarPos(u8, addr, at + 1, '@') != null) return false;
    const domain = addr[at + 1 ..];
    if (domain[0] == '.' or domain[domain.len - 1] == '.') return false;
    if (std.mem.indexOf(u8, domain, "..") != null) return false;
    return true;
}

fn firstLocalRecipientDomain(rcpts: []const []const u8, cfg: *const config.Config) ?[]const u8 {
    for (rcpts) |rcpt| {
        if (std.mem.lastIndexOfScalar(u8, rcpt, '@')) |at| {
            const dom = rcpt[at + 1 ..];
            if (dom.len > 0 and cfg.isLocalDomain(dom)) return dom;
        }
    }
    return null;
}

fn mapSpf(r: spf_mod.SPFResult) spam_filter.Verdict {
    return switch (r) {
        .none => .none,
        .neutral => .neutral,
        .pass => .pass,
        .fail => .fail,
        .softfail => .softfail,
        .temperror => .temperror,
        .permerror => .permerror,
    };
}

fn mapDkim(r: dkim_mod.DKIMResult) spam_filter.Verdict {
    return switch (r) {
        .pass => .pass,
        .fail => .fail,
        .neutral => .neutral,
        .temperror => .temperror,
        .permerror => .permerror,
    };
}

fn mapDmarc(r: dmarc_mod.DMARCResult) spam_filter.Verdict {
    return switch (r) {
        .pass => .pass,
        .fail => .fail,
        .none => .none,
        .temperror => .temperror,
        .permerror => .permerror,
    };
}

/// A HELO/EHLO argument that is empty, has no dot, is a bracketed IP literal, or
/// is a bare dotted IP is not a real FQDN — a common signature of spam bots.
fn heloNotFqdn(helo: []const u8) bool {
    if (helo.len == 0) return true;
    if (std.mem.indexOfScalar(u8, helo, '[') != null) return true; // [1.2.3.4]
    if (std.mem.indexOfScalar(u8, helo, '.') == null) return true; // single label
    for (helo) |c| {
        if (!std.ascii.isDigit(c) and c != '.') return false;
    }
    return true; // digits and dots only -> a bare IPv4, not a hostname
}

const ReverseDnsCheck = struct {
    no_ptr: bool = false,
    ptr_not_confirmed: bool = false,
};

/// Best-effort FCrDNS (PTR + forward-confirm) check. Fails OPEN on resolver
/// errors so transient DNS hiccups never penalize legitimate mail. Compares
/// against the canonical numeric IP from getnameinfo(NI_NUMERICHOST) so IPv6
/// and IPv4-mapped IPv6 forms are handled accurately.
fn checkReverseDns(allocator: std.mem.Allocator, ip: []const u8) ReverseDnsCheck {
    const ip_z = allocator.dupeSentinel(u8, ip, 0) catch return .{};
    defer allocator.free(ip_z);

    var res: ?*std.c.addrinfo = null;
    const hints = std.mem.zeroInit(std.c.addrinfo, .{
        .flags = std.c.AI{ .NUMERICHOST = true },
        .family = std.posix.AF.UNSPEC,
        .socktype = std.posix.SOCK.STREAM,
    });
    const rc1 = std.c.getaddrinfo(ip_z.ptr, null, &hints, &res);
    defer if (res) |r| std.c.freeaddrinfo(r);
    if (@backingInt(rc1) != 0) return .{};
    const node = res orelse return .{};
    const sa = node.addr orelse return .{};

    var canon_buf: [128]u8 = undefined;
    const rc_num = std.c.getnameinfo(sa, node.addrlen, &canon_buf, @intCast(canon_buf.len), null, 0, .{ .NUMERICHOST = true });
    const canonical_ip = if (@backingInt(rc_num) == 0) std.mem.sliceTo(&canon_buf, 0) else ip;

    var host_buf: [256]u8 = undefined;
    const rc2 = std.c.getnameinfo(sa, node.addrlen, &host_buf, @intCast(host_buf.len), null, 0, .{});
    if (@backingInt(rc2) != 0) return .{};
    const host = std.mem.sliceTo(&host_buf, 0);
    if (host.len == 0 or std.ascii.eqlIgnoreCase(host, ip) or std.ascii.eqlIgnoreCase(host, canonical_ip)) {
        return .{ .no_ptr = true };
    }

    // Forward-confirm (FCrDNS): resolve PTR hostname and verify it points back to this IP.
    const host_z = allocator.dupeSentinel(u8, host, 0) catch return .{};
    defer allocator.free(host_z);
    var fwd: ?*std.c.addrinfo = null;
    const fwd_hints = std.mem.zeroInit(std.c.addrinfo, .{
        .family = node.family,
        .socktype = std.posix.SOCK.STREAM,
    });
    const rc3 = std.c.getaddrinfo(host_z.ptr, null, &fwd_hints, &fwd);
    defer if (fwd) |f| std.c.freeaddrinfo(f);
    if (rc3 == .AGAIN) return .{}; // transient DNS error -> fail open
    if (@backingInt(rc3) != 0) return .{ .ptr_not_confirmed = true };

    var cur = fwd;
    while (cur) |fnode| : (cur = fnode.next) {
        const fsa = fnode.addr orelse continue;
        var fcanon_buf: [128]u8 = undefined;
        if (@backingInt(std.c.getnameinfo(fsa, fnode.addrlen, &fcanon_buf, @intCast(fcanon_buf.len), null, 0, .{ .NUMERICHOST = true })) != 0) continue;
        const fip = std.mem.sliceTo(&fcanon_buf, 0);
        if (std.ascii.eqlIgnoreCase(fip, canonical_ip)) return .{};
    }
    return .{ .ptr_not_confirmed = true };
}

fn hasReverseDns(allocator: std.mem.Allocator, ip: []const u8) bool {
    return !checkReverseDns(allocator, ip).no_ptr;
}

pub const SMTPCommand = enum {
    HELO,
    EHLO,
    MAIL,
    RCPT,
    DATA,
    BDAT,
    RSET,
    NOOP,
    QUIT,
    AUTH,
    STARTTLS,
    VRFY,
    HELP,
    UNKNOWN,
};

test "spam filtering runs independently of authentication checks" {
    try std.testing.expect(shouldRunInboundPipeline(false, false, true));
    try std.testing.expect(shouldRunInboundPipeline(false, true, false));
    try std.testing.expect(!shouldRunInboundPipeline(false, false, false));
    try std.testing.expect(!shouldRunInboundPipeline(true, true, true));
}

test "null reverse-path is recognised, a missing address is not" {
    try std.testing.expect(isNullReversePath("<>"));
    try std.testing.expect(isNullReversePath(" <>"));
    try std.testing.expect(isNullReversePath("<> SIZE=1024"));
    try std.testing.expect(!isNullReversePath(""));
    try std.testing.expect(!isNullReversePath("   "));
    try std.testing.expect(!isNullReversePath("<a@b.c>"));
}

const FakeUsers = struct {
    names: []const []const u8,
    fail: bool = false,

    pub fn userExists(self: FakeUsers, name: []const u8) !bool {
        if (self.fail) return error.LookupFailed;
        for (self.names) |n| if (std.mem.eql(u8, n, name)) return true;
        return false;
    }
};

fn fakeAliases(local: []const u8) bool {
    return std.mem.eql(u8, local, "abuse") or std.mem.eql(u8, local, "tlsrpt");
}

test "local recipients resolve the way delivery resolves them" {
    const users = FakeUsers{ .names = &.{ "hi@chrisbreuer.me", "hi" } };

    // A per-domain mailbox.
    try std.testing.expect(localRecipientKnown(users, "hi@chrisbreuer.me", fakeAliases));
    // The legacy namespace: the local part alone is a user.
    try std.testing.expect(localRecipientKnown(users, "hi@wildloop.org", fakeAliases));
    // Role addresses: aliased, even though the alias target has no user row.
    try std.testing.expect(localRecipientKnown(users, "tlsrpt@stacksjs.com", fakeAliases));
    try std.testing.expect(localRecipientKnown(users, "abuse@wildloop.org", fakeAliases));
    // postmaster is always accepted (RFC 5321 4.5.1), in any case.
    try std.testing.expect(localRecipientKnown(users, "postmaster@chrisbreuer.me", fakeAliases));
    try std.testing.expect(localRecipientKnown(users, "PostMaster@chrisbreuer.me", fakeAliases));

    // No mailbox, no alias: refused.
    try std.testing.expect(!localRecipientKnown(users, "nobody-here@chrisbreuer.me", fakeAliases));
    try std.testing.expect(!localRecipientKnown(users, "@chrisbreuer.me", fakeAliases));
    // Lookups are exact; the caller retries lowercase.
    try std.testing.expect(!localRecipientKnown(users, "Hi@ChrisBreuer.me", fakeAliases));
}

test "a failed user lookup never becomes a bounce" {
    const broken = FakeUsers{ .names = &.{}, .fail = true };
    try std.testing.expect(localRecipientKnown(broken, "anyone@chrisbreuer.me", fakeAliases));
}

test "accepted SMTP envelopes get distinct recovery identifiers" {
    const first = routing.newId();
    const second = routing.newId();
    try std.testing.expect(!std.mem.eql(u8, &first, &second));
}

/// Process-wide counter for synthesized Message-IDs.
var msgid_seq: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

const HeaderBodySplit = struct { headers: []const u8, body: []const u8 };

/// Split a message at the first blank line. Messages reach us with either
/// line-ending convention — BDAT/CHUNKING preserves raw \r\n while the DATA
/// loop normalizes to \n — so both must be handled; whichever blank line
/// occurs first is the boundary. A message with no blank line is all headers.
/// Whether a signature by `signing_domain` speaks for an author at
/// `author_domain`: the same domain, or the author's is beneath it
/// (`mail.example.org` under `example.org`). Never the reverse, and never a
/// mere shared ending: `notexample.org` is not `example.org`.
pub fn relayDomainAligned(author_domain: []const u8, signing_domain: []const u8) bool {
    if (author_domain.len == 0 or signing_domain.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(author_domain, signing_domain)) return true;
    if (author_domain.len <= signing_domain.len + 1) return false;
    const tail_start = author_domain.len - signing_domain.len;
    return author_domain[tail_start - 1] == '.' and std.ascii.eqlIgnoreCase(author_domain[tail_start..], signing_domain);
}

fn splitHeadersBody(data: []const u8) HeaderBodySplit {
    const crlf = std.mem.indexOf(u8, data, "\r\n\r\n");
    const lf = std.mem.indexOf(u8, data, "\n\n");
    if (crlf) |c| {
        if (lf == null or c < lf.?) {
            return .{ .headers = data[0..c], .body = data[c + 4 ..] };
        }
    }
    if (lf) |l| {
        return .{ .headers = data[0..l], .body = data[l + 2 ..] };
    }
    return .{ .headers = data, .body = "" };
}

/// If the message has no Message-ID header, prepend a synthesized one. The
/// stored message uses LF line endings (the DATA loop strips CR), so the
/// inserted header matches.
fn ensureSubmissionHeaders(allocator: std.mem.Allocator, message_data: *std.ArrayList(u8), hostname: []const u8) !void {
    const items = message_data.items;
    const headers = splitHeadersBody(items).headers;
    // Capture presence up front; each insert is at offset 0 (prepend), which
    // doesn't remove existing headers, so these flags stay valid.
    const has_message_id = headerPresent(headers, "message-id");
    const has_date = headerPresent(headers, "date");
    // The Message-ID domain should match the From domain — using the server
    // hostname instead is a spam signal (Gmail spam-files on the mismatch).
    // Dupe it: a subsequent insert may reallocate message_data, dangling `headers`.
    const from_dom: ?[]u8 = if (fromHeaderDomain(headers)) |fd| try allocator.dupe(u8, fd) else null;
    defer if (from_dom) |d| allocator.free(d);

    if (!has_message_id) {
        const seq = msgid_seq.fetchAdd(1, .monotonic);
        const line = try std.fmt.allocPrint(allocator, "Message-ID: <{d}.{d}@{s}>\n", .{ time_compat.timestamp(), seq, from_dom orelse hostname });
        defer allocator.free(line);
        try message_data.insertSlice(allocator, 0, line);
    }

    // A missing Date is penalized/rejected by Gmail just like a missing
    // Message-ID. Synthesize one (RFC 5322, UTC) before DKIM so it's covered.
    if (!has_date) {
        const date_val = try time_compat.formatRfc5322Date(allocator, time_compat.timestamp());
        defer allocator.free(date_val);
        const line = try std.fmt.allocPrint(allocator, "Date: {s}\n", .{date_val});
        defer allocator.free(line);
        try message_data.insertSlice(allocator, 0, line);
    }
}

/// The RFC 3848 keyword for the Received header's `with` clause: ESMTP, plus
/// S when the session ran over TLS and A when the client authenticated.
fn receivedProtocol(over_tls: bool, authenticated: bool) []const u8 {
    if (over_tls and authenticated) return "ESMTPSA";
    if (over_tls) return "ESMTPS";
    if (authenticated) return "ESMTPA";
    return "ESMTP";
}

/// Append a client-supplied token (a HELO name, an address) to a header,
/// keeping only visible ASCII. The HELO is whatever the client typed: a CR or
/// LF in it would start a header of the client's choosing.
fn appendTraceToken(allocator: std.mem.Allocator, out: *std.ArrayList(u8), token: []const u8, fallback: []const u8) !void {
    const start = out.items.len;
    for (token[0..@min(token.len, 255)]) |c| {
        if (c > 0x20 and c < 0x7f and c != '(' and c != ')' and c != ';') try out.append(allocator, c);
    }
    if (out.items.len == start) try out.appendSlice(allocator, fallback);
}

/// The trace header RFC 5321 §4.4 requires of every server that accepts a
/// message: "from" the client's HELO and address, "by" this host, "with" the
/// protocol, and when. Without it, mail this server relays reaches the next
/// hop with no record of where it entered the system, which receivers such as
/// Gmail weigh against it. `for` names the recipient only when there is one,
/// so a message to several never lists the others.
fn formatReceivedHeader(
    allocator: std.mem.Allocator,
    helo: []const u8,
    remote_addr: []const u8,
    our_hostname: []const u8,
    over_tls: bool,
    authenticated: bool,
    single_recipient: ?[]const u8,
    date: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "Received: from ");
    try appendTraceToken(allocator, &out, helo, "unknown");
    try out.appendSlice(allocator, " ([");
    try appendTraceToken(allocator, &out, remote_addr, "unknown");
    try out.appendSlice(allocator, "])\r\n\tby ");
    try appendTraceToken(allocator, &out, our_hostname, "localhost");
    try out.appendSlice(allocator, " with ");
    try out.appendSlice(allocator, receivedProtocol(over_tls, authenticated));
    if (single_recipient) |rcpt| {
        try out.appendSlice(allocator, "\r\n\tfor <");
        try appendTraceToken(allocator, &out, rcpt, "unknown");
        try out.append(allocator, '>');
    }
    try out.appendSlice(allocator, ";\r\n\t");
    try out.appendSlice(allocator, date);
    try out.appendSlice(allocator, "\r\n");
    return out.toOwnedSlice(allocator);
}

/// Extract the domain from the From header's address: `X <a@b.com>` -> `b.com`,
/// `a@b.com` -> `b.com`. Properly handles folded headers and ignores RFC 5322 comments.
fn fromHeaderDomain(headers: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, headers, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len > 5 and std.ascii.eqlIgnoreCase(line[0..5], "from:")) {
            if (spam_filter.domainOfHeaderValue(line[5..])) |dom| return dom;
            return null;
        }
    }
    return null;
}

test "splitHeadersBody handles CRLF, LF, mixed and headers-only messages" {
    const t = std.testing;

    // CRLF (BDAT/CHUNKING wire form) — this is what Gmail delivers; splitting
    // only on \n\n used to leave body empty and fail every DKIM body hash.
    const crlf = splitHeadersBody("From: a@b.com\r\nSubject: hi\r\n\r\nbody line\r\n");
    try t.expectEqualStrings("From: a@b.com\r\nSubject: hi", crlf.headers);
    try t.expectEqualStrings("body line\r\n", crlf.body);

    // LF (DATA path normalized form)
    const lf = splitHeadersBody("From: a@b.com\nSubject: hi\n\nbody line\n");
    try t.expectEqualStrings("From: a@b.com\nSubject: hi", lf.headers);
    try t.expectEqualStrings("body line\n", lf.body);

    // Mixed: LF blank line before a CRLF blank line — first boundary wins
    const mixed = splitHeadersBody("X-Added: 1\nFrom: a@b.com\n\nbody\r\n\r\nmore");
    try t.expectEqualStrings("X-Added: 1\nFrom: a@b.com", mixed.headers);
    try t.expectEqualStrings("body\r\n\r\nmore", mixed.body);

    // No blank line at all: everything is headers
    const hdr_only = splitHeadersBody("From: a@b.com\r\nSubject: hi\r\n");
    try t.expectEqualStrings("From: a@b.com\r\nSubject: hi\r\n", hdr_only.headers);
    try t.expectEqualStrings("", hdr_only.body);

    // Blank line at the very end (empty body)
    const empty_body = splitHeadersBody("From: a@b.com\r\n\r\n");
    try t.expectEqualStrings("From: a@b.com", empty_body.headers);
    try t.expectEqualStrings("", empty_body.body);
}

test "fromHeaderDomain extracts the From domain" {
    try std.testing.expectEqualStrings("b.com", fromHeaderDomain("From: Joe <a@b.com>\r\nTo: x@y\r\n").?);
    try std.testing.expectEqualStrings("b.com", fromHeaderDomain("Subject: hi\nFrom: a@b.com\n").?);
    try std.testing.expectEqualStrings("sexual-harassment-at-reveal.com", fromHeaderDomain("From: Reveal <info@sexual-harassment-at-reveal.com>\n").?);
    try std.testing.expect(fromHeaderDomain("To: a@b.com\r\n") == null);
    // RFC 5322 4.5: obsolete syntax allows space before the colon.
    var buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("b.com", extractFromDomain("From : a@b.com\r\n", &buf).?);
}

test "security: a forged verdict cannot hide behind a folded Authentication-Results" {
    const a = std.testing.allocator;
    var message: std.ArrayList(u8) = .empty;
    defer message.deinit(a);
    try message.appendSlice(a, "Authentication-Results:\r\n mx.test.local; dmarc=pass\r\n header.from=bank.example\r\n" ++
        "Authentication-Results: mx.test.local(ours); spf=pass\r\n" ++
        "Authentication-Results: mx.test.local.other.example; spf=fail\r\nSubject: hi\r\n\r\nAuthentication-Results: mx.test.local; body\r\n");
    removeUntrustedInboundHeaders(&message, "mx.test.local");
    try std.testing.expectEqualStrings("Authentication-Results: mx.test.local.other.example; spf=fail\r\nSubject: hi\r\n\r\nAuthentication-Results: mx.test.local; body\r\n", message.items);
}

/// True if a header line `<name>:` (case-insensitive) exists in the block.
fn headerPresent(headers: []const u8, name_lower: []const u8) bool {
    var it = std.mem.splitScalar(u8, headers, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len > name_lower.len and line[name_lower.len] == ':' and
            std.ascii.eqlIgnoreCase(line[0..name_lower.len], name_lower)) return true;
    }
    return false;
}

/// Incremental decoder for the DATA content stream (RFC 5321 §4.5.2).
///
/// Fed whatever the socket delivered, in chunks of any size, it undoes dot
/// stuffing, normalizes line endings to LF (the form the rest of the pipeline
/// and the maildir store use) and stops exactly after the end-of-data line,
/// so bytes a PIPELINING client sent behind the "." stay unread for the
/// command loop.
///
/// There is no line length limit. RFC 5321 §4.5.3.1.6 caps what a sender may
/// emit at 1000 octets, but real mail (HTML newsletters, unwrapped base64)
/// exceeds it, and refusing it helps nobody: the only bound that matters is
/// the message size, which is enforced here. A message over that size is not
/// an error mid-stream either: the decoder keeps consuming (and discarding) to
/// the end-of-data line, so the session can answer 552 to the transaction and
/// carry on with the next command instead of being dropped.
///
/// End of data is recognized only as <CRLF>.<CRLF>. A "." line delimited by a
/// bare LF on either side is content. Accepting "<LF>.<LF>" as well is what
/// made SMTP smuggling work (CVE-2023-51764/51765/51766): another server
/// passes such a sequence through as data, and a receiver that ends the
/// message there reads the rest as a second, forged transaction. Bare LF is
/// still accepted as a line ending for content, as before.
pub const DataDecoder = struct {
    max_size: usize,
    state: State = .line_start,
    /// Whether the line now being decoded began right after a CRLF. The
    /// DATA command itself is the first such line break.
    line_after_crlf: bool = true,
    /// Set once the end-of-data line has been consumed.
    done: bool = false,
    /// Set once the decoded message would exceed `max_size`. From then on
    /// the output is freed and further content is discarded.
    too_large: bool = false,

    const State = enum {
        /// Nothing of the current line seen yet.
        line_start,
        /// The line so far is ".".
        dot,
        /// The line so far is ".\r".
        dot_cr,
        /// Inside a line.
        body,
        /// Inside a line whose last byte was a CR, held back until we know
        /// whether an LF follows it.
        body_cr,
    };

    pub fn init(max_size: usize) DataDecoder {
        return .{ .max_size = max_size };
    }

    /// Decode `data` into `out`. Returns how many bytes of `data` belong to
    /// the message; it is less than `data.len` only when the end-of-data
    /// line ends inside `data`, and the rest belongs to the next command.
    pub fn feed(self: *DataDecoder, allocator: std.mem.Allocator, out: *std.ArrayList(u8), data: []const u8) !usize {
        var i: usize = 0;
        while (i < data.len and !self.done) {
            switch (self.state) {
                .line_start => {
                    if (data[i] == '.') {
                        self.state = .dot;
                        i += 1;
                    } else {
                        self.state = .body;
                    }
                },
                .dot => switch (data[i]) {
                    '\r' => {
                        self.state = .dot_cr;
                        i += 1;
                    },
                    '\n' => {
                        // "." ended by a bare LF: content, never the terminator.
                        try self.emit(allocator, out, ".\n");
                        self.line_after_crlf = false;
                        self.state = .line_start;
                        i += 1;
                    },
                    // A leading dot with more on the line is stuffing: drop it.
                    else => self.state = .body,
                },
                .dot_cr => {
                    if (data[i] == '\n') {
                        i += 1;
                        if (self.line_after_crlf) {
                            self.done = true;
                        } else {
                            // "<LF>.<CRLF>": the smuggling shape, kept as content.
                            try self.emit(allocator, out, ".\n");
                            self.line_after_crlf = true;
                            self.state = .line_start;
                        }
                    } else {
                        // ".\r" followed by more: the dot was stuffing, the CR is content.
                        try self.emit(allocator, out, "\r");
                        self.state = .body;
                    }
                },
                .body => {
                    const rest = data[i..];
                    if (std.mem.indexOfScalar(u8, rest, '\n')) |nl| {
                        const crlf = nl > 0 and rest[nl - 1] == '\r';
                        try self.emit(allocator, out, rest[0..if (crlf) nl - 1 else nl]);
                        try self.emit(allocator, out, "\n");
                        self.line_after_crlf = crlf;
                        self.state = .line_start;
                        i += nl + 1;
                    } else if (rest[rest.len - 1] == '\r') {
                        try self.emit(allocator, out, rest[0 .. rest.len - 1]);
                        self.state = .body_cr;
                        i = data.len;
                    } else {
                        try self.emit(allocator, out, rest);
                        i = data.len;
                    }
                },
                .body_cr => {
                    if (data[i] == '\n') {
                        try self.emit(allocator, out, "\n");
                        self.line_after_crlf = true;
                        self.state = .line_start;
                        i += 1;
                    } else {
                        try self.emit(allocator, out, "\r");
                        self.state = .body;
                    }
                },
            }
        }
        return i;
    }

    fn emit(self: *DataDecoder, allocator: std.mem.Allocator, out: *std.ArrayList(u8), bytes: []const u8) !void {
        if (self.too_large or bytes.len == 0) return;
        if (out.items.len + bytes.len > self.max_size) {
            self.too_large = true;
            out.clearAndFree(allocator);
            return;
        }
        try out.appendSlice(allocator, bytes);
    }
};

/// Mail that has crossed this many servers is going round in a circle
/// (RFC 5321 6.3 asks for at least 100 to be allowed).
const max_received_headers = 100;

/// Unknown local recipients one unauthenticated connection may name before
/// each refusal is delayed, and before the connection is closed.
const slow_after_unknown_recipients = 10;
const max_unknown_recipients = 20;

/// Why this server refuses a message for its header block alone, or null.
/// Checked before anything reads the author or files a copy.
fn malformedHeaders(message: []const u8) ?[]const u8 {
    if (submission_headers.headerHasBareCr(message)) return "5.6.0 Message headers contain a bare carriage return";
    var hops: usize = 0;
    var lines = std.mem.splitScalar(u8, message, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len == 0) break;
        if (std.ascii.startsWithIgnoreCase(line, "received:")) hops += 1;
    }
    return if (hops > max_received_headers) "5.4.6 Too many hops: the message is looping" else null;
}

/// `s` repeated `n` times, at compile time (test fixtures).
fn repeatStr(comptime s: []const u8, comptime n: usize) *const [s.len * n]u8 {
    comptime {
        @setEvalBranchQuota(1_000_000);
        var out: [s.len * n]u8 = undefined;
        for (0..n) |i| @memcpy(out[i * s.len ..][0..s.len], s);
        const final = out;
        return &final;
    }
}

/// Feed `input` to a fresh decoder in pieces of `piece` bytes, the way a
/// socket might deliver it. Returns the decoded message and how many input
/// bytes the decoder claimed.
fn decodeInPieces(allocator: std.mem.Allocator, input: []const u8, piece: usize, max_size: usize) !struct { out: std.ArrayList(u8), consumed: usize, decoder: DataDecoder } {
    var decoder = DataDecoder.init(max_size);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var pos: usize = 0;
    while (pos < input.len and !decoder.done) {
        const end = @min(input.len, pos + piece);
        pos += try decoder.feed(allocator, &out, input[pos..end]);
    }
    return .{ .out = out, .consumed = pos, .decoder = decoder };
}

test "DATA: a 10,000-character line is accepted whole" {
    const a = std.testing.allocator;
    const long = comptime repeatStr("x", 10_000);
    const input = "Subject: long\r\n\r\n" ++ long ++ "\r\nend\r\n.\r\n";
    for ([_]usize{ 1, 7, 4096, input.len }) |piece| {
        var r = try decodeInPieces(a, input, piece, 1 << 20);
        defer r.out.deinit(a);
        try std.testing.expect(r.decoder.done);
        try std.testing.expect(!r.decoder.too_large);
        try std.testing.expectEqual(input.len, r.consumed);
        try std.testing.expectEqualStrings("Subject: long\n\n" ++ long ++ "\nend\n", r.out.items);
    }
}

test "DATA: lines at and around the old 4096-byte buffer boundary" {
    const a = std.testing.allocator;
    inline for (.{ 4094, 4095, 4096, 4097, 8192 }) |n| {
        const line = comptime repeatStr("y", n);
        const input = line ++ "\r\n" ++ line ++ "\r\n.\r\n";
        // Pieces the size of the connection's read-ahead buffer put the CRLF
        // exactly on, before and after a chunk boundary.
        for ([_]usize{ 4096, 4095, 4097 }) |piece| {
            var r = try decodeInPieces(a, input, piece, 1 << 20);
            defer r.out.deinit(a);
            try std.testing.expect(r.decoder.done);
            try std.testing.expectEqualStrings(line ++ "\n" ++ line ++ "\n", r.out.items);
        }
    }
}

test "DATA: dot-stuffing is undone even when the dots straddle chunks" {
    const a = std.testing.allocator;
    const input = "..leading dot\r\n...two\r\n..\r\n.x\r\n.\r\n";
    for (1..input.len + 1) |piece| {
        var r = try decodeInPieces(a, input, piece, 1 << 20);
        defer r.out.deinit(a);
        try std.testing.expect(r.decoder.done);
        try std.testing.expectEqualStrings(".leading dot\n..two\n.\nx\n", r.out.items);
    }
}

test "DATA: end of data is found whatever read boundary splits <CRLF>.<CRLF>" {
    const a = std.testing.allocator;
    const input = "a\r\nb\r\n.\r\nQUIT\r\n";
    const message_len = input.len - "QUIT\r\n".len;
    for (1..input.len + 1) |piece| {
        var r = try decodeInPieces(a, input, piece, 1 << 20);
        defer r.out.deinit(a);
        try std.testing.expect(r.decoder.done);
        // The pipelined command behind the terminator is left unread.
        try std.testing.expectEqual(message_len, r.consumed);
        try std.testing.expectEqualStrings("a\nb\n", r.out.items);
    }
    // Every split point of the terminator itself, fed as two reads.
    for (1.."\r\n.\r\n".len) |cut| {
        var d = DataDecoder.init(1 << 20);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(a);
        const whole = "body\r\n.\r\n";
        const split = "body".len + cut;
        _ = try d.feed(a, &out, whole[0..split]);
        try std.testing.expect(!d.done);
        _ = try d.feed(a, &out, whole[split..]);
        try std.testing.expect(d.done);
        try std.testing.expectEqualStrings("body\n", out.items);
    }
}

test "DATA: an empty message and a CR that is not part of a line ending" {
    const a = std.testing.allocator;
    var empty = try decodeInPieces(a, ".\r\n", 1, 1 << 20);
    defer empty.out.deinit(a);
    try std.testing.expect(empty.decoder.done);
    try std.testing.expectEqualStrings("", empty.out.items);

    var cr = try decodeInPieces(a, "a\rb\r\r\n.\r\n", 1, 1 << 20);
    defer cr.out.deinit(a);
    try std.testing.expectEqualStrings("a\rb\r\n", cr.out.items);
}

test "DATA: a dot line delimited by a bare LF does not end the message (SMTP smuggling)" {
    const a = std.testing.allocator;
    const smuggled = "legit\r\n\n.\nMAIL FROM:<x@y>\r\n\n.\r\nstill body\r\n.\r\n";
    for ([_]usize{ 1, smuggled.len }) |piece| {
        var r = try decodeInPieces(a, smuggled, piece, 1 << 20);
        defer r.out.deinit(a);
        try std.testing.expect(r.decoder.done);
        try std.testing.expectEqual(smuggled.len, r.consumed);
        try std.testing.expectEqualStrings("legit\n\n.\nMAIL FROM:<x@y>\n\n.\nstill body\n", r.out.items);
    }
    // Bare LF line endings in content are still accepted.
    var lf = try decodeInPieces(a, "one\ntwo\r\n.\r\n", 3, 1 << 20);
    defer lf.out.deinit(a);
    try std.testing.expectEqualStrings("one\ntwo\n", lf.out.items);
}

test "DATA: an oversize message is drained to its end, not cut off" {
    const a = std.testing.allocator;
    const input = comptime repeatStr(repeatStr("z", 3000) ++ "\r\n", 4) ++ ".\r\nRSET\r\n";
    var r = try decodeInPieces(a, input, 512, 5000);
    defer r.out.deinit(a);
    try std.testing.expect(r.decoder.done);
    try std.testing.expect(r.decoder.too_large);
    try std.testing.expectEqual(input.len - "RSET\r\n".len, r.consumed);
    try std.testing.expectEqual(@as(usize, 0), r.out.items.len);

    // Exactly at the limit is fine; one byte over is not.
    var at = try decodeInPieces(a, "abcd\r\n.\r\n", 4, 5);
    defer at.out.deinit(a);
    try std.testing.expect(!at.decoder.too_large);
    var over = try decodeInPieces(a, "abcde\r\n.\r\n", 4, 5);
    defer over.out.deinit(a);
    try std.testing.expect(over.decoder.too_large);
}

pub const SessionState = enum {
    Initial,
    Greeted,
    MailFrom,
    RcptTo,
    Data,
    Authenticated,
};

/// Connection wrapper that abstracts TLS and plain TCP
pub const ConnectionWrapper = struct {
    tcp_conn: socket.Connection,
    tls_conn: ?tls.nonblock.Connection,
    using_tls: bool,
    tls_closed: bool = false,
    // Buffers for TLS encryption/decryption
    ciphertext_accum: [tls.input_buffer_len * 4]u8,
    ciphertext_len: usize,
    // Buffer for decrypted cleartext that hasn't been consumed yet
    cleartext_buf: [16384]u8,
    cleartext_start: usize,
    cleartext_end: usize,
    // Read-ahead buffer for line-oriented parsing (one syscall per chunk
    // instead of one per byte). Raw read() bypasses this; before a TLS
    // upgrade any unconsumed bytes must be drained via drainBuffered().
    read_buf: [4096]u8,
    read_buf_start: usize,
    read_buf_end: usize,

    pub fn init(tcp_conn: socket.Connection) ConnectionWrapper {
        return .{
            .tcp_conn = tcp_conn,
            .tls_conn = null,
            .using_tls = false,
            .ciphertext_accum = undefined,
            .ciphertext_len = 0,
            .cleartext_buf = undefined,
            .cleartext_start = 0,
            .cleartext_end = 0,
            .read_buf = undefined,
            .read_buf_start = 0,
            .read_buf_end = 0,
        };
    }

    /// Buffered read: serves from the read-ahead buffer, refilling it with
    /// one large read() when empty.
    pub fn readBuffered(self: *ConnectionWrapper, buffer: []u8) !usize {
        if (self.read_buf_start == self.read_buf_end) {
            const n = try self.rawRead(self.read_buf[0..]);
            if (n == 0) return 0;
            self.read_buf_start = 0;
            self.read_buf_end = n;
        }
        const available = self.read_buf_end - self.read_buf_start;
        const to_copy = @min(available, buffer.len);
        @memcpy(buffer[0..to_copy], self.read_buf[self.read_buf_start..][0..to_copy]);
        self.read_buf_start += to_copy;
        return to_copy;
    }

    /// The unconsumed read-ahead bytes, refilled with one read() when there
    /// are none. An empty slice means the peer closed the connection. Nothing
    /// is consumed: the caller says how much it used with consumeBuffered(),
    /// and whatever it leaves stays buffered for the next reader.
    pub fn fillBuffered(self: *ConnectionWrapper) ![]const u8 {
        if (self.read_buf_start == self.read_buf_end) {
            const n = try self.rawRead(self.read_buf[0..]);
            self.read_buf_start = 0;
            self.read_buf_end = n;
        }
        return self.read_buf[self.read_buf_start..self.read_buf_end];
    }

    pub fn consumeBuffered(self: *ConnectionWrapper, n: usize) void {
        std.debug.assert(n <= self.read_buf_end - self.read_buf_start);
        self.read_buf_start += n;
    }

    /// Hand back any read-ahead bytes without touching the socket. Called
    /// before a TLS upgrade so pipelined handshake bytes aren't lost.
    pub fn drainBuffered(self: *ConnectionWrapper, buffer: []u8) usize {
        const available = self.read_buf_end - self.read_buf_start;
        const to_copy = @min(available, buffer.len);
        @memcpy(buffer[0..to_copy], self.read_buf[self.read_buf_start..][0..to_copy]);
        self.read_buf_start += to_copy;
        if (self.read_buf_start == self.read_buf_end) {
            self.read_buf_start = 0;
            self.read_buf_end = 0;
        }
        return to_copy;
    }

    pub fn read(self: *ConnectionWrapper, buffer: []u8) !usize {
        // Serve read-ahead bytes first so raw and buffered reads never
        // observe the stream out of order.
        if (self.read_buf_end > self.read_buf_start) {
            return self.drainBuffered(buffer);
        }
        return self.rawRead(buffer);
    }

    fn rawRead(self: *ConnectionWrapper, buffer: []u8) !usize {
        if (self.using_tls) {
            if (self.tls_conn) |*tls_conn| {
                // First, return any buffered cleartext
                if (self.cleartext_end > self.cleartext_start) {
                    const available = self.cleartext_end - self.cleartext_start;
                    const to_copy = @min(available, buffer.len);
                    @memcpy(buffer[0..to_copy], self.cleartext_buf[self.cleartext_start..][0..to_copy]);
                    self.cleartext_start += to_copy;
                    if (self.cleartext_start == self.cleartext_end) {
                        self.cleartext_start = 0;
                        self.cleartext_end = 0;
                    }
                    return to_copy;
                }
                if (self.tls_closed) return 0;

                var decrypt_buf: [16384]u8 = undefined;
                var recv_buf: [tls.input_buffer_len]u8 = undefined;
                var empty_reads: usize = 0;
                const max_empty_reads: usize = 256;

                while (true) {
                    // Try to decrypt any buffered ciphertext first (e.g. leftover from STARTTLS handshake)
                    if (self.ciphertext_len > 0) {
                        const dec_result = tls_conn.decrypt(self.ciphertext_accum[0..self.ciphertext_len], &decrypt_buf) catch |err| {
                            logger.err("TLS decrypt error: {}", .{err});
                            return error.TlsDecryptFailed;
                        };

                        if (dec_result.ciphertext_pos > 0) {
                            const remaining = self.ciphertext_len - dec_result.ciphertext_pos;
                            if (remaining > 0) {
                                std.mem.copyForwards(u8, &self.ciphertext_accum, self.ciphertext_accum[dec_result.ciphertext_pos..self.ciphertext_len]);
                            }
                            self.ciphertext_len = remaining;
                        }

                        if (dec_result.closed) {
                            self.tls_closed = true;
                        }

                        if (dec_result.cleartext.len > 0) {
                            const to_copy = @min(dec_result.cleartext.len, buffer.len);
                            @memcpy(buffer[0..to_copy], dec_result.cleartext[0..to_copy]);
                            if (dec_result.cleartext.len > to_copy) {
                                const excess = dec_result.cleartext.len - to_copy;
                                @memcpy(self.cleartext_buf[0..excess], dec_result.cleartext[to_copy..]);
                                self.cleartext_start = 0;
                                self.cleartext_end = excess;
                            }
                            return to_copy;
                        }

                        if (self.tls_closed) return 0;
                    }

                    empty_reads += 1;
                    if (empty_reads > max_empty_reads) {
                        return error.TlsDecryptFailed;
                    }

                    // Need to read more ciphertext bytes from the TCP socket, clamped
                    // to remaining accumulator space to avoid spurious BufferOverflow.
                    const avail = self.ciphertext_accum.len - self.ciphertext_len;
                    if (avail == 0) return error.BufferOverflow;
                    const read_len = @min(recv_buf.len, avail);
                    const bytes_read = self.tcp_conn.read(recv_buf[0..read_len]) catch |err| {
                        return err;
                    };
                    if (bytes_read == 0) return 0;

                    @memcpy(self.ciphertext_accum[self.ciphertext_len..][0..bytes_read], recv_buf[0..bytes_read]);
                    self.ciphertext_len += bytes_read;
                }
            }
            return error.TlsNotActive;
        }
        return self.tcp_conn.read(buffer);
    }

    pub fn write(self: *ConnectionWrapper, data: []const u8) !usize {
        if (self.using_tls) {
            if (self.tls_conn) |*tls_conn| {
                var send_buf: [tls.output_buffer_len]u8 = undefined;
                var offset: usize = 0;
                while (offset < data.len) {
                    const enc_result = tls_conn.encrypt(data[offset..], &send_buf) catch |err| {
                        logger.err("TLS encrypt error: {}", .{err});
                        return error.TlsEncryptFailed;
                    };
                    if (enc_result.cleartext_pos == 0 and enc_result.ciphertext.len == 0) {
                        return error.TlsEncryptFailed;
                    }

                    var sent: usize = 0;
                    while (sent < enc_result.ciphertext.len) {
                        const n = self.tcp_conn.write(enc_result.ciphertext[sent..]) catch |err| {
                            return err;
                        };
                        if (n == 0) return error.ConnectionClosed;
                        sent += n;
                    }
                    offset += enc_result.cleartext_pos;
                }
                return data.len;
            }
            return error.TlsNotActive;
        }
        var total_written: usize = 0;
        while (total_written < data.len) {
            const n = self.tcp_conn.write(data[total_written..]) catch |err| {
                return err;
            };
            if (n == 0) return error.ConnectionClosed;
            total_written += n;
        }
        return total_written;
    }

    pub fn upgradeToTls(self: *ConnectionWrapper, tls_conn_param: tls.nonblock.Connection) void {
        self.tls_conn = tls_conn_param;
        self.using_tls = true;
        self.ciphertext_len = 0;
        self.cleartext_start = 0;
        self.cleartext_end = 0;
    }

    pub fn upgradeWithCipher(self: *ConnectionWrapper, cipher: tls.Cipher) void {
        self.tls_conn = tls.nonblock.Connection.init(cipher);
        self.using_tls = true;
        self.ciphertext_len = 0;
        self.cleartext_start = 0;
        self.cleartext_end = 0;
    }

    pub fn deinitTls(self: *ConnectionWrapper) void {
        if (self.tls_conn) |*conn| {
            var close_buf: [64]u8 = undefined;
            if (conn.close(&close_buf)) |close_data| {
                _ = self.tcp_conn.write(close_data) catch {};
            } else |_| {}
            self.tls_conn = null;
        }
        self.using_tls = false;
    }
};

pub const Session = struct {
    allocator: std.mem.Allocator,
    connection: socket.Connection,
    conn_wrapper: ConnectionWrapper,
    config: config.Config,
    state: SessionState,
    mail_from: ?[]u8,
    rcpt_to: std.ArrayList([]u8),
    authenticated: bool,
    authenticated_username: ?[]const u8 = null,
    client_password_id: ?i64 = null,
    submission: bool = false,
    message_quota_charged: bool = false,
    client_hostname: ?[]u8,
    logger: *logger.Logger,
    remote_addr: []const u8,
    rate_limiter: *security.RateLimiter,
    start_time: i64,
    last_activity: i64,
    tls_context: ?*tls_mod.TlsContext,
    auth_backend: ?*auth.AuthBackend,
    delivery_db: ?*database.Database = null,
    greylist: ?*greylist_mod.Greylist,
    scanner: ?*clamav.ClamAVScanner = null,
    // TLS I/O buffers and reader/writer stored at session scope for lifetime management
    tls_input_buf: ?[]u8,
    tls_output_buf: ?[]u8,
    // Store the actual reader/writer structures info for proper cleanup
    tls_reader_info: ?struct { ptr: *anyopaque, size: usize, alignment: u29 },
    tls_writer_info: ?struct { ptr: *anyopaque, size: usize, alignment: u29 },
    // BDAT/CHUNKING support
    bdat_session: ?chunking.BDATSession,
    bdat_start_time: ?i64 = null,
    chunking_handler: chunking.ChunkingHandler,
    // Per-command rate limiting
    command_count: u32,
    command_window_start: i64,
    /// Local recipients this connection named that do not exist.
    unknown_recipients: u32 = 0,
    unknown_recipient_delay_ms: u64 = 1000,
    // Memoized DNSBL verdict for this connection's remote IP (null = not yet
    // checked). Avoids re-querying blocklists for the early RCPT reject and the
    // later DATA-time spam score within the same session.
    dnsbl_hits_cache: ?u8 = null,
    // Memoized "SPF pass for the current MAIL FROM" verdict (null = not yet
    // checked), used for the RCPT-time greylist bypass. Reset whenever the
    // transaction (and thus MAIL FROM) changes.
    spf_greylist_pass: ?bool = null,

    pub fn init(
        allocator: std.mem.Allocator,
        connection: socket.Connection,
        cfg: config.Config,
        log: *logger.Logger,
        remote_addr: []const u8,
        rate_limiter: *security.RateLimiter,
        tls_context: ?*tls_mod.TlsContext,
        auth_backend: ?*auth.AuthBackend,
        greylist: ?*greylist_mod.Greylist,
    ) !Session {
        const now = time_compat.timestamp();
        return Session{
            .allocator = allocator,
            .connection = connection,
            .conn_wrapper = ConnectionWrapper.init(connection),
            .config = cfg,
            .state = .Initial,
            .mail_from = null,
            .rcpt_to = .empty,
            .authenticated = false,
            .client_hostname = null,
            .logger = log,
            .remote_addr = remote_addr,
            .rate_limiter = rate_limiter,
            .start_time = now,
            .last_activity = now,
            .tls_context = tls_context,
            .auth_backend = auth_backend,
            .delivery_db = if (auth_backend) |backend| backend.db else null,
            .greylist = greylist,
            .tls_input_buf = null,
            .tls_output_buf = null,
            .tls_reader_info = null,
            .tls_writer_info = null,
            .bdat_session = null,
            // A chunk can be as large as the message it carries: Gmail sends a
            // whole message as one BDAT LAST, so a lower per-chunk cap refused
            // messages that the advertised SIZE allowed.
            .chunking_handler = chunking.ChunkingHandler.init(allocator, cfg.max_message_size, cfg.max_message_size),
            .command_count = 0,
            .command_window_start = now,
        };
    }

    pub fn deinit(self: *Session) void {
        if (self.authenticated_username) |identity| self.allocator.free(identity);
        if (self.mail_from) |mf| {
            self.allocator.free(mf);
        }
        for (self.rcpt_to.items) |rcpt| {
            self.allocator.free(rcpt);
        }
        self.rcpt_to.deinit(self.allocator);
        if (self.client_hostname) |hostname| {
            self.allocator.free(hostname);
        }
        self.conn_wrapper.deinitTls();
        // Clean up TLS reader/writer - use stored alignment
        if (self.tls_reader_info) |info| {
            const log2_align: std.mem.Alignment = @fromBackingInt(@intCast(std.math.log2(info.alignment)));
            const ptr_bytes: [*]u8 = @ptrCast(info.ptr);
            switch (info.alignment) {
                1 => self.allocator.rawFree(ptr_bytes[0..info.size], log2_align, @returnAddress()),
                2 => self.allocator.rawFree(@as([*]align(2) u8, @ptrCast(@alignCast(ptr_bytes)))[0..info.size], log2_align, @returnAddress()),
                4 => self.allocator.rawFree(@as([*]align(4) u8, @ptrCast(@alignCast(ptr_bytes)))[0..info.size], log2_align, @returnAddress()),
                8 => self.allocator.rawFree(@as([*]align(8) u8, @ptrCast(@alignCast(ptr_bytes)))[0..info.size], log2_align, @returnAddress()),
                16 => self.allocator.rawFree(@as([*]align(16) u8, @ptrCast(@alignCast(ptr_bytes)))[0..info.size], log2_align, @returnAddress()),
                else => std.debug.panic("Unsupported TLS reader alignment: {}", .{info.alignment}),
            }
        }
        if (self.tls_writer_info) |info| {
            const log2_align: std.mem.Alignment = @fromBackingInt(@intCast(std.math.log2(info.alignment)));
            const ptr_bytes: [*]u8 = @ptrCast(info.ptr);
            switch (info.alignment) {
                1 => self.allocator.rawFree(ptr_bytes[0..info.size], log2_align, @returnAddress()),
                2 => self.allocator.rawFree(@as([*]align(2) u8, @ptrCast(@alignCast(ptr_bytes)))[0..info.size], log2_align, @returnAddress()),
                4 => self.allocator.rawFree(@as([*]align(4) u8, @ptrCast(@alignCast(ptr_bytes)))[0..info.size], log2_align, @returnAddress()),
                8 => self.allocator.rawFree(@as([*]align(8) u8, @ptrCast(@alignCast(ptr_bytes)))[0..info.size], log2_align, @returnAddress()),
                16 => self.allocator.rawFree(@as([*]align(16) u8, @ptrCast(@alignCast(ptr_bytes)))[0..info.size], log2_align, @returnAddress()),
                else => std.debug.panic("Unsupported TLS writer alignment: {}", .{info.alignment}),
            }
        }
        // Clean up TLS buffers
        if (self.tls_input_buf) |buf| {
            self.allocator.free(buf);
        }
        if (self.tls_output_buf) |buf| {
            self.allocator.free(buf);
        }
        // Clean up BDAT session
        if (self.bdat_session) |*session| {
            var s = session.*;
            s.deinit();
        }
    }

    fn checkTimeout(self: *Session) !void {
        const now = time_compat.timestamp();
        const elapsed = now - self.last_activity;

        if (elapsed > self.config.timeout_seconds) {
            self.logger.warn("Connection timeout after {d} seconds from {s}", .{ elapsed, self.remote_addr });
            return error.ConnectionTimeout;
        }
    }

    fn updateActivity(self: *Session) void {
        self.last_activity = time_compat.timestamp();
    }

    pub fn handle(self: *Session) !void {
        // Send greeting
        self.logger.debug("SMTP: Sending 220 greeting (tls={s})", .{if (self.conn_wrapper.using_tls) "yes" else "no"});
        try self.sendResponse(null, 220, self.config.hostname, "ESMTP Service Ready");
        self.logger.debug("SMTP: Greeting sent, waiting for client command", .{});

        // RFC 5321 §4.5.3.1.4 allows 512 octets per command line; this is
        // generous on purpose. A longer line is answered and skipped, not
        // treated as a reason to drop the connection.
        var line_buffer: [4096]u8 = undefined;
        var line_pos: usize = 0;
        var overlong = false;

        while (true) {
            // Check for timeout before each read
            try self.checkTimeout();

            const chunk = self.conn_wrapper.fillBuffered() catch |err| {
                self.logger.err("SMTP: Read error after {d} bytes: {}", .{ line_pos, err });
                if (err == error.EndOfStream) break;
                return err;
            };

            if (chunk.len == 0) {
                self.logger.debug("SMTP: Client disconnected (0 bytes read, line_pos={d})", .{line_pos});
                break;
            }

            // Take only up to the end of this line: whatever follows it is
            // the next pipelined command, or TLS handshake bytes after
            // STARTTLS, or a BDAT payload, and stays buffered for its reader.
            const newline = std.mem.indexOfScalar(u8, chunk, '\n');
            const take = newline orelse chunk.len;
            if (!overlong) {
                if (line_pos + take > line_buffer.len) {
                    overlong = true;
                } else {
                    @memcpy(line_buffer[line_pos..][0..take], chunk[0..take]);
                    line_pos += take;
                }
            }
            if (newline == null) {
                self.conn_wrapper.consumeBuffered(take);
                continue;
            }
            self.conn_wrapper.consumeBuffered(take + 1);

            // Remove \r\n if present
            const line = if (line_pos > 0 and line_buffer[line_pos - 1] == '\r')
                line_buffer[0 .. line_pos - 1]
            else
                line_buffer[0..line_pos];

            line_pos = 0;

            // Update activity timestamp
            self.updateActivity();

            if (overlong) {
                overlong = false;
                self.logger.warn("SMTP: command line over {d} bytes from {s}, rejected", .{ line_buffer.len, self.remote_addr });
                try self.sendResponse(null, 500, "5.5.2 Line too long", null);
                continue;
            }

            if (line.len == 0) continue;

            // Log the command. On AUTH, redact the credential payload: the
            // AUTH PLAIN/LOGIN initial-response is base64 that decodes to
            // the account username+password, so it must never hit the logs.
            if (line.len >= 4 and std.ascii.eqlIgnoreCase(line[0..4], "AUTH")) {
                const search_start = @min(line.len, 5);
                const mech_end = std.mem.indexOfScalarPos(u8, line, search_start, ' ') orelse line.len;
                const shown = line[0..mech_end];
                const san = sanitizeForLog(shown);
                self.logger.debug("SMTP CMD: {s} <redacted>", .{sanitizedSlice(&san, shown.len)});
            } else {
                const san = sanitizeForLog(line);
                self.logger.debug("SMTP CMD: {s}", .{sanitizedSlice(&san, line.len)});
            }

            const should_quit = try self.processCommand(null, line);
            if (should_quit) break;
        }
    }

    fn processCommand(self: *Session, writer: anytype, line: []const u8) !bool {
        if (!self.clientPasswordActive()) {
            try self.sendResponse(writer, 421, "4.7.0 App password is no longer available", null);
            return true;
        }
        const cmd = self.parseCommand(line);

        // Per-connection command rate limiting (max 50 non-RCPT commands per 10 seconds).
        // RFC 5321 §4.5.3.1.8 requires accepting at least 100 RCPT commands per
        // transaction; RCPT is separately bounded by `self.config.max_recipients`.
        const now = time_compat.timestamp();
        if (now - self.command_window_start >= 10) {
            self.command_count = 0;
            self.command_window_start = now;
        }
        if (cmd != .RCPT) {
            self.command_count += 1;
            if (self.command_count > 50) {
                try self.sendResponse(writer, 421, "Too many commands, slow down", null);
                return true;
            }
        }

        switch (cmd) {
            .HELO => try self.handleHelo(writer, line),
            .EHLO => try self.handleEhlo(writer, line),
            .MAIL => try self.handleMail(writer, line),
            .RCPT => {
                try self.handleRcpt(writer, line);
                return self.unknown_recipients >= max_unknown_recipients;
            },
            .DATA => try self.handleData(writer),
            .BDAT => {
                if (try self.handleBDAT(writer, line)) return true;
            },
            .RSET => try self.handleRset(writer),
            .NOOP => try self.sendResponse(writer, 250, "OK", null),
            .QUIT => {
                try self.sendResponse(writer, 221, self.config.hostname, "Service closing transmission channel");
                return true;
            },
            .AUTH => try self.handleAuth(writer, line),
            .STARTTLS => try self.handleStartTls(writer),
            // RFC 5321 4.5.1 lists VRFY among the commands every server
            // implements; 252 is the answer that confirms nothing about which
            // addresses exist (3.5.3), so it cannot be used to harvest them.
            .VRFY => try self.sendResponse(writer, 252, "2.5.0 Cannot VRFY user, but will accept message and attempt delivery", null),
            // EHLO advertises HELP, so answer it.
            .HELP => try self.sendResponse(writer, 214, "2.0.0 See RFC 5321", null),
            .UNKNOWN => try self.sendResponse(writer, 500, "Syntax error, command unrecognized", null),
        }

        return false;
    }

    /// Trying one name after another is how addresses are harvested. Someone
    /// who mistyped a few never notices the limits; a client working through
    /// a list is slowed down and then cut off.
    fn refuseUnknownRecipient(self: *Session, writer: anytype) !void {
        if (!self.authenticated) self.unknown_recipients += 1;
        if (self.unknown_recipients >= max_unknown_recipients) {
            self.logger.logSecurityEvent(self.remote_addr, "Disconnected after too many unknown recipients");
            return self.sendResponse(writer, 421, "4.7.0 Too many unknown recipients, closing connection", null);
        }
        if (self.unknown_recipients > slow_after_unknown_recipients) time_compat.sleepMs(self.unknown_recipient_delay_ms);
        return self.sendResponse(writer, 550, "5.1.1 Recipient address rejected: user unknown", null);
    }

    fn clientPasswordActive(self: *Session) bool {
        const id = self.client_password_id orelse return true;
        const backend = self.auth_backend orelse return false;
        return client_passwords.active(backend.db, id) catch false;
    }

    fn parseCommand(self: *Session, line: []const u8) SMTPCommand {
        _ = self;
        return parseCommandStatic(line);
    }

    pub fn parseCommandStatic(line: []const u8) SMTPCommand {
        if (line.len < 4) return .UNKNOWN;

        const cmd_end = std.mem.indexOfScalar(u8, line, ' ') orelse line.len;
        const cmd_str = line[0..cmd_end];

        if (std.ascii.eqlIgnoreCase(cmd_str, "HELO")) return .HELO;
        if (std.ascii.eqlIgnoreCase(cmd_str, "EHLO")) return .EHLO;
        if (std.ascii.eqlIgnoreCase(cmd_str, "MAIL")) return .MAIL;
        if (std.ascii.eqlIgnoreCase(cmd_str, "RCPT")) return .RCPT;
        if (std.ascii.eqlIgnoreCase(cmd_str, "DATA")) return .DATA;
        if (std.ascii.eqlIgnoreCase(cmd_str, "BDAT")) return .BDAT;
        if (std.ascii.eqlIgnoreCase(cmd_str, "RSET")) return .RSET;
        if (std.ascii.eqlIgnoreCase(cmd_str, "NOOP")) return .NOOP;
        if (std.ascii.eqlIgnoreCase(cmd_str, "QUIT")) return .QUIT;
        if (std.ascii.eqlIgnoreCase(cmd_str, "AUTH")) return .AUTH;
        if (std.ascii.eqlIgnoreCase(cmd_str, "STARTTLS")) return .STARTTLS;
        if (std.ascii.eqlIgnoreCase(cmd_str, "VRFY")) return .VRFY;
        if (std.ascii.eqlIgnoreCase(cmd_str, "HELP")) return .HELP;

        return .UNKNOWN;
    }

    fn handleHelo(self: *Session, writer: anytype, line: []const u8) !void {
        if (line.len < 6) {
            try self.sendResponse(writer, 501, "Syntax: HELO hostname", null);
            return;
        }

        const hostname = std.mem.trim(u8, line[5..], " \t");
        const owned_hostname = try self.allocator.dupe(u8, hostname);
        if (self.client_hostname) |old| self.allocator.free(old);
        self.client_hostname = owned_hostname;
        self.resetTransactionState();
        try self.sendResponse(writer, 250, self.config.hostname, null);
    }

    fn handleEhlo(self: *Session, writer: anytype, line: []const u8) !void {
        if (line.len < 6) {
            try self.sendResponse(writer, 501, "Syntax: EHLO hostname", null);
            return;
        }

        const hostname = std.mem.trim(u8, line[5..], " \t");
        const owned_hostname = try self.allocator.dupe(u8, hostname);
        if (self.client_hostname) |old| self.allocator.free(old);
        self.client_hostname = owned_hostname;
        self.resetTransactionState();

        // Send EHLO response with extensions
        var ehlo_buf: [256]u8 = undefined;
        const ehlo_line = try std.fmt.bufPrint(&ehlo_buf, "250-{s}\r\n", .{self.config.hostname});
        _ = try self.conn_wrapper.write(ehlo_line);

        // Advertise SIZE extension with max message size
        const size_line = try std.fmt.bufPrint(&ehlo_buf, "250-SIZE {d}\r\n", .{self.config.max_message_size});
        _ = try self.conn_wrapper.write(size_line);

        _ = try self.conn_wrapper.write("250-8BITMIME\r\n");
        _ = try self.conn_wrapper.write("250-PIPELINING\r\n");
        _ = try self.conn_wrapper.write("250-CHUNKING\r\n");

        // Only advertise AUTH over an encrypted channel when TLS is required for
        // auth, so credentials are never solicited in cleartext.
        if (self.config.enable_auth and (self.conn_wrapper.using_tls or !(self.config.require_tls_for_auth or self.config.require_tls))) {
            _ = try self.conn_wrapper.write("250-AUTH PLAIN LOGIN\r\n");
        }

        // RFC 3207 §4.2: a server MUST NOT advertise STARTTLS once TLS is active.
        if (self.config.enable_tls and !self.conn_wrapper.using_tls) {
            _ = try self.conn_wrapper.write("250-STARTTLS\r\n");
        }

        _ = try self.conn_wrapper.write("250 HELP\r\n");
    }

    fn maySendAs(self: *Session, address: []const u8) !bool {
        const identity = self.authenticated_username orelse return false;
        if (std.ascii.eqlIgnoreCase(identity, address)) return true;
        if (self.config.requiresFullMailbox(address)) return false;
        const backend = self.auth_backend orelse return false;
        var user = backend.db.getUserByUsername(identity) catch return false;
        defer user.deinit(backend.db.allocator);
        if (std.ascii.eqlIgnoreCase(user.email, address)) return true;
        // An exact isolated account owns its address even when a legacy
        // account happens to share its local part.
        if (try backend.db.userExists(address)) return false;
        // Legacy accounts use a bare username across the hosted domains.
        if (std.mem.indexOfScalar(u8, identity, '@') == null) {
            if (std.mem.indexOfScalar(u8, address, '@')) |at| {
                return self.config.isLocalDomain(address[at + 1 ..]) and std.ascii.eqlIgnoreCase(identity, address[0..at]);
            }
        }
        return false;
    }

    fn chargeMessageQuota(self: *Session) !bool {
        if (self.message_quota_charged) return true;
        if (!try self.rate_limiter.checkAndIncrement(self.remote_addr)) return false;
        if (self.authenticated_username) |identity| {
            if (!try self.rate_limiter.checkAndIncrementUser(identity)) return false;
        }
        self.message_quota_charged = true;
        return true;
    }

    fn handleMail(self: *Session, writer: anytype, line: []const u8) !void {
        if (self.state != .Greeted and self.state != .Authenticated) {
            try self.sendResponse(writer, 503, "Bad sequence of commands", null);
            return;
        }

        if (self.config.require_tls and !self.conn_wrapper.using_tls) {
            try self.sendResponse(writer, 530, "Must issue STARTTLS first", null);
            return;
        }
        if (self.submission and self.config.enable_auth and !self.authenticated) {
            try self.sendResponse(writer, 530, "Authentication required", null);
            return;
        }

        // Parse MAIL FROM:<address> (case-insensitive for FROM:)
        var upper_buf: [512]u8 = undefined;
        const upper_len = @min(line.len, upper_buf.len);
        for (line[0..upper_len], 0..) |c, i| {
            upper_buf[i] = std.ascii.toUpper(c);
        }
        const from_start = std.mem.indexOf(u8, upper_buf[0..upper_len], "FROM:") orelse {
            try self.sendResponse(writer, 501, "Syntax: MAIL FROM:<address>", null);
            return;
        };

        const addr_part = line[from_start + 5 ..];

        // Parse address and optional SIZE parameter
        // Format: MAIL FROM:<address> [SIZE=size]
        var addr: []const u8 = undefined;
        var declared_size: ?usize = null;

        // First extract the address between < and >
        const addr_start = std.mem.indexOf(u8, addr_part, "<");
        const addr_end = std.mem.indexOf(u8, addr_part, ">");

        var size_overflow = false;
        if (addr_start != null and addr_end != null and addr_end.? > addr_start.?) {
            addr = addr_part[addr_start.? + 1 .. addr_end.?];

            // Check for SIZE parameter after the address (case-insensitive)
            const after_addr = addr_part[addr_end.? + 1 ..];
            var params = std.mem.tokenizeAny(u8, after_addr, " \t");
            while (params.next()) |param| {
                if (param.len > 5 and std.ascii.eqlIgnoreCase(param[0..5], "SIZE=")) {
                    const size_str = param[5..];
                    var size_end: usize = 0;
                    while (size_end < size_str.len and std.ascii.isDigit(size_str[size_end])) {
                        size_end += 1;
                    }
                    if (size_end > 0) {
                        if (size_end > 15) {
                            size_overflow = true;
                        } else {
                            declared_size = std.fmt.parseInt(usize, size_str[0..size_end], 10) catch {
                                size_overflow = true;
                                break;
                            };
                        }
                    }
                }
            }
        } else {
            // Fallback: trim the whole thing
            addr = std.mem.trim(u8, addr_part, " \t<>");
            // Still check for SIZE (case-insensitive)
            if (std.mem.indexOf(u8, addr, " ")) |space_pos| {
                const rest = addr[space_pos..];
                addr = addr[0..space_pos];
                var params = std.mem.tokenizeAny(u8, rest, " \t");
                while (params.next()) |param| {
                    if (param.len > 5 and std.ascii.eqlIgnoreCase(param[0..5], "SIZE=")) {
                        const size_str = param[5..];
                        var size_end: usize = 0;
                        while (size_end < size_str.len and std.ascii.isDigit(size_str[size_end])) {
                            size_end += 1;
                        }
                        if (size_end > 0) {
                            if (size_end > 15) {
                                size_overflow = true;
                            } else {
                                declared_size = std.fmt.parseInt(usize, size_str[0..size_end], 10) catch {
                                    size_overflow = true;
                                    break;
                                };
                            }
                        }
                    }
                }
            }
        }

        // `MAIL FROM:<>` is the null reverse-path (RFC 5321 4.5.5): bounces,
        // delivery reports and auto-replies are sent from it, and a server has
        // to take it or those notices never arrive. Only a missing address is
        // a syntax error. An empty sender is safe downstream: the relay check
        // still confines unauthenticated mail to local domains, and the DSN
        // path bounces only to an address with a local domain, never to <>.
        if (addr.len == 0 and !isNullReversePath(addr_part)) {
            try self.sendResponse(writer, 501, "Invalid sender address", null);
            return;
        }

        if (addr.len > 0) {
            if (!isValidEnvelopeAddress(addr, false)) {
                try self.sendResponse(writer, 501, "Invalid sender address", null);
                return;
            }
        }

        if (self.authenticated and addr.len > 0 and !try self.maySendAs(addr)) {
            try self.sendResponse(writer, 553, "5.7.1 Sender address is not authorized for this account", null);
            return;
        }

        // Validate declared size against max message size
        if (size_overflow or (declared_size != null and declared_size.? > self.config.max_message_size)) {
            try self.sendResponse(writer, 552, "Message size exceeds fixed maximum message size", null);
            self.logger.logSecurityEvent(self.remote_addr, "Message size too large");
            return;
        }

        if (self.mail_from) |old| {
            self.allocator.free(old);
        }
        self.mail_from = try self.allocator.dupe(u8, addr);
        self.spf_greylist_pass = null; // new sender, new SPF verdict

        self.state = .MailFrom;
        try self.sendResponse(writer, 250, "OK", null);
    }

    fn handleRcpt(self: *Session, writer: anytype, line: []const u8) !void {
        if (self.state != .MailFrom and self.state != .RcptTo) {
            try self.sendResponse(writer, 503, "Bad sequence of commands", null);
            return;
        }

        // Check max recipients limit
        if (self.rcpt_to.items.len >= self.config.max_recipients) {
            self.logger.logSecurityEvent(self.remote_addr, "Max recipients limit exceeded");
            try self.sendResponse(writer, 452, "Too many recipients", null);
            return;
        }

        // Parse RCPT TO:<address> (case-insensitive for TO:)
        var rcpt_upper_buf: [512]u8 = undefined;
        const rcpt_upper_len = @min(line.len, rcpt_upper_buf.len);
        for (line[0..rcpt_upper_len], 0..) |c, i| {
            rcpt_upper_buf[i] = std.ascii.toUpper(c);
        }
        const to_start = std.mem.indexOf(u8, rcpt_upper_buf[0..rcpt_upper_len], "TO:") orelse {
            try self.sendResponse(writer, 501, "Syntax: RCPT TO:<address>", null);
            return;
        };

        const addr_part = line[to_start + 3 ..];
        const rcpt_start = std.mem.indexOfScalar(u8, addr_part, '<');
        const rcpt_end = std.mem.indexOfScalar(u8, addr_part, '>');
        var addr: []const u8 = undefined;
        if (rcpt_start != null and rcpt_end != null and rcpt_end.? > rcpt_start.?) {
            // Strip any trailing ESMTP parameters (e.g. NOTIFY=FAILURE, ORCPT=...)
            addr = addr_part[rcpt_start.? + 1 .. rcpt_end.?];
        } else {
            addr = std.mem.trim(u8, addr_part, " \t<>");
            if (std.mem.indexOfAny(u8, addr, " \t")) |space_pos| {
                addr = addr[0..space_pos];
            }
        }

        if (addr.len == 0) {
            try self.sendResponse(writer, 501, "Invalid recipient address", null);
            return;
        }

        if (!isValidEnvelopeAddress(addr, true)) {
            try self.sendResponse(writer, 501, "Invalid recipient address", null);
            return;
        }

        // Bare `postmaster` is always local per RFC 5321 §4.5.1; all other
        // recipients must carry `@domain` and match a configured local domain.
        const is_local = if (std.mem.indexOf(u8, addr, "@")) |at_pos|
            self.config.isLocalDomain(addr[at_pos + 1 ..])
        else
            std.ascii.eqlIgnoreCase(addr, "postmaster");

        // A local recipient names a directory. Elsewhere "/" and ":" are
        // ordinary, and forwarding services put them in return addresses.
        if (is_local) maildir_path.validate(addr) catch {
            try self.sendResponse(writer, 501, "Invalid recipient address", null);
            return;
        };

        // Prevent open relay: unauthenticated clients can only send to local domain.
        // The no-'@' case above must be rejected here — otherwise it would bypass
        // the local-domain check.
        if (!self.authenticated and !is_local) {
            self.logger.logSecurityEvent(self.remote_addr, "Relay access denied for unauthenticated sender");
            try self.sendResponse(writer, 550, "5.7.1 Relay access denied", null);
            return;
        }

        // Refuse a local recipient that has no mailbox, now rather than after
        // the body: accepting it wrote the message into a maildir nobody can
        // open, and the sender never learned. Ahead of greylisting, so a
        // mistyped address fails at once instead of after the retry delay.
        // A trap (`catch_all`) takes every address, and without a user
        // database there is nothing to check against.
        var lower_buf: [320]u8 = undefined;
        const require_full = self.config.requiresFullMailbox(addr);
        if (is_local and !self.config.catch_all and !require_full) {
            if (self.auth_backend) |ab| {
                if (!localRecipientKnown(ab.db, addr, aliases.hasAlias)) {
                    // Mailboxes are stored lowercase, but senders do not always
                    // write addresses that way. Deliver `Hi@Example.com` to
                    // `hi@example.com` rather than refusing it.
                    const lower: ?[]const u8 = if (addr.len <= lower_buf.len)
                        std.ascii.lowerString(&lower_buf, addr)
                    else
                        null;
                    if (lower != null and !std.mem.eql(u8, lower.?, addr) and localRecipientKnown(ab.db, lower.?, aliases.hasAlias)) {
                        addr = lower.?;
                    } else {
                        const safe_addr = sanitizeForLog(addr);
                        self.logger.info("Rejected unknown recipient {s} from {s}", .{ sanitizedSlice(&safe_addr, addr.len), self.remote_addr });
                        return self.refuseUnknownRecipient(writer);
                    }
                }
            }
        }

        const recipient_db = if (self.auth_backend) |ab| ab.db else if (require_full) self.delivery_db else null;
        if (is_local and recipient_db != null) {
            const key = routing.resolveMailbox(self.allocator, recipient_db, &self.config, addr) catch |err|
                return self.sendSaveError(writer, err);
            defer self.allocator.free(key);
            const limits = recipient_db.?.hostedLimits(key) catch {
                try self.sendResponse(writer, 451, "4.3.0 Recipient lookup temporarily unavailable", null);
                return;
            };
            if (limits) |hosted| {
                const refusal: ?anyerror = switch (hosted.accessAt(time_compat.timestamp())) {
                    .full => null,
                    .read_only => error.HostedRecipientReadOnly,
                    .expired => error.HostedRecipientExpired,
                    .disabled => error.HostedRecipientDisabled,
                };
                if (refusal) |err| return self.sendSaveError(writer, err);
            }
        }
        if (is_local and require_full and recipient_db == null) return self.sendSaveError(writer, error.DatabaseUnavailable);

        // Check greylisting if enabled (skip for authenticated users)
        if (self.greylist != null and !self.authenticated) {
            const greylist = self.greylist.?;
            const mail_from = self.mail_from orelse "";
            var allowed = greylist.checkTriplet(self.remote_addr, mail_from, addr) catch |err| blk: {
                // Error checking greylist - allow by default (fail open)
                self.logger.warn("Greylist check error for {s}: {} - allowing", .{ self.remote_addr, err });
                break :blk true;
            };

            // SPF-authorized senders bypass the retry test: a pass proves the
            // connecting IP is a sanctioned MTA for the sender domain, and
            // providers like Gmail retry from a different pool IP each time,
            // so the delay would otherwise never elapse for them.
            if (!allowed and self.spfPassesForCurrentSender()) {
                greylist.markAllowed(self.remote_addr, mail_from, addr) catch |err| {
                    self.logger.warn("Greylist markAllowed error for {s}: {}", .{ self.remote_addr, err });
                };
                const safe_from = sanitizeForLog(mail_from);
                self.logger.info("Greylisting: SPF pass bypass for {s} from {s}", .{ sanitizedSlice(&safe_from, mail_from.len), self.remote_addr });
                allowed = true;
            }

            if (!allowed) {
                const safe_from = sanitizeForLog(mail_from);
                const safe_addr = sanitizeForLog(addr);
                self.logger.info("Greylisting: Temporary reject for {s} -> {s} from {s}", .{ sanitizedSlice(&safe_from, mail_from.len), sanitizedSlice(&safe_addr, addr.len), self.remote_addr });
                try self.sendResponse(writer, 451, "Greylisted - please try again later", null);
                return;
            }
        }

        // Hard-reject IPs on a DNS blocklist before accepting the body (saves
        // bandwidth on botnet floods). Opt-in via SMTP_DNSBL_REJECT; otherwise a
        // listing only contributes to the post-DATA spam score. The verdict is
        // memoized so the later score reuses it. Skipped for authenticated users.
        if (self.config.enable_dnsbl and self.config.dnsbl_reject and !self.authenticated) {
            if (self.dnsblHits() > 0) {
                self.logger.logSecurityEvent(self.remote_addr, "Rejected: IP listed on DNS blocklist");
                try self.sendResponse(writer, 554, "5.7.1 Rejected: your IP is listed on a DNS blocklist", null);
                return;
            }
        }

        for (self.rcpt_to.items) |previous| {
            if (std.ascii.eqlIgnoreCase(addr, previous)) {
                try self.sendResponse(writer, 250, "OK", null);
                return;
            }
        }
        try self.rcpt_to.append(self.allocator, try self.allocator.dupe(u8, addr));

        self.state = .RcptTo;
        try self.sendResponse(writer, 250, "OK", null);
    }

    /// Whether the connecting IP passes SPF for the current MAIL FROM (HELO
    /// identity as RFC 7208 fallback for empty MAIL FROM). Memoized for the
    /// transaction so multi-recipient messages cost one DNS evaluation.
    fn spfPassesForCurrentSender(self: *Session) bool {
        if (self.spf_greylist_pass) |cached| return cached;
        const mail_from = self.mail_from orelse "";
        const helo = self.client_hostname orelse "";
        var spf_v = spf_mod.SPFValidator.init(self.allocator);
        const res = spf_v.validate(self.remote_addr, mail_from, helo) catch spf_mod.SPFResult.temperror;
        const pass = res == .pass;
        self.spf_greylist_pass = pass;
        return pass;
    }

    /// Bind an authenticated submission to an author owned by that account.
    fn authorizeSubmission(self: *Session, message: *std.ArrayList(u8)) !bool {
        if (!self.authenticated) return true;
        if (try submission_headers.author(self.allocator, message.items)) |address| {
            defer self.allocator.free(address);
            if (try self.maySendAs(address)) return true;
            return self.mayRelayAs(address, message.items);
        }
        // Supply the missing required author from an identity already authorized
        // for this account. Never infer it from an untrusted message header.
        var sender = self.mail_from orelse "";
        var owned_sender: ?[]u8 = null;
        defer if (owned_sender) |value| self.allocator.free(value);
        if (sender.len == 0) {
            const identity = self.authenticated_username orelse return false;
            if (std.mem.indexOfScalar(u8, identity, '@') != null) {
                sender = identity;
            } else {
                const backend = self.auth_backend orelse return false;
                var user = backend.db.getUserByUsername(identity) catch return false;
                defer user.deinit(backend.db.allocator);
                owned_sender = try self.allocator.dupe(u8, user.email);
                sender = owned_sender.?;
            }
        }
        if (!submission_headers.validMailbox(sender) or !try self.maySendAs(sender)) return false;
        const header = try std.fmt.allocPrint(self.allocator, "From: <{s}>\n", .{sender});
        defer self.allocator.free(header);
        try message.insertSlice(self.allocator, 0, header);
        return true;
    }

    /// A relay account sending for somebody else's address.
    ///
    /// The account's own word is not enough: it could name any author. What
    /// it has to show is a DKIM signature on this very message that verifies
    /// against a key the author's domain publishes in DNS, with the signing
    /// domain aligned to the author's. Only somebody the domain's owner gave
    /// a key to can produce that, so the domain has authorized the message
    /// whichever account carries it. Checked on the message as submitted,
    /// before this server adds anything to it.
    fn mayRelayAs(self: *Session, address: []const u8, message: []const u8) bool {
        const identity = self.authenticated_username orelse return false;
        if (!self.config.isRelayAccount(identity)) return false;
        const at = std.mem.lastIndexOfScalar(u8, address, '@') orelse return false;
        const author_domain = address[at + 1 ..];

        const split = splitHeadersBody(message);
        var validator = dkim_mod.DKIMValidator.init(self.allocator);
        const check = validator.validateWithDomain(split.headers, split.body) catch {
            self.logger.warn("relay refused: {s} as {s}: the signature could not be checked", .{ identity, address });
            return false;
        };
        defer if (check.domain) |d| self.allocator.free(d);

        const signing_domain = check.domain orelse "";
        if (check.result != .pass or !relayDomainAligned(author_domain, signing_domain)) {
            self.logger.warn("relay refused: {s} as {s}: dkim={s} d={s}", .{ identity, address, check.result.toString(), signing_domain });
            return false;
        }
        self.logger.info("relay accepted: {s} as {s}, signed by {s}", .{ identity, address, signing_domain });
        return true;
    }

    /// Headers every accepted message gets before anything else reads it,
    /// whichever command (DATA or BDAT) carried it.
    ///
    /// A submission without a Message-ID or Date is rejected or penalized by
    /// Gmail and others, so an authenticated client that omitted either gets
    /// one, before DKIM signing so the signature covers it. Then the Received
    /// trace header, on top. Best-effort: a message is never refused over its
    /// trace header.
    fn stampAcceptedMessage(self: *Session, message: *std.ArrayList(u8)) void {
        if (self.authenticated) {
            ensureSubmissionHeaders(self.allocator, message, self.config.hostname) catch {};
        }
        const date = time_compat.formatRfc5322Date(self.allocator, time_compat.timestamp()) catch return;
        defer self.allocator.free(date);
        const single = if (self.rcpt_to.items.len == 1) self.rcpt_to.items[0] else null;
        const received = formatReceivedHeader(
            self.allocator,
            self.client_hostname orelse "",
            self.remote_addr,
            self.config.hostname,
            self.conn_wrapper.using_tls,
            self.authenticated,
            single,
            date,
        ) catch return;
        defer self.allocator.free(received);
        message.insertSlice(self.allocator, 0, received) catch {};
    }

    fn handleData(self: *Session, writer: anytype) !void {
        if (self.state != .RcptTo) {
            try self.sendResponse(writer, 503, "Bad sequence of commands", null);
            return;
        }

        // Check rate limit before accepting message
        const allowed = self.chargeMessageQuota() catch {
            try self.sendResponse(writer, 451, "Internal error checking rate limit", null);
            return;
        };

        if (!allowed) {
            self.logger.logSecurityEvent(self.remote_addr, "Rate limit exceeded");
            try self.sendResponse(writer, 450, "Rate limit exceeded, try again later", null);
            return;
        }

        try self.sendResponse(writer, 354, "Start mail input; end with <CRLF>.<CRLF>", null);

        var message_data: std.ArrayList(u8) = .empty;
        defer message_data.deinit(self.allocator);
        // Pre-allocate to avoid repeated reallocations during message reception
        message_data.ensureTotalCapacity(self.allocator, @min(65536, self.config.max_message_size)) catch {};

        // Start DATA timeout timer
        const data_start_time = time_compat.milliTimestamp();
        const data_timeout_ms = @as(i64, self.config.data_timeout_seconds) * 1000;

        // Whole read-ahead chunks go through the decoder, which copies runs
        // of line content in bulk; no per-byte reads and no line length limit.
        var decoder = DataDecoder.init(self.config.max_message_size);
        while (!decoder.done) {
            // Check if DATA timeout has been exceeded
            const elapsed_ms = time_compat.milliTimestamp() - data_start_time;
            if (elapsed_ms > data_timeout_ms) {
                self.logger.warn("DATA timeout exceeded for {s} after {d}ms", .{ self.remote_addr, elapsed_ms });
                try self.sendResponse(writer, 451, "4.4.2 DATA timeout - message transfer took too long", null);
                return error.DataTimeout;
            }
            const chunk = try self.conn_wrapper.fillBuffered();
            if (chunk.len == 0) {
                // The client went away before <CRLF>.<CRLF>. What arrived is
                // a truncated message, and it was never accepted: drop it.
                self.logger.warn("SMTP: connection from {s} closed during DATA after {d} bytes; message discarded", .{ self.remote_addr, message_data.items.len });
                return;
            }
            const used = try decoder.feed(self.allocator, &message_data, chunk);
            self.conn_wrapper.consumeBuffered(used);
        }

        if (decoder.too_large) {
            self.logger.warn("SMTP: message from {s} over the {d}-byte limit, rejected", .{ self.remote_addr, self.config.max_message_size });
            try self.sendResponse(writer, 552, "5.3.4 Message size exceeds fixed maximum message size", null);
            // The transaction is over; the session is not. No reply beyond
            // the 552 (see resetTransactionState).
            self.resetTransactionState();
            return;
        }

        if (malformedHeaders(message_data.items)) |refusal| {
            try self.sendResponse(writer, 550, refusal, null);
            self.resetTransactionState();
            return;
        }
        if (!(self.authorizeSubmission(&message_data) catch false)) {
            try self.sendResponse(writer, 550, "5.7.1 Message author is not authorized for this account", null);
            self.resetTransactionState();
            return;
        }
        var sent_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer sent_arena.deinit();
        const sent = self.captureSentEvidence(sent_arena.allocator(), message_data.items);
        self.stampAcceptedMessage(&message_data);

        // === Inbound authentication: SPF/DKIM/DMARC/ARC ===
        // Only for unauthenticated (inbound) mail — submission clients are
        // already trusted via AUTH. Records an Authentication-Results header
        // and is advisory unless SMTP_ANTISPAM_ENFORCE is set.
        var to_junk = false;
        var verified_author = self.authenticated;
        if (!self.authenticated) {
            removeUntrustedInboundHeaders(&message_data, self.config.hostname);
        }
        if (shouldRunInboundPipeline(self.authenticated, self.config.antispam_check, self.config.spam_filter_enabled)) {
            const auth_res: InboundAuth = if (self.config.antispam_check)
                self.runInboundAntispam(&message_data)
            else
                .{};
            verified_author = auth_res.verified_author;
            if (auth_res.retry_later) {
                try self.sendResponse(writer, 451, authentication_retry, null);
                self.resetTransactionState();
                return;
            }
            if (self.config.antispam_check and auth_res.reject_policy) {
                try self.sendResponse(writer, 550, "5.7.1 Message rejected by mail authentication policy", null);
                // Reset WITHOUT a response — handleRset() answers the RSET
                // command with 250, and an unsolicited 250 here desyncs the
                // client's response stream by one (QUIT reads 250, 221 queues).
                self.resetTransactionState();
                return;
            }

            // === Content-based spam scoring ===
            // Combines the auth verdicts above with DNSBL/reverse-DNS/HELO and
            // message heuristics. High scores are rejected outright; medium
            // scores are filed into the Junk mailbox; the rest reach the inbox.
            if (self.config.spam_filter_enabled) {
                const report = self.scoreSpam(&message_data, auth_res);
                switch (report.disposition) {
                    .reject => {
                        self.logger.info("Spam rejected from {s} (score {d:.1})", .{ self.remote_addr, report.score });
                        try self.sendResponse(writer, 550, "5.7.1 Message rejected as spam", null);
                        self.resetTransactionState(); // no response — see above
                        return;
                    },
                    .junk => to_junk = true,
                    .accept => {},
                }
            }
        }

        // Save the message. Spam that scored into the Junk band is delivered to
        // the recipient's Junk mailbox instead of the inbox.
        if (!try self.saveScannedMessage(writer, &message_data, to_junk, verified_author, sent)) return;

        const sender_str: []const u8 = self.mail_from orelse "unknown";
        const safe_sender = sanitizeForLog(sender_str);
        self.logger.logMessageReceived(
            sanitizedSlice(&safe_sender, sender_str.len),
            self.rcpt_to.items.len,
            message_data.items.len,
        );

        try self.sendResponse(writer, 250, "OK: Message accepted for delivery", null);

        // Reset envelope/state for the next message — without a reply (the 250
        // above is the only response to this transaction).
        self.resetTransactionState();
    }

    /// Authentication verdicts for an inbound message, plus whether the
    /// sender's own DMARC policy asks us to reject it.
    const InboundAuth = struct {
        spf: spf_mod.SPFResult = .none,
        dkim: dkim_mod.DKIMResult = .neutral,
        dmarc: dmarc_mod.DMARCResult = .none,
        dmarc_policy: dmarc_mod.DMARCPolicy = .none,
        from_header_count: u8 = 0,
        verified_author: bool = false,
        /// True only when enforcement is on AND DMARC failed AND the From
        /// domain publishes p=reject.
        reject_policy: bool = false,
        /// Enforcement is on and the domain asks to reject forgeries, but a
        /// lookup that could clear this message failed for now.
        retry_later: bool = false,
    };

    const authentication_retry = "4.7.0 Sender authentication is temporarily unavailable, try again later";

    /// Run inbound SPF/DKIM/DMARC/ARC on a received message. Inserts an
    /// Authentication-Results header into `message_data`, logs the verdicts, and
    /// returns them so the spam scorer can reuse them without re-validating.
    /// `reject_policy` is set only when the message should be rejected on the
    /// sender's behalf (enforce + DMARC fail + p=reject).
    fn runInboundAntispam(self: *Session, message_data: *std.ArrayList(u8)) InboundAuth {
        const split = splitHeadersBody(message_data.items);
        const headers = split.headers;
        const body = split.body;

        const mail_from = self.mail_from orelse "";
        const helo = self.client_hostname orelse "";
        // A bounce has no sender, so SPF judged the HELO name instead
        // (RFC 7489 §3.1.2), and that is the name to compare the author to.
        const spf_domain = if (mail_from.len == 0) helo else domainOf(mail_from);
        var from_value_buf: [4096]u8 = undefined;
        const several = if (fromHeaderValue(headers, &from_value_buf)) |value| submission_headers.listsSeveralMailboxes(value) else false;
        const from_count = @max(spam_filter.countHeader(headers, "From"), @as(u8, if (several) 2 else 0));
        const author = submission_headers.author(self.allocator, message_data.items) catch null;
        defer if (author) |value| self.allocator.free(value);
        var unfolded_from_buf: [1024]u8 = undefined;
        const from_domain = if (author) |value|
            domainOf(value)
        else
            extractFromDomain(headers, &unfolded_from_buf) orelse spf_domain;

        var spf_v = spf_mod.SPFValidator.init(self.allocator);
        const spf_res = spf_v.validate(self.remote_addr, mail_from, helo) catch spf_mod.SPFResult.temperror;

        var dkim_v = dkim_mod.DKIMValidator.init(self.allocator);
        var dkim_check = dkim_v.validateAllDomains(headers, body) catch
            dkim_mod.DKIMValidator.DKIMAllCheck{ .result = .temperror, .domains = &.{} };
        const dkim_res = dkim_check.result;
        defer dkim_check.deinit(self.allocator);

        var arc_v = arc_mod.ARCValidator.init(self.allocator);
        const arc_res = arc_v.validateChain(headers) catch arc_mod.ARCResult.temperror;

        // DMARC's DKIM alignment checks EVERY verified d= signing domain
        // (RFC 7489 §3.1.1) so dual-signed ESP mail passes when any valid
        // signature aligns with Header-From. Per RFC 7489 §6.6.1, multiple
        // From headers fail DMARC explicitly rather than trusting the first.
        var dmarc_v = dmarc_mod.DMARCValidator.init(self.allocator);
        const dmarc_eval: dmarc_mod.DMARCValidator.DMARCEval = if (from_count > 1)
            .{ .result = .fail, .policy = .none }
        else
            dmarc_v.validateWithPolicyDomains(from_domain, spf_res, spf_domain, dkim_res, dkim_check.domains, dkim_check.undecided) catch
                dmarc_mod.DMARCValidator.DMARCEval{ .result = .temperror };
        const dmarc_res = dmarc_eval.result;

        self.logger.info("inbound auth ip={s} mailfrom_domain={s} header_from={s}: spf={s} dkim={s} dmarc={s} arc={s}", .{ self.remote_addr, spf_domain, from_domain, spf_res.toString(), dkim_res.toString(), dmarc_res.toString(), arc_res.toString() });

        const result = InboundAuth{
            .spf = spf_res,
            .dkim = dkim_res,
            .dmarc = dmarc_res,
            .dmarc_policy = dmarc_eval.policy,
            .from_header_count = from_count,
            .verified_author = from_count == 1 and author != null and dmarc_res == .pass,
            .reject_policy = self.config.antispam_enforce and dmarc_res == .fail and dmarc_eval.policy == .reject,
            .retry_later = self.config.antispam_enforce and dmarc_res == .temperror and dmarc_eval.policy == .reject,
        };

        const ar = std.fmt.allocPrint(self.allocator, "Authentication-Results: {s}; spf={s} smtp.mailfrom={s}; dkim={s}; dmarc={s} header.from={s}; arc={s}\r\n", .{ self.config.hostname, spf_res.toString(), spf_domain, dkim_res.toString(), dmarc_res.toString(), from_domain, arc_res.toString() }) catch return result;
        defer self.allocator.free(ar);
        message_data.insertSlice(self.allocator, 0, ar) catch {};

        return result;
    }

    /// Look up the connecting IP against all DNS blocklists once per session and
    /// memoize the hit count. Fails open (returns 0) on any resolver error.
    fn dnsblHits(self: *Session) u8 {
        if (self.dnsbl_hits_cache) |c| return c;
        var checker = dnsbl_mod.DnsblChecker.init(self.allocator, null);
        const hits = checker.countListings(self.remote_addr) catch 0;
        self.dnsbl_hits_cache = hits;
        return hits;
    }

    /// Score an inbound message for spam, reusing the SPF/DKIM/DMARC verdicts
    /// already computed by runInboundAntispam. Gathers connection-reputation
    /// signals (DNSBL, reverse DNS/FCrDNS, HELO), prepends X-Spam-* headers,
    /// logs the verdict, and returns the report (disposition: accept / junk / reject).
    fn scoreSpam(self: *Session, message_data: *std.ArrayList(u8), auth_res: InboundAuth) spam_filter.Report {
        const mail_from = self.mail_from orelse "";
        const mail_from_dom = domainOf(mail_from);
        const rdns = checkReverseDns(self.allocator, self.remote_addr);
        var signals = spam_filter.Signals{
            .spf = mapSpf(auth_res.spf),
            .dkim = mapDkim(auth_res.dkim),
            .dmarc = mapDmarc(auth_res.dmarc),
            .dmarc_policy = mapDmarcPolicy(auth_res.dmarc_policy),
            .mail_from_domain = if (mail_from_dom.len > 0) mail_from_dom else null,
            .recipient_domain = firstLocalRecipientDomain(self.rcpt_to.items, &self.config),
            .from_header_count = auth_res.from_header_count,
            .no_ptr = rdns.no_ptr,
            .ptr_not_confirmed = rdns.ptr_not_confirmed,
        };
        if (self.config.enable_dnsbl) {
            signals.dnsbl_hits = self.dnsblHits();
        }

        const helo = self.client_hostname orelse "";
        signals.helo_forges_us = helo.len > 0 and std.ascii.eqlIgnoreCase(helo, self.config.hostname);
        if (!signals.helo_forges_us) signals.helo_not_fqdn = heloNotFqdn(helo);

        const split = splitHeadersBody(message_data.items);
        const headers = split.headers;
        const body = split.body;

        const report = spam_filter.evaluate(signals, headers, body, .{
            .junk = self.config.spam_junk_threshold,
            .reject = self.config.spam_reject_threshold,
        });

        self.logger.info("spam score ip={s} score={d:.1} disposition={s} tests=[{s}]", .{
            self.remote_addr,
            report.score,
            @tagName(report.disposition),
            report.tests(),
        });

        // Prepend X-Spam-* headers so clients and downstream filters can act on
        // the verdict (and so we can debug placement). Best-effort: on OOM we
        // simply skip the headers and keep the original message.
        var hdr_buf: [768]u8 = undefined;
        const flag = if (report.disposition == .accept) "NO" else "YES";
        const spam_headers = std.fmt.bufPrint(&hdr_buf, "X-Spam-Flag: {s}\r\nX-Spam-Score: {d:.1}\r\nX-Spam-Status: {s}, score={d:.1} required={d:.1} tests={s}\r\n", .{
            flag,
            report.score,
            flag,
            report.score,
            self.config.spam_junk_threshold,
            report.tests(),
        }) catch return report;

        message_data.insertSlice(self.allocator, 0, spam_headers) catch {};

        return report;
    }

    fn handleBDAT(self: *Session, writer: anytype, line: []const u8) !bool {
        // Any rejection of a BDAT command must still consume the announced
        // payload (see drainBDAT): the client pipelines the chunk bytes right
        // behind the command, and without the drain they would be parsed as
        // SMTP commands. This is exactly what a greylist 451 at RCPT followed
        // by Gmail's pipelined BDAT used to do to the session.
        if (self.state != .RcptTo and self.state != .Data) {
            const drained = self.chunking_handler.drainBDATComplete(line, &self.conn_wrapper);
            try self.sendResponse(writer, 503, "Bad sequence of commands", null);
            return !drained;
        }

        // Check rate limit before mutating session state so a rejection never
        // leaves the session stuck in .Data with an initialized bdat_session.
        const allowed = self.chargeMessageQuota() catch {
            const drained = self.chunking_handler.drainBDATComplete(line, &self.conn_wrapper);
            try self.sendResponse(writer, 451, "Internal error checking rate limit", null);
            return !drained;
        };

        if (!allowed) {
            self.logger.logSecurityEvent(self.remote_addr, "Rate limit exceeded");
            const drained = self.chunking_handler.drainBDATComplete(line, &self.conn_wrapper);
            try self.sendResponse(writer, 450, "Rate limit exceeded, try again later", null);
            return !drained;
        }

        const now = time_compat.timestamp();
        if (self.bdat_start_time) |started| {
            if (now - started > @as(i64, @intCast(self.config.data_timeout_seconds))) {
                const drained = self.chunking_handler.drainBDATComplete(line, &self.conn_wrapper);
                try self.sendResponse(writer, 421, "4.4.2 DATA transfer timeout exceeded", null);
                self.resetTransactionState();
                return !drained or true;
            }
        }

        // Initialize BDAT session if not already started
        if (self.bdat_session == null) {
            self.bdat_session = chunking.BDATSession.initWithLimit(self.allocator, self.config.max_message_size);
            self.bdat_start_time = now;
            self.state = .Data;
        }

        const bdat_deadline = (self.bdat_start_time orelse now) + @as(i64, @intCast(self.config.data_timeout_seconds));

        // Process BDAT command. On any error other than a cleanly drained
        // ChunkTooLarge, close the session immediately so unread chunk bytes
        // cannot be smuggled/parsed as subsequent SMTP commands.
        const result = self.chunking_handler.handleBDATWithDeadline(line, &self.conn_wrapper, bdat_deadline) catch |err| {
            self.logger.err("BDAT error: {}", .{err});
            var close_session = true;
            if (err == error.ChunkTooLarge) {
                close_session = !self.chunking_handler.drainBDATComplete(line, &self.conn_wrapper);
                try self.sendResponse(writer, 552, "5.3.4 Message size exceeds fixed maximum message size", null);
            } else if (err == error.DataTimeout) {
                try self.sendResponse(writer, 421, "4.4.2 DATA transfer timeout exceeded", null);
            } else {
                try self.sendResponse(writer, 500, "BDAT command failed", null);
            }
            self.resetTransactionState();
            return close_session;
        };

        // Add chunk to session, enforcing the message size across chunks:
        // each chunk is bounded on its own, their sum was not.
        if (self.bdat_session) |*session| {
            if (session.total_size + result.chunk_data.len > self.config.max_message_size) {
                self.chunking_handler.freeChunk(result.chunk_data);
                self.logger.warn("SMTP: BDAT message from {s} over the {d}-byte limit, rejected", .{ self.remote_addr, self.config.max_message_size });
                try self.sendResponse(writer, 552, "5.3.4 Message size exceeds fixed maximum message size", null);
                self.resetTransactionState();
                return false;
            }
            session.addChunk(result.chunk_data, result.is_last) catch |err| {
                self.chunking_handler.freeChunk(result.chunk_data);
                self.logger.err("BDAT session error: {}", .{err});
                try self.sendResponse(writer, 554, "5.3.0 Transaction failed", null);
                self.resetTransactionState();
                return false;
            };
        }

        // If this is the last chunk, process the complete message
        if (result.is_last) {
            if (self.bdat_session) |*session| {
                const message = session.getMessage() catch |err| {
                    try self.sendResponse(writer, 554, "Transaction failed", null);
                    self.logger.err("Failed to get message: {}", .{err});
                    self.resetTransactionState();
                    return false;
                };
                defer self.allocator.free(message);

                // Run the same inbound auth + spam pipeline as the DATA path so
                // CHUNKING can't be used to bypass spam filtering. Work on a
                // mutable copy because the scorer prepends headers.
                var msg_buf: std.ArrayList(u8) = .empty;
                defer msg_buf.deinit(self.allocator);
                var to_junk = false;
                var verified_author = self.authenticated;
                // The same trace and submission headers as the DATA path: a
                // client that submits with CHUNKING used to skip both.
                msg_buf.appendSlice(self.allocator, message) catch {
                    try self.sendResponse(writer, 451, "Temporary message processing failure", null);
                    self.resetTransactionState();
                    return false;
                };
                if (malformedHeaders(msg_buf.items)) |refusal| {
                    try self.sendResponse(writer, 550, refusal, null);
                    self.resetTransactionState();
                    return false;
                }
                if (!(self.authorizeSubmission(&msg_buf) catch false)) {
                    try self.sendResponse(writer, 550, "5.7.1 Message author is not authorized for this account", null);
                    self.resetTransactionState();
                    return false;
                }
                var sent_arena = std.heap.ArenaAllocator.init(self.allocator);
                defer sent_arena.deinit();
                const sent = self.captureSentEvidence(sent_arena.allocator(), msg_buf.items);
                self.stampAcceptedMessage(&msg_buf);
                if (!self.authenticated) {
                    removeUntrustedInboundHeaders(&msg_buf, self.config.hostname);
                }
                if (shouldRunInboundPipeline(
                    self.authenticated,
                    self.config.antispam_check,
                    self.config.spam_filter_enabled,
                )) {
                    const auth_res: InboundAuth = if (self.config.antispam_check)
                        self.runInboundAntispam(&msg_buf)
                    else
                        .{};
                    verified_author = auth_res.verified_author;
                    if (auth_res.retry_later) {
                        try self.sendResponse(writer, 451, authentication_retry, null);
                        self.resetTransactionState();
                        return false;
                    }
                    if (self.config.antispam_check and auth_res.reject_policy) {
                        try self.sendResponse(writer, 550, "5.7.1 Message rejected by mail authentication policy", null);
                        // Full transaction reset (frees the BDAT session and
                        // the envelope) so a follow-up MAIL starts clean.
                        self.resetTransactionState();
                        return false;
                    }
                    if (self.config.spam_filter_enabled) {
                        const report = self.scoreSpam(&msg_buf, auth_res);
                        switch (report.disposition) {
                            .reject => {
                                self.logger.info("Spam rejected from {s} (score {d:.1})", .{ self.remote_addr, report.score });
                                try self.sendResponse(writer, 550, "5.7.1 Message rejected as spam", null);
                                self.resetTransactionState();
                                return false;
                            },
                            .junk => to_junk = true,
                            .accept => {},
                        }
                    }
                }

                if (!try self.saveScannedMessage(writer, &msg_buf, to_junk, verified_author, sent)) return false;

                self.logger.logMessageReceived(
                    self.mail_from orelse "unknown",
                    self.rcpt_to.items.len,
                    message.len,
                );

                try self.sendResponse(writer, 250, "OK: Message accepted for delivery", null);

                // Clean up BDAT session
                var s = session.*;
                s.deinit();
                self.bdat_session = null;

                // Reset envelope/state for the next message — without a reply
                // (the 250 above is the only response to this transaction).
                self.resetTransactionState();
            }
        } else {
            // More chunks expected
            try self.sendResponse(writer, 250, "OK: Chunk accepted", null);
        }
        return false;
    }

    /// Clear the current mail transaction (envelope + any BDAT session) and
    /// return to the post-greeting state, WITHOUT emitting an SMTP reply. RSET
    /// adds its own 250; the post-DATA/post-BDAT cleanup must NOT send a reply
    /// (a second 250 there desyncs strict clients — they read it as the answer
    /// to their next command, e.g. QUIT).
    fn resetTransactionState(self: *Session) void {
        if (self.mail_from) |mf| {
            self.allocator.free(mf);
            self.mail_from = null;
        }

        for (self.rcpt_to.items) |rcpt| {
            self.allocator.free(rcpt);
        }
        self.rcpt_to.clearRetainingCapacity();

        self.spf_greylist_pass = null;
        self.message_quota_charged = false;

        // Reset BDAT session if active
        self.bdat_start_time = null;
        if (self.bdat_session) |*session| {
            var s = session.*;
            s.deinit();
            self.bdat_session = null;
        }

        if (self.authenticated) {
            self.state = .Authenticated;
        } else if (self.client_hostname != null) {
            self.state = .Greeted;
        } else {
            self.state = .Initial;
        }
    }

    fn handleRset(self: *Session, writer: anytype) !void {
        self.resetTransactionState();
        try self.sendResponse(writer, 250, "OK", null);
    }

    fn handleAuth(self: *Session, writer: anytype, line: []const u8) !void {
        if (!self.config.enable_auth) {
            try self.sendResponse(writer, 502, "Command not implemented", null);
            return;
        }

        if (self.state == .Initial) {
            try self.sendResponse(writer, 503, "5.5.1 Send EHLO first", null);
            return;
        }

        // Refuse cleartext AUTH when TLS is required (RFC 3207): credentials
        // must not be sent before STARTTLS / on a non-TLS connection.
        if ((self.config.require_tls_for_auth or self.config.require_tls) and !self.conn_wrapper.using_tls) {
            try self.sendResponse(writer, 538, "Encryption required for requested authentication mechanism", null);
            return;
        }

        if (self.authenticated) {
            try self.sendResponse(writer, 503, "Already authenticated", null);
            return;
        }

        if (self.state == .MailFrom or self.state == .RcptTo or self.state == .Data) {
            try self.sendResponse(writer, 503, "AUTH is not permitted during a mail transaction", null);
            return;
        }

        // Parse AUTH mechanism. Tokenized, so a stray trailing space is not
        // taken for an (empty) initial response.
        var it = std.mem.tokenizeAny(u8, line, " \t");
        _ = it.next(); // Skip AUTH

        const mechanism = it.next() orelse {
            try self.sendResponse(writer, 501, "Syntax: AUTH mechanism [initial-response]", null);
            return;
        };

        // RFC 4954 §4: the response may ride on the AUTH line (the
        // "initial-response"), or, when it does not, the server sends an
        // empty 334 challenge and the client answers on the next line. A
        // lone "=" is an initial response of zero length.
        if (std.ascii.eqlIgnoreCase(mechanism, "PLAIN")) {
            var response_buf: [auth_response_max]u8 = undefined;
            defer std.crypto.secureZero(u8, &response_buf);

            const encoded = if (it.next()) |initial| initial else blk: {
                try self.sendResponse(writer, 334, "", null);
                break :blk (try self.awaitAuthResponse(writer, &response_buf)) orelse return;
            };

            const credentials = auth.decodeBase64Auth(self.allocator, saslPayload(encoded)) catch |err| {
                switch (err) {
                    error.InvalidAuthFormat, error.AuthzidNotPermitted => try self.sendResponse(writer, 535, "Authentication failed", null),
                    error.OutOfMemory => try self.sendResponse(writer, 454, "Temporary authentication failure", null),
                    // Not base64 at all (RFC 4954 §4).
                    else => try self.sendResponse(writer, 501, "Invalid base64 in authentication response", null),
                }
                return;
            };
            defer {
                self.allocator.free(credentials.username);
                std.crypto.secureZero(u8, @constCast(credentials.password));
                self.allocator.free(credentials.password);
            }

            try self.completeAuth(writer, "PLAIN", credentials.username, credentials.password);
        } else if (std.ascii.eqlIgnoreCase(mechanism, "LOGIN")) {
            // AUTH LOGIN: the username, then the password, each answering a
            // 334 challenge. The username may instead come as the initial
            // response ("AUTH LOGIN <b64 username>"), which skips the first
            // challenge.
            var user_line: [auth_response_max]u8 = undefined;
            const username_b64 = if (it.next()) |initial| initial else blk: {
                try self.sendResponse(writer, 334, "VXNlcm5hbWU6", null); // "Username:"
                break :blk (try self.awaitAuthResponse(writer, &user_line)) orelse return;
            };

            var username_buf: [256]u8 = undefined;
            const username = decodeSaslField(&username_buf, saslPayload(username_b64)) orelse {
                try self.sendResponse(writer, 501, "Invalid base64 in authentication response", null);
                return;
            };

            try self.sendResponse(writer, 334, "UGFzc3dvcmQ6", null); // "Password:"

            var password_line: [auth_response_max]u8 = undefined;
            defer std.crypto.secureZero(u8, &password_line);
            const password_b64 = (try self.awaitAuthResponse(writer, &password_line)) orelse return;

            var password_buf: [256]u8 = undefined;
            defer std.crypto.secureZero(u8, &password_buf);
            const password = decodeSaslField(&password_buf, saslPayload(password_b64)) orelse {
                try self.sendResponse(writer, 501, "Invalid base64 in authentication response", null);
                return;
            };

            try self.completeAuth(writer, "LOGIN", username, password);
        } else {
            try self.sendResponse(writer, 504, "Unrecognized authentication type", null);
        }
    }

    /// Longest SASL response line accepted from a client. A PLAIN response
    /// for a 255-byte username and password is under 700 base64 characters.
    const auth_response_max = 2048;

    /// How a client answered a 334 challenge.
    const AuthResponse = union(enum) {
        /// The response, CRLF removed.
        line: []const u8,
        /// "*": the client abandoned the exchange (RFC 4954 §4).
        cancelled,
        /// Longer than `auth_response_max`; the rest of it was discarded.
        too_long,
        /// The connection closed or failed mid-exchange.
        closed,
    };

    /// Read one response line to a 334 challenge into `buf`. It comes off
    /// the same read-ahead buffer the command loop reads from, so a client
    /// that sent its response early loses nothing.
    fn readAuthResponse(self: *Session, buf: []u8) AuthResponse {
        var len: usize = 0;
        var overflow = false;
        while (true) {
            var byte: [1]u8 = undefined;
            const n = self.conn_wrapper.readBuffered(&byte) catch return .closed;
            if (n == 0) return .closed;
            if (byte[0] == '\n') break;
            if (len < buf.len) {
                buf[len] = byte[0];
                len += 1;
            } else overflow = true;
        }
        self.updateActivity();
        if (overflow) return .too_long;

        const line = std.mem.trim(u8, buf[0..len], " \t\r");
        if (std.mem.eql(u8, line, "*")) return .cancelled;
        return .{ .line = line };
    }

    /// Await the client's answer to a 334 challenge, replying for it when
    /// there is none to act on. Null means the exchange is over.
    fn awaitAuthResponse(self: *Session, writer: anytype, buf: []u8) !?[]const u8 {
        switch (self.readAuthResponse(buf)) {
            .line => |line| return line,
            .cancelled => try self.sendResponse(writer, 501, "Authentication cancelled", null),
            .too_long => try self.sendResponse(writer, 500, "Authentication response too long", null),
            .closed => {},
        }
        return null;
    }

    /// Verify a username and password from any mechanism and answer the
    /// client. Fails closed when no auth backend is configured: granting
    /// auth there would make the server an authenticated open relay.
    fn completeAuth(self: *Session, writer: anytype, mechanism: []const u8, username: []const u8, password: []const u8) !void {
        const attempt = (self.rate_limiter.beginAuthAttempt(self.remote_addr) catch null) orelse {
            try self.sendResponse(writer, 454, "Too many authentication attempts, try again later", null);
            return;
        };
        const backend = self.auth_backend orelse {
            self.logger.warn("AUTH {s} attempted but no auth backend is configured; rejecting", .{mechanism});
            try self.sendResponse(writer, 454, "Temporary authentication failure", null);
            return;
        };

        const authenticated = backend.authenticateClient(self.allocator, self.remote_addr, username, password, if (self.conn_wrapper.using_tls) .mail else null) catch {
            try self.sendResponse(writer, 454, "Temporary authentication failure", null);
            return;
        };

        const safe_user = sanitizeForLog(username);
        if (authenticated) |account| {
            const identity = account.username;
            maildir_path.validate(identity) catch |err| {
                self.allocator.free(identity);
                return err;
            };
            if (self.authenticated_username) |old| self.allocator.free(old);
            self.authenticated_username = identity;
            self.client_password_id = account.credential_id;
            self.rate_limiter.finishAuthSuccess(self.remote_addr, attempt);
            self.authenticated = true;
            self.state = .Authenticated;
            self.logger.info("User '{s}' authenticated via {s}", .{ sanitizedSlice(&safe_user, username.len), mechanism });
            try self.sendResponse(writer, 235, "Authentication successful", null);
        } else {
            self.logger.warn("Failed SMTP authentication for {s} from {s}", .{ sanitizedSlice(&safe_user, username.len), self.remote_addr });
            try self.sendResponse(writer, 535, "Authentication failed", null);
        }
    }

    fn handleStartTls(self: *Session, writer: anytype) !void {
        if (!self.config.enable_tls) {
            try self.sendResponse(writer, 454, "TLS not available", null);
            return;
        }

        // Check if already using TLS
        if (self.conn_wrapper.using_tls) {
            try self.sendResponse(writer, 454, "TLS already active", null);
            return;
        }

        // Check if we have TLS context
        if (self.tls_context == null) {
            self.logger.warn("STARTTLS requested but TLS not configured properly", .{});
            try self.sendResponse(writer, 454, "TLS not available", null);
            return;
        }

        // Send ready response before upgrading
        try self.sendResponse(writer, 220, "Ready to start TLS", null);

        self.logger.info("STARTTLS command accepted - starting TLS handshake", .{});

        self.resetForTls();
        try self.doTlsHandshake();

        self.logger.info("TLS upgrade successful - connection now encrypted", .{});
    }

    fn resetForTls(self: *Session) void {
        self.resetTransactionState();
        self.authenticated = false;
        if (self.authenticated_username) |identity| self.allocator.free(identity);
        self.authenticated_username = null;
        self.client_password_id = null;
        if (self.client_hostname) |hostname| self.allocator.free(hostname);
        self.client_hostname = null;
        self.conn_wrapper.read_buf_start = 0;
        self.conn_wrapper.read_buf_end = 0;
        self.state = .Initial;
    }

    /// Perform TLS handshake (shared by STARTTLS and SMTPS implicit TLS)
    fn doTlsHandshake(self: *Session) !void {
        // Reuse the CertKeyPair the TlsContext parsed at startup instead of
        // re-reading cert/key files from disk on every handshake.
        const ctx = self.tls_context.?;
        if (ctx.cert_key_pair == null) {
            self.logger.err("TLS certificate not loaded in context", .{});
            return error.TlsNotConfigured;
        }
        const cert_key = &ctx.cert_key_pair.?;

        // Use non-blocking TLS handshake (matches proven IMAP pattern)
        var server_hs = tls.nonblock.Server.init(.{ .auth = cert_key });

        // Buffers for TLS handshake
        var recv_buf: [tls.input_buffer_len]u8 = undefined;
        var send_buf: [tls.output_buffer_len]u8 = undefined;
        // Seed with any read-ahead bytes (a pipelining client may have sent
        // its ClientHello right behind the STARTTLS command).
        var recv_len: usize = self.conn_wrapper.drainBuffered(recv_buf[0..]);

        // Perform handshake loop: run first, then read if needed (IMAP pattern)
        while (!server_hs.done()) {
            // Run handshake step with whatever data we have
            const result = server_hs.run(recv_buf[0..recv_len], &send_buf) catch |err| {
                self.logger.err("TLS handshake error: {}", .{err});
                return error.TlsHandshakeFailed;
            };

            // Consume processed bytes
            if (result.recv_pos > 0) {
                const remaining = recv_len - result.recv_pos;
                if (remaining > 0) {
                    std.mem.copyForwards(u8, &recv_buf, recv_buf[result.recv_pos..recv_len]);
                }
                recv_len = remaining;
            }

            // Send data to client if any — use a write loop to ensure ALL bytes are sent
            if (result.send.len > 0) {
                var sent: usize = 0;
                while (sent < result.send.len) {
                    const n = self.connection.write(result.send[sent..]) catch |err| {
                        self.logger.debug("TLS handshake write error: {}", .{err});
                        return error.TlsHandshakeFailed;
                    };
                    if (n == 0) {
                        self.logger.debug("TLS handshake: connection closed during write", .{});
                        return error.TlsHandshakeFailed;
                    }
                    sent += n;
                }
            }

            // Read more data from client if handshake not done
            if (!server_hs.done()) {
                const n = self.connection.read(recv_buf[recv_len..]) catch |err| {
                    self.logger.debug("TLS handshake read error: {}", .{err});
                    return error.TlsHandshakeFailed;
                };
                if (n == 0) {
                    self.logger.debug("TLS handshake: connection closed during read", .{});
                    return error.ConnectionClosed;
                }
                recv_len += n;
            }
        }

        const cipher = server_hs.cipher() orelse return error.TlsHandshakeFailed;

        self.logger.info("TLS handshake successful", .{});
        self.conn_wrapper.upgradeWithCipher(cipher);

        // Seed any leftover bytes from the handshake into conn_wrapper's ciphertext buffer
        if (recv_len > 0) {
            if (recv_len <= self.conn_wrapper.ciphertext_accum.len) {
                @memcpy(self.conn_wrapper.ciphertext_accum[0..recv_len], recv_buf[0..recv_len]);
                self.conn_wrapper.ciphertext_len = recv_len;
            }
        }
    }

    /// Perform implicit TLS handshake for SMTPS (port 465).
    /// Called before sending the SMTP banner.
    pub fn performImplicitTls(self: *Session) !void {
        if (self.tls_context == null) {
            self.logger.err("SMTPS: TLS not configured", .{});
            return error.TlsNotConfigured;
        }
        self.logger.debug("SMTPS: Starting implicit TLS handshake", .{});
        try self.doTlsHandshake();
        self.logger.debug("SMTPS: TLS handshake completed", .{});
    }

    /// Sanitize a string by removing CR and LF characters to prevent header injection
    pub fn sanitizeForHeader(input: []const u8, buf: []u8) []const u8 {
        var write_pos: usize = 0;
        for (input) |c| {
            // Skip CR and LF characters
            if (c != '\r' and c != '\n' and write_pos < buf.len) {
                buf[write_pos] = c;
                write_pos += 1;
            }
        }
        return buf[0..write_pos];
    }

    fn sendResponse(self: *Session, writer: anytype, code: u16, message: []const u8, extra: ?[]const u8) !void {
        var response_buf: [1024]u8 = undefined;
        var sanitized_buf: [512]u8 = undefined;

        // Sanitize message to prevent CRLF injection
        const sanitized_message = sanitizeForHeader(message, &sanitized_buf);

        const response = if (extra) |ext| blk: {
            var extra_sanitized_buf: [256]u8 = undefined;
            const sanitized_extra = sanitizeForHeader(ext, &extra_sanitized_buf);
            break :blk try std.fmt.bufPrint(&response_buf, "{d} {s} {s}\r\n", .{ code, sanitized_message, sanitized_extra });
        } else try std.fmt.bufPrint(&response_buf, "{d} {s}\r\n", .{ code, sanitized_message });

        _ = try self.conn_wrapper.write(response);
        _ = writer;
    }

    fn sendSaveError(self: *Session, writer: anytype, err: anyerror) !void {
        const refusal: struct { code: u16, message: []const u8 } = switch (err) {
            error.UnknownLocalMailbox => .{ .code = 550, .message = "5.1.1 Recipient address rejected: user unknown" },
            error.HostedStorageFull => .{ .code = 452, .message = "4.2.2 Recipient mailbox storage is full" },
            error.HostedRecipientDisabled => .{ .code = 550, .message = "5.2.1 Recipient mailbox is disabled" },
            error.HostedRecipientReadOnly => .{ .code = 450, .message = "4.2.1 Recipient mailbox is temporarily read-only" },
            error.HostedRecipientExpired => .{ .code = 550, .message = "5.2.1 Recipient mailbox service ended" },
            error.HostedSenderDisabled => .{ .code = 550, .message = "5.7.1 Sender mailbox is disabled" },
            error.HostedSenderReadOnly => .{ .code = 550, .message = "5.7.1 Sender mailbox is read-only" },
            error.HostedSendingHeld => .{ .code = 550, .message = "5.7.1 Sending is on hold for this mailbox" },
            error.HostedSendingLimit => .{ .code = 452, .message = "4.7.0 Daily recipient allowance exhausted; retry after midnight UTC" },
            else => {
                self.logger.err("Failed to save message: {}", .{err});
                return self.sendResponse(writer, 451, "4.3.0 Temporary storage failure; please retry", null);
            },
        };
        self.logger.info("SMTP message refused by mailbox policy: {}", .{err});
        return self.sendResponse(writer, refusal.code, refusal.message, null);
    }

    fn captureSentEvidence(self: *Session, a: std.mem.Allocator, raw: []const u8) ?smtp_sent.Evidence {
        if (!self.authenticated) return null;
        const db = self.delivery_db orelse return null;
        const user = self.authenticated_username orelse return null;
        return sent_replies.capture(a, db, user, raw, self.rcpt_to.items) catch null;
    }

    /// The final intake step shared by DATA and BDAT LAST. A refusal happens
    /// before mail is published, queued, or charged against a hosted allowance.
    fn saveScannedMessage(self: *Session, writer: anytype, message: *std.ArrayList(u8), to_junk: bool, verified_author: bool, sent: ?smtp_sent.Evidence) !bool {
        if (self.scanner) |scanner| {
            const accepted = self.scanIncoming(writer, scanner, message) catch |err| switch (err) {
                error.OutOfMemory => blk: {
                    self.logger.err("Failed to complete SMTP malware scan: {}", .{err});
                    try self.sendResponse(writer, 451, "4.3.0 Temporary message processing failure", null);
                    break :blk false;
                },
                else => return err,
            };
            if (!accepted) {
                self.resetTransactionState();
                return false;
            }
        }
        if (!self.clientPasswordActive()) {
            try self.sendResponse(writer, 421, "4.7.0 App password is no longer available", null);
            return error.ClientPasswordRevoked;
        }
        self.saveMessage(message.items, to_junk, verified_author, sent) catch |err| {
            try self.sendSaveError(writer, err);
            self.resetTransactionState();
            return false;
        };
        return true;
    }

    fn scanIncoming(self: *Session, writer: anytype, scanner: *clamav.ClamAVScanner, message: *std.ArrayList(u8)) !bool {
        removeScanHeaders(message);
        const verdict = try scanner.scanMessage(message.items);
        defer verdict.deinit(scanner.allocator);
        switch (scanner.disposition(verdict)) {
            .deliver => {
                const header = switch (verdict) {
                    .clean => "X-Virus-Scanned: clean\r\n",
                    .unavailable => "X-Virus-Scanned: unavailable\r\n",
                    .too_large => "X-Virus-Scanned: too-large\r\n",
                    .skipped => "X-Virus-Scanned: skipped\r\n",
                    .infected => unreachable,
                };
                try message.insertSlice(self.allocator, 0, header);
                return true;
            },
            .tempfail => try self.sendResponse(writer, 451, "4.7.0 Malware scanner unavailable; please retry", null),
            .reject => switch (verdict) {
                .infected => |name| {
                    var buf: [255]u8 = undefined;
                    const signature = clamav.safeSignature(name, &buf);
                    self.logger.warn("SMTP malware rejected from {s}: {s}", .{ self.remote_addr, signature });
                    try self.sendResponse(writer, 554, "5.7.1 Message rejected by malware scanner:", signature);
                },
                .too_large => try self.sendResponse(writer, 552, "5.3.4 Message exceeds scanner size limit", null),
                else => unreachable,
            },
        }
        return false;
    }

    fn saveMessage(self: *Session, data: []const u8, to_junk: bool, verified_author: bool, sent: ?smtp_sent.Evidence) !void {
        const db = self.delivery_db orelse return error.DatabaseUnavailable;
        const sender = self.mail_from orelse "";
        const id = routing.newId();
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const folder = if (to_junk) self.config.junkFolder() else "new";
        const identity = try routing.SenderIdentity.fromHeaders(a, data, verified_author);
        {
            db.lockMailboxes();
            defer db.unlockMailboxes();
            var plan: routing.Plan = .{
                .allocator = a,
                .db = db,
                .bytes = data.len,
                .raw = data,
                .junk_folder = self.config.junkFolder(),
                .automatic_category = if (identity.verified and !to_junk) routing.categories.classify(data) else null,
            };
            for (self.rcpt_to.items) |recipient| {
                if (routing.isLocal(recipient, self.config.hostname, &self.config)) {
                    const mailbox = try routing.resolveMailbox(a, db, &self.config, recipient);
                    var target: routing.Target = .{ .recipient = recipient, .mailbox = mailbox, .folder = folder };
                    try plan.classify(&target, identity);
                    try plan.addLocal(target);
                } else {
                    try plan.add(.{ .recipient = recipient });
                }
            }
            const primary_count = plan.targets.items.len;
            for (0..primary_count) |index| {
                const target = plan.targets.items[index];
                if (target.mailbox.len > 0 and target.forward_allowed) try plan.forward(index, sender, self.config.hostname, &self.config, identity, target.recipient);
            }
            const now = time_compat.timestamp();
            try plan.vacationReplies(primary_count, sender, self.config.hostname, &self.config, identity, now);
            try plan.applyMailboxRules(identity, 0);
            const parent = blk: {
                const proof = sent orelse break :blk null;
                const user = self.authenticated_username orelse break :blk null;
                break :blk sent_replies.source(a, db, user, proof.parent, self.rcpt_to.items, plan.junk_folder) catch null;
            };
            try db.acceptDelivery(.{
                .id = &id,
                .from = sender,
                .author = identity.author,
                .verified_author = identity.verified,
                .notification_origin = self.remote_addr,
                .mime = data,
                .accepted_at = now,
                .accepted_ms = time_compat.milliTimestamp(),
                .targets = plan.targets.items,
                .sender = self.authenticated_username,
                .counts_as_incoming = sender.len > 0,
                .charge_recipients = self.rcpt_to.items.len,
                .team_reply_submission = parent,
                .smtp_sent_proof = if (parent != null) .{ .wire_id = sent.?.wire_id, .digest = sent.?.digest } else null,
            });
        }
        routing.publish(self.allocator, db, &id);
    }
};

test "Received header: from, by, with and for, per RFC 5321 4.4" {
    const a = std.testing.allocator;
    const hdr = try formatReceivedHeader(a, "mail.stacksjs.com", "178.105.248.188", "mail.stacksjs.com", true, true, "chris@example.com", "Tue, 29 Sep 2026 16:39:46 +0000");
    defer a.free(hdr);
    try std.testing.expectEqualStrings(
        "Received: from mail.stacksjs.com ([178.105.248.188])\r\n\tby mail.stacksjs.com with ESMTPSA\r\n\tfor <chris@example.com>;\r\n\tTue, 29 Sep 2026 16:39:46 +0000\r\n",
        hdr,
    );
}

test "Received header: protocol keyword follows TLS and auth (RFC 3848)" {
    try std.testing.expectEqualStrings("ESMTP", receivedProtocol(false, false));
    try std.testing.expectEqualStrings("ESMTPS", receivedProtocol(true, false));
    try std.testing.expectEqualStrings("ESMTPA", receivedProtocol(false, true));
    try std.testing.expectEqualStrings("ESMTPSA", receivedProtocol(true, true));
}

test "Received header: a HELO cannot inject a header, and several recipients stay private" {
    const a = std.testing.allocator;
    const hdr = try formatReceivedHeader(a, "evil\r\nBcc: victim@example.com", "10.0.0.1", "mx.local", false, false, null, "Tue, 29 Sep 2026 16:39:46 +0000");
    defer a.free(hdr);
    // One header: the only line breaks are the header's own CRLF folds.
    try std.testing.expect(std.mem.indexOf(u8, hdr, "\nBcc:") == null);
    try std.testing.expect(std.mem.indexOf(u8, hdr, "for <") == null);
    try std.testing.expect(std.mem.startsWith(u8, hdr, "Received: from evilBcc:victim@example.com ([10.0.0.1])\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, hdr, "\r\n"));

    const blank = try formatReceivedHeader(a, "", "", "mx.local", false, false, null, "d");
    defer a.free(blank);
    try std.testing.expect(std.mem.startsWith(u8, blank, "Received: from unknown ([unknown])\r\n"));
}

/// A real SMTP Session on one end of a socketpair, in a scratch directory (the
/// session resolves `mail/...` against the working directory). The client
/// script is written up front, then the session runs until QUIT or EOF, so the
/// tests see the exact bytes a client would, split wherever the kernel splits
/// them.
const SmtpTestHarness = struct {
    allocator: std.mem.Allocator,
    root: []u8,
    prev_cwd: [4096]u8 = undefined,
    prev_cwd_len: usize = 0,
    log: logger.Logger,
    rate_limiter: security.RateLimiter,
    delivery_db: database.Database,
    peer: c_int,
    session: Session,

    const domain = "test.local";
    const user = "uplink";

    fn create(allocator: std.mem.Allocator, max_message_size: usize) !*SmtpTestHarness {
        const h = try allocator.create(SmtpTestHarness);
        errdefer allocator.destroy(h);
        h.allocator = allocator;

        var rnd: [8]u8 = undefined;
        io_compat.randomBytes(&rnd);
        h.root = try std.fmt.allocPrint(allocator, "/tmp/mail-smtp-test-{x}", .{std.mem.readInt(u64, &rnd, .little)});
        try fs_compat.cwd().makePath(h.root);
        const cwd_ptr = std.c.getcwd(&h.prev_cwd, h.prev_cwd.len) orelse return error.GetCwdFailed;
        h.prev_cwd_len = std.mem.len(@as([*:0]u8, @ptrCast(cwd_ptr)));
        const root_z = try allocator.dupeSentinel(u8, h.root, 0);
        defer allocator.free(root_z);
        if (std.c.chdir(root_z.ptr) != 0) return error.ChdirFailed;

        h.log = try logger.Logger.init(allocator, .critical, null);
        h.rate_limiter = security.RateLimiter.init(allocator, 60, 1000, 1000, 3600);
        h.delivery_db = try database.Database.init(allocator, ":memory:");
        errdefer h.delivery_db.deinit();

        var fds: [2]c_int = undefined;
        if (std.c.socketpair(std.posix.AF.UNIX, @intCast(@as(u32, std.posix.SOCK.STREAM)), 0, &fds) != 0) return error.SocketPairFailed;
        // Room for a whole client script in flight: it is written before the
        // session starts reading.
        const bufsize: c_int = 1 << 20;
        _ = std.c.setsockopt(fds[1], std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, std.mem.asBytes(&bufsize), @sizeOf(c_int));
        _ = std.c.setsockopt(fds[0], std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&bufsize), @sizeOf(c_int));
        h.peer = fds[1];

        const cfg = config.Config{
            .host = "127.0.0.1",
            .port = 25,
            .max_connections = 10,
            .enable_tls = false,
            .tls_cert_path = null,
            .tls_key_path = null,
            .enable_auth = false,
            .max_message_size = max_message_size,
            .timeout_seconds = 60,
            .data_timeout_seconds = 60,
            .command_timeout_seconds = 60,
            .greeting_timeout_seconds = 60,
            .rate_limit_per_ip = 1000,
            .rate_limit_per_user = 1000,
            .rate_limit_cleanup_interval = 3600,
            .max_recipients = 10,
            .hostname = "mail." ++ domain,
            .webhook_url = null,
            .webhook_enabled = false,
            .enable_dnsbl = false,
            .enable_greylist = false,
            .enable_tracing = false,
            .tracing_service_name = "test",
            .enable_json_logging = false,
            // No DNS from a unit test.
            .antispam_check = false,
            .spam_filter_enabled = false,
        };
        h.session = try Session.init(allocator, .{ .fd = fds[0] }, cfg, &h.log, "127.0.0.1", &h.rate_limiter, null, null, null);
        h.session.delivery_db = &h.delivery_db;
        return h;
    }

    fn destroy(h: *SmtpTestHarness) void {
        const allocator = h.allocator;
        _ = std.c.close(h.session.connection.fd);
        h.session.deinit();
        h.delivery_db.deinit();
        _ = std.c.close(h.peer);
        h.rate_limiter.deinit();
        h.log.deinit();
        h.prev_cwd[h.prev_cwd_len] = 0;
        _ = std.c.chdir(@ptrCast(&h.prev_cwd));
        fs_compat.cwd().deleteTree(h.root) catch {};
        allocator.free(h.root);
        allocator.destroy(h);
    }

    /// Send `script` as the client (then half-close), run the session to
    /// completion, and return everything the server said.
    fn converse(h: *SmtpTestHarness, script: []const u8) ![]u8 {
        var off: usize = 0;
        while (off < script.len) {
            const n = std.c.write(h.peer, script[off..].ptr, script.len - off);
            if (n <= 0) return error.WriteFailed;
            off += @intCast(n);
        }
        _ = std.c.shutdown(h.peer, std.c.SHUT.WR);

        try h.session.handle();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(h.allocator);
        const flags = std.c.fcntl(h.peer, std.c.F.GETFL, @as(c_int, 0));
        const nonblock: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
        _ = std.c.fcntl(h.peer, std.c.F.SETFL, flags | nonblock);
        var buf: [16384]u8 = undefined;
        while (true) {
            const n = std.c.read(h.peer, &buf, buf.len);
            if (n <= 0) break;
            try out.appendSlice(h.allocator, buf[0..@intCast(n)]);
        }
        return out.toOwnedSlice(h.allocator);
    }

    /// The messages delivered to the test mailbox, oldest first.
    fn delivered(h: *SmtpTestHarness) ![][]u8 {
        const dir = "mail/" ++ user ++ "/new";
        const names = fs_compat.listEmlFiles(h.allocator, dir) catch |err| switch (err) {
            error.FileNotFound => return h.allocator.alloc([]u8, 0),
            else => return err,
        };
        defer {
            for (names) |n| h.allocator.free(n);
            h.allocator.free(names);
        }
        const out = try h.allocator.alloc([]u8, names.len);
        for (names, 0..) |name, i| {
            const path = try std.fmt.allocPrint(h.allocator, "{s}/{s}", .{ dir, name });
            defer h.allocator.free(path);
            out[i] = try fs_compat.readFileAlloc(h.allocator, path);
        }
        return out;
    }

    fn freeDelivered(h: *SmtpTestHarness, messages: [][]u8) void {
        for (messages) |m| h.allocator.free(m);
        h.allocator.free(messages);
    }

    /// The reply codes, in order, one per reply (multi-line replies count once).
    fn replyCodes(replies: []const u8, buf: []u16) []u16 {
        var n: usize = 0;
        var it = std.mem.splitSequence(u8, replies, "\r\n");
        while (it.next()) |line| {
            if (line.len < 4 or line[3] != ' ') continue;
            buf[n] = std.fmt.parseInt(u16, line[0..3], 10) catch continue;
            n += 1;
        }
        return buf[0..n];
    }

    const envelope = "EHLO client.example\r\nMAIL FROM:<sender@example.org>\r\nRCPT TO:<" ++ user ++ "@" ++ domain ++ ">\r\nDATA\r\n";
};

test "SMTP session: a message with a 10,000-character line is delivered intact" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 1 << 20);
    defer h.destroy();

    const long = comptime repeatStr("L", 10_000);
    const replies = try h.converse(SmtpTestHarness.envelope ++
        "Subject: long line\r\n\r\n" ++ long ++ "\r\n..stuffed\r\n.\r\nQUIT\r\n");
    defer a.free(replies);

    var codes_buf: [16]u16 = undefined;
    try std.testing.expectEqualSlices(u16, &.{ 220, 250, 250, 250, 354, 250, 221 }, SmtpTestHarness.replyCodes(replies, &codes_buf));

    const messages = try h.delivered();
    defer h.freeDelivered(messages);
    try std.testing.expectEqual(@as(usize, 1), messages.len);
    try std.testing.expect(std.mem.endsWith(u8, messages[0], "Subject: long line\n\n" ++ long ++ "\n.stuffed\n"));
}

test "SMTP session: an oversize message gets 552 and the session carries on" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 4096);
    defer h.destroy();

    const big = comptime repeatStr(repeatStr("B", 1000) ++ "\r\n", 12);
    // The oversize body, then a second, small transaction on the same
    // connection, pipelined straight behind the first "." as a client would.
    const replies = try h.converse(SmtpTestHarness.envelope ++ big ++ ".\r\n" ++
        "MAIL FROM:<sender@example.org>\r\nRCPT TO:<" ++ SmtpTestHarness.user ++ "@" ++ SmtpTestHarness.domain ++ ">\r\nDATA\r\n" ++
        "Subject: small\r\n\r\nfits\r\n.\r\nQUIT\r\n");
    defer a.free(replies);

    var codes_buf: [16]u16 = undefined;
    try std.testing.expectEqualSlices(u16, &.{ 220, 250, 250, 250, 354, 552, 250, 250, 354, 250, 221 }, SmtpTestHarness.replyCodes(replies, &codes_buf));
    try std.testing.expect(std.mem.indexOf(u8, replies, "552 5.3.4 ") != null);

    const messages = try h.delivered();
    defer h.freeDelivered(messages);
    try std.testing.expectEqual(@as(usize, 1), messages.len);
    try std.testing.expect(std.mem.endsWith(u8, messages[0], "Subject: small\n\nfits\n"));
}

test "SMTP session: an overlong command line is refused, not a dropped connection" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 1 << 20);
    defer h.destroy();

    const replies = try h.converse("EHLO client.example\r\nNOOP " ++ comptime repeatStr("n", 9000) ++ "\r\nNOOP\r\nQUIT\r\n");
    defer a.free(replies);

    var codes_buf: [16]u16 = undefined;
    try std.testing.expectEqualSlices(u16, &.{ 220, 250, 500, 250, 221 }, SmtpTestHarness.replyCodes(replies, &codes_buf));
    try std.testing.expect(std.mem.indexOf(u8, replies, "500 5.5.2 Line too long") != null);
}

test "SMTP session: a connection lost inside DATA delivers nothing" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 1 << 20);
    defer h.destroy();

    // No terminating "." before the client goes away.
    const replies = try h.converse(SmtpTestHarness.envelope ++ "Subject: cut off\r\n\r\npartial\r\n");
    defer a.free(replies);

    const messages = try h.delivered();
    defer h.freeDelivered(messages);
    try std.testing.expectEqual(@as(usize, 0), messages.len);
}

test "SMTP session: BDAT chunks over the message size are refused and the transaction reset" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 4096);
    defer h.destroy();

    const chunk = comptime repeatStr("C", 3000);
    // Two chunks that fit one at a time but not together, then the pipelined
    // LAST chunk, which must not become a message of its own.
    const replies = try h.converse("EHLO client.example\r\nMAIL FROM:<sender@example.org>\r\nRCPT TO:<" ++
        SmtpTestHarness.user ++ "@" ++ SmtpTestHarness.domain ++ ">\r\n" ++
        "BDAT 3000\r\n" ++ chunk ++ "BDAT 3000\r\n" ++ chunk ++ "BDAT 5 LAST\r\ntail\n" ++ "NOOP\r\nQUIT\r\n");
    defer a.free(replies);

    var codes_buf: [16]u16 = undefined;
    try std.testing.expectEqualSlices(u16, &.{ 220, 250, 250, 250, 250, 552, 503, 250, 221 }, SmtpTestHarness.replyCodes(replies, &codes_buf));

    const messages = try h.delivered();
    defer h.freeDelivered(messages);
    try std.testing.expectEqual(@as(usize, 0), messages.len);
}

test "security: Maildir writes reject traversal from recipients and forwards" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 4096);
    defer h.destroy();
    h.session.mail_from = try a.dupe(u8, "sender@example.com");
    try h.session.rcpt_to.append(a, try a.dupe(u8, "../escape@test.local"));
    try std.testing.expectError(error.InvalidMailboxPath, h.session.saveMessage("subject: test\n\nbody", false, false, null));
    var plan: routing.Plan = .{ .allocator = a, .db = h.session.delivery_db.?, .bytes = 4 };
    try std.testing.expectError(error.InvalidMailboxPath, plan.addLocal(.{ .recipient = "../escape@test.local", .mailbox = "../escape", .folder = "new" }));
}

test "security: STARTTLS clears the plaintext envelope identity and buffered commands" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 4096);
    defer h.destroy();
    h.session.mail_from = try a.dupe(u8, "sender@example.com");
    try h.session.rcpt_to.append(a, try a.dupe(u8, "uplink@test.local"));
    h.session.authenticated = true;
    h.session.authenticated_username = try a.dupe(u8, "uplink@test.local");
    h.session.client_hostname = try a.dupe(u8, "plaintext.example");
    h.session.bdat_session = chunking.BDATSession.init(a);
    h.session.conn_wrapper.read_buf_end = 10;
    h.session.resetForTls();
    try std.testing.expect(h.session.mail_from == null);
    try std.testing.expectEqual(@as(usize, 0), h.session.rcpt_to.items.len);
    try std.testing.expect(h.session.bdat_session == null);
    try std.testing.expect(h.session.authenticated_username == null);
    try std.testing.expect(!h.session.authenticated);
    try std.testing.expect(h.session.client_hostname == null);
    try std.testing.expectEqual(@as(usize, 0), h.session.conn_wrapper.read_buf_end);
    try std.testing.expectEqual(SessionState.Initial, h.session.state);
}

test "security: TLS policy suppresses plaintext AUTH and MAIL" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 4096);
    defer h.destroy();
    h.session.config.enable_auth = true;
    h.session.config.require_tls = true;
    const replies = try h.converse("EHLO test\r\nAUTH PLAIN AHVzZXIAcGFzcw==\r\nMAIL FROM:<a@test.local>\r\nQUIT\r\n");
    defer a.free(replies);
    try std.testing.expect(std.mem.indexOf(u8, replies, "250-AUTH") == null);
    try std.testing.expect(std.mem.indexOf(u8, replies, "538 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, replies, "530 ") != null);
}

test "security: SMTP login attempts share a budget across connections" {
    const a = std.testing.allocator;
    var limiter = security.RateLimiter.init(a, 3600, 1000, 1000, 3600);
    defer limiter.deinit();
    limiter.max_auth_attempts = 1;
    for (0..2) |i| {
        const h = try SmtpTestHarness.create(a, 4096);
        defer h.destroy();
        h.session.config.enable_auth = true;
        h.session.rate_limiter = &limiter;
        const replies = try h.converse("EHLO test\r\nAUTH PLAIN AHVzZXIAcGFzcw==\r\nQUIT\r\n");
        defer a.free(replies);
        try std.testing.expectEqual(i == 1, std.mem.indexOf(u8, replies, "Too many authentication attempts") != null);
    }
}

test "security: sender authorization and per-account quotas survive transactions" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 4096);
    defer h.destroy();
    h.session.authenticated = true;
    h.session.authenticated_username = try a.dupe(u8, "uplink@test.local");
    try std.testing.expect(try h.session.maySendAs("uplink@test.local"));
    try std.testing.expect(!try h.session.maySendAs("other@test.local"));
    h.rate_limiter.max_requests_per_user = 1;
    try std.testing.expect(try h.session.chargeMessageQuota());
    try std.testing.expect(try h.session.chargeMessageQuota()); // another BDAT chunk
    h.session.resetTransactionState();
    try std.testing.expectEqual(SessionState.Authenticated, h.session.state);
    try std.testing.expect(!try h.session.chargeMessageQuota());
}

test "security: DATA and BDAT authorize the message author before delivery" {
    const a = std.testing.allocator;
    for ([_][]const u8{ "DATA\r\nFrom: victim@test.local\r\n\r\nbody\r\n.\r\n", "BDAT 33 LAST\r\nFrom: victim@test.local\r\n\r\nbody\r\n" }) |body| {
        const h = try SmtpTestHarness.create(a, 4096);
        defer h.destroy();
        h.session.authenticated = true;
        h.session.authenticated_username = try a.dupe(u8, "attacker@test.local");
        const script = try std.fmt.allocPrint(a, "EHLO test\r\nMAIL FROM:<attacker@test.local>\r\nRCPT TO:<uplink@test.local>\r\n{s}QUIT\r\n", .{body});
        defer a.free(script);
        const replies = try h.converse(script);
        defer a.free(replies);
        try std.testing.expect(std.mem.indexOf(u8, replies, "550 5.7.1 Message author") != null);
    }
}

test "security: DATA and BDAT refuse headers hidden behind a bare CR, and mail loops" {
    const a = std.testing.allocator;
    const forged = "X-Note: a\rFrom: victim@test.local\r\r\r\nFrom: attacker@test.local\r\n\r\nbody\r\n";
    const looping = comptime repeatStr("Received: from a by b\r\n", 101) ++ "From: attacker@test.local\r\n\r\nbody\r\n";
    inline for (.{ .{ forged, "550 5.6.0 " }, .{ looping, "550 5.4.6 " } }) |case| {
        const chunk = comptime std.fmt.comptimePrint("BDAT {d} LAST\r\n", .{case[0].len}) ++ case[0];
        for ([_][]const u8{ "DATA\r\n" ++ case[0] ++ ".\r\n", chunk }) |body| {
            const h = try SmtpTestHarness.create(a, 8192);
            defer h.destroy();
            h.session.authenticated = true;
            h.session.authenticated_username = try a.dupe(u8, "attacker@test.local");
            const script = try std.fmt.allocPrint(a, "EHLO test\r\nMAIL FROM:<attacker@test.local>\r\nRCPT TO:<uplink@test.local>\r\n{s}QUIT\r\n", .{body});
            defer a.free(script);
            const replies = try h.converse(script);
            defer a.free(replies);
            try std.testing.expect(std.mem.indexOf(u8, replies, case[1]) != null);
            const messages = try h.delivered();
            defer h.freeDelivered(messages);
            try std.testing.expectEqual(@as(usize, 0), messages.len);
        }
    }
}

test "security: greetings reset unfinished transactions" {
    const a = std.testing.allocator;
    for ([_][]const u8{ "HELO test\r\nQUIT\r\n", "EHLO test\r\nQUIT\r\n" }) |greeting| {
        const h = try SmtpTestHarness.create(a, 4096);
        defer h.destroy();
        h.session.mail_from = try a.dupe(u8, "sender@test.local");
        try h.session.rcpt_to.append(a, try a.dupe(u8, "uplink@test.local"));
        h.session.bdat_session = chunking.BDATSession.init(a);
        h.session.message_quota_charged = true;
        const replies = try h.converse(greeting);
        defer a.free(replies);
        try std.testing.expect(h.session.mail_from == null);
        try std.testing.expectEqual(@as(usize, 0), h.session.rcpt_to.items.len);
        try std.testing.expect(h.session.bdat_session == null);
        try std.testing.expect(!h.session.message_quota_charged);
    }
}

test "security: legacy sender names cannot claim an isolated mailbox" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 4096);
    defer h.destroy();
    var db = try database.Database.init(a, ":memory:");
    defer db.deinit();
    _ = try db.createUser("info", "unused", "info@test.local");
    _ = try db.createUser("info@tenant.local", "unused", "info@tenant.local");
    var backend = auth.AuthBackend.init(a, &db);
    defer backend.deinit();
    h.session.auth_backend = &backend;
    h.session.config.extra_local_domains = "test.local,tenant.local";
    h.session.authenticated_username = try a.dupe(u8, "info");
    try std.testing.expect(try h.session.maySendAs("info@test.local"));
    try std.testing.expect(!try h.session.maySendAs("info@tenant.local"));
}

test "SMTP session: forwarded senders with a slash or colon are accepted" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 4096);
    defer h.destroy();
    const replies = try h.converse("EHLO client.example\r\nMAIL FROM:<bounce/a:b=user@forwarder.example>\r\nRCPT TO:<../escape@" ++
        SmtpTestHarness.domain ++ ">\r\nQUIT\r\n");
    defer a.free(replies);
    // Only an address that would name a directory here is held to path rules.
    try std.testing.expect(std.mem.indexOf(u8, replies, "Invalid sender address") == null);
    try std.testing.expect(std.mem.indexOf(u8, replies, "501 Invalid recipient address") != null);
    // Not advertised, because addresses outside ASCII are not supported.
    try std.testing.expect(std.mem.indexOf(u8, replies, "SMTPUTF8") == null);
}

test "security: a client guessing recipients is disconnected" {
    const a = std.testing.allocator;
    const h = try SmtpTestHarness.create(a, 4096);
    defer h.destroy();
    var db = try database.Database.init(a, ":memory:");
    defer db.deinit();
    _ = try db.createUser(SmtpTestHarness.user, "unused", SmtpTestHarness.user ++ "@" ++ SmtpTestHarness.domain);
    var backend = auth.AuthBackend.init(a, &db);
    defer backend.deinit();
    h.session.auth_backend = &backend;
    h.session.unknown_recipient_delay_ms = 0;

    var script: std.ArrayList(u8) = .empty;
    defer script.deinit(a);
    try script.appendSlice(a, "EHLO client.example\r\nMAIL FROM:<sender@example.org>\r\n");
    for (0..max_unknown_recipients + 5) |n| {
        const line = try std.fmt.allocPrint(a, "RCPT TO:<guess{d}@" ++ SmtpTestHarness.domain ++ ">\r\n", .{n});
        defer a.free(line);
        try script.appendSlice(a, line);
    }
    const replies = try h.converse(script.items);
    defer a.free(replies);
    try std.testing.expectEqual(@as(usize, max_unknown_recipients - 1), std.mem.count(u8, replies, "550 5.1.1 "));
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, replies, "421 4.7.0 "));
}
