const std = @import("std");
const io_compat = @import("../core/io_compat.zig");
const time_compat = @import("../core/time_compat.zig");
const config = @import("../core/config.zig");
const dkim_sign = @import("../antispam/dkim_sign.zig");
const spf = @import("../antispam/spf.zig");
const dns_cache = @import("../antispam/dns_cache.zig");
const socket_compat = @import("../core/socket_compat.zig");
const smtp_tls = @import("smtp_tls.zig");

/// SMTP I/O transport: either a plain socket fd or a STARTTLS-upgraded stream.
/// Lets the linear SMTP conversation run unchanged over both.
const Transport = union(enum) {
    plain: std.posix.socket_t,
    tls: *smtp_tls.Stream,

    fn writeAll(self: Transport, data: []const u8) !void {
        switch (self) {
            .plain => |fd| try sendAll(fd, data),
            .tls => |s| try s.writeAll(data),
        }
    }

    /// Send a message body, giving up once `limit_ms` has passed. The socket
    /// timeout alone never ends a server that keeps reading a little.
    fn writeWithin(self: Transport, data: []const u8, limit_ms: i64) !void {
        const started = time_compat.milliTimestamp();
        var rest = data;
        while (rest.len > 0) {
            const piece = rest[0..@min(rest.len, 16 * 1024)];
            try self.writeAll(piece);
            rest = rest[piece.len..];
            if (rest.len > 0 and time_compat.milliTimestamp() - started > limit_ms) return error.SocketWriteFailed;
        }
    }

    fn readChunk(self: Transport, buf: []u8) !usize {
        switch (self) {
            .plain => |fd| {
                while (true) {
                    const n = std.c.read(fd, buf.ptr, buf.len);
                    if (n < 0) {
                        const err: std.posix.E = @fromBackingInt(@intCast(std.c._errno().*));
                        if (err == .INTR) continue;
                        return error.SocketReadFailed;
                    }
                    if (n == 0) return error.SocketReadFailed;
                    return @intCast(n);
                }
            },
            .tls => |s| {
                const n = try s.read(buf);
                if (n == 0) return error.SocketReadFailed;
                return n;
            },
        }
    }
};

const reply_limit_ms = 60_000;
/// How long a server may take over everything before the message itself.
const setup_limit_ms = 240_000;
/// How long it may take to read the message: two minutes, and as long as
/// 32 KB a second needs.
fn bodyLimitMs(len: usize) i64 {
    return 120_000 + @as(i64, @intCast(len / 32));
}
/// How long to wait for the verdict on a whole message. Servers scan mail
/// before answering, and hanging up early gets the message delivered twice.
const final_reply_limit_s = 300;
/// Once this has passed, a failed delivery is left to the queue instead of
/// trying the recipient's next mail server.
const failover_limit_ms = 120_000;

/// How to treat a failed delivery.
pub const Failure = enum {
    /// May work later: keep trying for days.
    temporary,
    /// The other side said no, for a reason that may still change (a block
    /// list, a policy). Try a few times, then tell the sender.
    refused,
    /// Cannot work: tell the sender now.
    permanent,
};

pub fn classify(err: anyerror) Failure {
    return switch (err) {
        error.SmtpRecipientRejected, error.RecipientDomainNotFound, error.InvalidAddress => .permanent,
        error.SmtpRefused, error.SesDeliveryFailed => .refused,
        else => .temporary,
    };
}

/// What to tell a person about a failed delivery.
pub fn describe(err: anyerror) []const u8 {
    return switch (err) {
        error.SmtpRecipientRejected => "The recipient's mail server says this address does not accept mail.",
        error.RecipientDomainNotFound => "The part of the address after the @ does not exist.",
        error.InvalidAddress => "The address is not one mail can be sent to.",
        error.SmtpRefused => "The recipient's mail server refused the message.",
        error.SesDeliveryFailed => "Amazon SES did not accept the message.",
        error.SmtpOutcomeUnknown => "The recipient's mail server did not confirm that it accepted the message.",
        error.MxLookupTempFail, error.MxResolutionFailed => "The recipient's mail server could not be found.",
        error.MxConnectFailed => "The recipient's mail server could not be reached.",
        else => "The recipient's mail server did not accept the message.",
    };
}

/// The error for a reply other than the one hoped for.
fn unexpectedReply(code: u16, otherwise: anyerror) anyerror {
    return if (code >= 500) error.SmtpRefused else otherwise;
}

/// Whether another of the recipient's mail servers may be tried. Not after a
/// refusal, and never when this one may already have taken the message.
fn mayTryNextServer(err: anyerror) bool {
    return classify(err) == .temporary and err != error.SmtpOutcomeUnknown;
}

test "a failure decides whether to try again, and where" {
    const t = std.testing;
    try t.expectEqual(error.SmtpRefused, unexpectedReply(554, error.SmtpDataFailed));
    try t.expectEqual(error.SmtpDataFailed, unexpectedReply(451, error.SmtpDataFailed));
    try t.expect(mayTryNextServer(error.MxConnectFailed) and mayTryNextServer(error.SmtpDataFailed));
    for ([_]anyerror{ error.SmtpOutcomeUnknown, error.SmtpRefused, error.SmtpRecipientRejected }) |err|
        try t.expect(!mayTryNextServer(err));
    try t.expectEqual(Failure.temporary, classify(error.SmtpOutcomeUnknown));
    try t.expectEqual(Failure.permanent, classify(error.RecipientDomainNotFound));
}

const SmtpReply = struct {
    code: u16,
    len: usize,
};

/// Read a complete (possibly multi-line) SMTP reply over a Transport.
/// Enforces matching 3-digit codes across continuation lines, rejects replies
/// that overflow `buf`, and rejects unexpected pipelined trailing bytes.
///
/// `ends_ms` is when the server's time for the whole exchange is up.
fn readReply(t: Transport, buf: []u8, ends_ms: i64) !SmtpReply {
    return readReplyWithin(t, buf, @min(reply_limit_ms, ends_ms - time_compat.milliTimestamp()));
}

/// The socket timeout restarts with every byte, so a server that sends its
/// reply a byte at a time also needs an overall limit.
fn readReplyWithin(t: Transport, buf: []u8, limit_ms: i64) !SmtpReply {
    const started = time_compat.milliTimestamp();
    var total: usize = 0;
    var line_start: usize = 0;
    var expected_code: ?u16 = null;
    while (total < buf.len) {
        total += try t.readChunk(buf[total..]);
        if (time_compat.milliTimestamp() - started > limit_ms) return error.SocketReadFailed;
        while (std.mem.indexOfPos(u8, buf[0..total], line_start, "\r\n")) |line_end| {
            const line = buf[line_start..line_end];
            if (line.len < 3) return error.InvalidSmtpReply;
            const code = std.fmt.parseInt(u16, line[0..3], 10) catch return error.InvalidSmtpReply;
            if (code < 200 or code > 599) return error.InvalidSmtpReply;
            if (expected_code) |exp| {
                if (code != exp) return error.InvalidSmtpReply;
            } else {
                expected_code = code;
            }
            line_start = line_end + 2;
            if (line.len == 3 or line[3] == ' ') {
                if (line_start != total) return error.InvalidSmtpReply;
                return .{ .code = code, .len = total };
            }
            if (line[3] != '-') return error.InvalidSmtpReply;
        }
    }
    return error.SmtpReplyTooLong;
}

/// Case-insensitive substring search (for spotting "STARTTLS" in an EHLO reply).
fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

/// Process-wide outbound DKIM signers, selected per-message by the envelope
/// sender's domain so each hosted domain signs with its own key (for DMARC
/// alignment). Built once at startup (before delivery workers spawn) via
/// configureDkim; read-only afterward, so no locking is needed. The first
/// registered signer is the primary fallback for domains without their own key
/// (preserving the legacy single-domain behaviour).
const max_dkim_signers = 32;
var g_dkim_signers: [max_dkim_signers]dkim_sign.Signer = undefined;
var g_dkim_count: usize = 0;

/// Register an outbound DKIM signer for `domain`. `domain`/`selector` must
/// outlive the process (pass env-backed slices). The RSA PEM is parsed and not
/// retained. A duplicate domain or a full table is a configuration error.
pub fn configureDkim(domain: []const u8, selector: []const u8, pem: []const u8) !void {
    if (!isSafeHostname(domain) or !isSafeHostname(selector)) return error.InvalidDkimIdentity;
    if (dkimSignerFor(domain) != null) return error.DuplicateDkimDomain;
    if (g_dkim_count >= max_dkim_signers) return error.TooManyDkimSigners;
    g_dkim_signers[g_dkim_count] = try dkim_sign.Signer.initFromPem(domain, selector, pem);
    g_dkim_count += 1;
}

/// Find the signer registered for `domain` (case-insensitive), if any.
fn dkimSignerFor(domain: []const u8) ?*dkim_sign.Signer {
    var i: usize = 0;
    while (i < g_dkim_count) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(g_dkim_signers[i].domain, domain)) return &g_dkim_signers[i];
    }
    return null;
}

/// Pick the DKIM signer for an envelope sender: the domain's own signer if it
/// has one, else the primary (first-registered) signer, else none.
fn selectDkimSigner(from: []const u8) ?*dkim_sign.Signer {
    const from_domain: []const u8 = if (std.mem.indexOfScalar(u8, from, '@')) |at| from[at + 1 ..] else "";
    if (dkimSignerFor(from_domain)) |s| return s;
    if (g_dkim_count > 0) return &g_dkim_signers[0];
    return null;
}

/// Reject email addresses that contain control characters, whitespace, angle
/// brackets, quotes, backslashes, or parameter delimiters so they cannot inject
/// SMTP envelope parameters (`MAIL FROM:<...>` / `RCPT TO:<...>`) or JSON fields.
pub fn isSafeAddress(addr: []const u8) bool {
    if (addr.len == 0 or addr.len > 320) return false;
    for (addr) |c| {
        if (c <= 0x20 or c == 0x7f) return false;
        if (c == '"' or c == '\\' or c == '<' or c == '>' or c == ',' or c == ';' or c == ':') return false;
    }
    return true;
}

/// Like isSafeAddress, but also permits the empty string for RFC 5321 null
/// reverse-path bounces (`MAIL FROM:<>`).
pub fn isSafeEnvelopeFrom(addr: []const u8) bool {
    return addr.len == 0 or isSafeAddress(addr);
}

/// Validate an MX hostname before using it in a shell command. Only allow
/// characters valid in DNS hostnames ([A-Za-z0-9.-]) to prevent shell
/// injection via the `dig` invocation.
pub fn isSafeHostname(host: []const u8) bool {
    if (host.len == 0 or host.len > 253) return false;
    for (host) |c| {
        const ok = (c >= 'A' and c <= 'Z') or
            (c >= 'a' and c <= 'z') or
            (c >= '0' and c <= '9') or
            c == '.' or c == '-';
        if (!ok) return false;
    }
    return true;
}

/// Normalize a message body for SMTP transmission: convert bare LF/CR line
/// endings to CRLF and re-apply dot-stuffing (RFC 5321 section 4.5.2) by
/// prepending '.' to any line that begins with '.'. The returned buffer is
/// owned by the caller and must be freed with `allocator.free`.
pub fn normalizeForSmtp(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var i: usize = 0;
    var at_line_start = true;
    while (i < data.len) {
        const c = data[i];
        if (c == '\r') {
            // Treat CRLF or bare CR as a line terminator.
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
        // Dot-stuffing: a line starting with '.' gets an extra leading '.'.
        if (at_line_start and c == '.') {
            try out.append(allocator, '.');
        }
        try out.append(allocator, c);
        at_line_start = false;
        i += 1;
    }

    return out.toOwnedSlice(allocator);
}

/// Outbound email delivery with configurable method.
///
/// Supports two delivery methods:
/// - `ses`: Relay through AWS SES (works when outbound port 25 is blocked, e.g., on EC2)
/// - `direct`: Direct MX delivery (requires outbound port 25 access)
///
/// Deliver an email to a remote recipient using the configured method.
pub fn deliverToRemote(
    allocator: std.mem.Allocator,
    from: []const u8,
    to: []const u8,
    message_data: []const u8,
    our_hostname: []const u8,
    delivery_method: config.DeliveryMethod,
    ses_region: []const u8,
    /// Whether this server vouches for the author. False for an outsider's
    /// message passed on by a forwarding rule: whatever From it carries,
    /// it must not leave with this server's DKIM signature.
    sign: bool,
) !void {
    // Reject addresses containing CR/LF/control/quote chars before they are
    // interpolated into SMTP commands or JSON payloads downstream. Allow empty
    // `from` for RFC 5321 null reverse-path bounces (`MAIL FROM:<>`).
    if (!isSafeEnvelopeFrom(from) or !isSafeAddress(to)) {
        std.log.err("Refusing delivery: unsafe characters in envelope address", .{});
        return error.InvalidAddress;
    }

    // Ensure a From:/To: header block exists BEFORE signing. DMARC requires the
    // From header to be covered by the DKIM signature; if we synthesized it
    // afterwards (as deliverDirect/deliverViaSes used to), the From line would
    // be unsigned and DKIM/DMARC alignment would fail at the receiver.
    var with_headers: ?[]u8 = null;
    defer if (with_headers) |m| allocator.free(m);
    var base = message_data;
    if (!hasHeader(message_data, "From:")) {
        if (from.len == 0) {
            with_headers = try std.fmt.allocPrint(allocator, "From: MAILER-DAEMON@{s}\r\nTo: {s}\r\n{s}", .{ our_hostname, to, message_data });
        } else {
            with_headers = try std.fmt.allocPrint(allocator, "From: {s}\r\nTo: {s}\r\n{s}", .{ from, to, message_data });
        }
        base = with_headers.?;
    }

    // Normalize bare LF/CR line endings to CRLF BEFORE DKIM signing so both
    // direct SMTP and AWS SES transmit the exact RFC 5322 bytes that were signed.
    const normalized = try normalizeCrlf(allocator, base);
    defer allocator.free(normalized);
    base = normalized;

    // DKIM-sign with the sender domain's key if configured (best-effort: never
    // block delivery on a sign error).
    var signed: ?[]u8 = null;
    defer if (signed) |s| allocator.free(s);
    var msg = base;
    if (if (sign) selectDkimSigner(from) else null) |signer| {
        if (signer.buildHeader(allocator, base, time_compat.timestamp())) |hdr| {
            defer allocator.free(hdr);
            if (std.mem.concat(allocator, u8, &.{ hdr, base })) |combined| {
                signed = combined;
                msg = combined;
            } else |_| {}
        } else |err| {
            std.log.warn("DKIM signing failed ({s}); sending unsigned", .{@errorName(err)});
        }
    }

    switch (delivery_method) {
        .direct => try deliverDirect(allocator, from, to, msg, our_hostname),
        .ses => {
            if (from.len == 0) {
                const bounce_src = try std.fmt.allocPrint(allocator, "MAILER-DAEMON@{s}", .{our_hostname});
                defer allocator.free(bounce_src);
                try deliverViaSes(allocator, bounce_src, to, msg, ses_region);
            } else {
                try deliverViaSes(allocator, from, to, msg, ses_region);
            }
        },
    }
}

/// Direct SMTP delivery: look up MX records and deliver to the recipient's mail server.
fn deliverDirect(
    allocator: std.mem.Allocator,
    from: []const u8,
    to: []const u8,
    message_data: []const u8,
    our_hostname: []const u8,
) !void {
    // Extract domain from recipient address
    const at_pos = std.mem.indexOf(u8, to, "@") orelse return error.InvalidRecipient;
    const domain = to[at_pos + 1 ..];

    // Look up ordered MX hosts (RFC 5321 §5.1). Transient DNS failures return
    // error.MxLookupTempFail so the queue retries instead of hitting port 25
    // on the domain's web server.
    const mx_hosts = try lookupMxList(allocator, domain);
    defer {
        for (mx_hosts) |h| allocator.free(h);
        allocator.free(mx_hosts);
    }

    // Build the full RFC 5322 message if not already present
    var raw_message: []const u8 = message_data;
    var owned_message: ?[]u8 = null;
    defer if (owned_message) |m| allocator.free(m);

    if (!hasHeader(message_data, "From:")) {
        owned_message = try std.fmt.allocPrint(allocator, "From: {s}\r\nTo: {s}\r\n{s}", .{ from, to, message_data });
        raw_message = owned_message.?;
    }

    var last_err: anyerror = error.MxResolutionFailed;
    const started = time_compat.milliTimestamp();
    for (mx_hosts) |mx_host| {
        if (time_compat.milliTimestamp() - started > failover_limit_ms) break;
        if (!isSafeHostname(mx_host)) {
            std.log.err("Skipping unsafe MX hostname", .{});
            continue;
        }
        std.log.info("Direct delivery to {s} via MX: {s}", .{ to, mx_host });

        // Prefer STARTTLS with opportunistic cleartext retry on TLS handshake failure.
        deliverOnce(allocator, from, to, raw_message, our_hostname, mx_host, true) catch |err| {
            if (err == error.TlsHandshakeFallback) {
                std.log.warn("STARTTLS to {s} failed; retrying delivery in cleartext", .{mx_host});
                deliverOnce(allocator, from, to, raw_message, our_hostname, mx_host, false) catch |err2| {
                    if (!mayTryNextServer(err2)) return err2;
                    last_err = err2;
                    continue;
                };
                return;
            }
            if (!mayTryNextServer(err)) return err;
            last_err = err;
            continue;
        };
        return;
    }
    return last_err;
}

/// Normalize bare LF/CR line endings to CRLF without dot-stuffing, for RFC 5322
/// canonicalization ahead of DKIM signing and SES raw delivery.
///
/// In the header block a bare CR becomes a space, never a line ending: the
/// sender was authorized for the headers as they read before this point, and
/// a new line here would sign and send headers nobody checked.
fn normalizeCrlf(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, data.len + 64);
    var in_headers = true;
    var line_start: usize = 0;
    var i: usize = 0;
    while (i < data.len) : (i += 1) {
        const c = data[i];
        const crlf = c == '\r' and i + 1 < data.len and data[i + 1] == '\n';
        if (c == '\n' or crlf or (c == '\r' and !in_headers)) {
            if (crlf) i += 1;
            if (out.items.len == line_start) in_headers = false;
            try out.appendSlice(allocator, "\r\n");
            line_start = out.items.len;
        } else {
            try out.append(allocator, if (c == '\r') ' ' else c);
        }
    }
    return out.toOwnedSlice(allocator);
}

test "security: a bare CR in a header never becomes a new header line" {
    const a = std.testing.allocator;
    const forged = try normalizeCrlf(a, "X-Note: a\rFrom: ceo@test.local\r\rforged\r\nFrom: me@test.local\n\r\none\rtwo\nthree");
    defer a.free(forged);
    try std.testing.expectEqualStrings("X-Note: a From: ceo@test.local  forged\r\nFrom: me@test.local\r\n\r\none\r\ntwo\r\nthree", forged);
}

/// Reject private, loopback, link-local, CGNAT, multicast, and unspecified
/// IPv4 addresses for outbound direct SMTP to prevent SSRF and self-delivery
/// loops when recipient domains publish hostile MX/A records.
fn isBlockedOutboundIpv4(ip: [4]u8) bool {
    if (privateMxAllowed()) return false;
    return ip[0] == 0 or // 0.0.0.0/8 unspecified
        ip[0] == 10 or // 10.0.0.0/8 RFC 1918
        ip[0] == 127 or // 127.0.0.0/8 loopback
        (ip[0] == 100 and (ip[1] & 0xC0) == 64) or // 100.64.0.0/10 CGNAT
        (ip[0] == 169 and ip[1] == 254) or // 169.254.0.0/16 link-local / IMDS
        (ip[0] == 172 and ip[1] >= 16 and ip[1] <= 31) or // 172.16.0.0/12 RFC 1918
        (ip[0] == 192 and ip[1] == 168) or // 192.168.0.0/16 RFC 1918
        ip[0] >= 224; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
}

fn privateMxAllowed() bool {
    const v = std.c.getenv("SMTP_ALLOW_PRIVATE_MX") orelse return false;
    return std.mem.eql(u8, std.mem.sliceTo(v, 0), "1");
}

/// The same for IPv6: only global unicast addresses (2000::/3), without the
/// ranges in it that are for documentation or carry an IPv4 address inside.
fn isBlockedOutboundIpv6(ip: [16]u8) bool {
    if (privateMxAllowed()) return false;
    return (ip[0] & 0xE0) != 0x20 or
        std.mem.startsWith(u8, &ip, &.{ 0x20, 0x01, 0x0d, 0xb8 }) or // 2001:db8::/32 documentation
        std.mem.startsWith(u8, &ip, &.{ 0x20, 0x01, 0, 0 }) or // 2001::/32 Teredo
        std.mem.startsWith(u8, &ip, &.{ 0x20, 0x02 }); // 2002::/16 6to4
}

test "security: mail never goes to a private IPv6 address" {
    const t = std.testing;
    for ([_][]const u8{ "::", "::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "fe80::1", "fd00::1", "ff02::1", "2001:db8::1", "2001::1", "2002:a00:1::1" }) |text| {
        const address = try socket_compat.Address.parseIp(text, 25);
        try t.expect(address.family == .ipv4 or isBlockedOutboundIpv6(address.addr.ipv6));
    }
    const public = try socket_compat.Address.parseIp("2a00:1450:4001:80b::200e", 25);
    try t.expect(!isBlockedOutboundIpv6(public.addr.ipv6));
}

/// Connect to a receiving server. IPv6 is used only when the server has no
/// IPv4 address at all: many receivers refuse mail over IPv6 from a sender
/// whose reverse DNS or SPF record covers only IPv4.
fn connectOutboundMx(mx_host_z: [:0]const u8, mx_host: []const u8) !std.posix.socket_t {
    return connectOver(.ipv4, mx_host_z, mx_host) catch |err| connectFailure(
        if (err == error.NoAddress) connectOver(.ipv6, mx_host_z, mx_host) else err,
        mx_host,
    );
}

/// Say why no server could be reached, and give the error the queue knows.
fn connectFailure(result: anyerror!std.posix.socket_t, mx_host: []const u8) !std.posix.socket_t {
    return result catch |err| switch (err) {
        error.NoAddress => {
            std.log.err("Failed to resolve MX host {s}", .{mx_host});
            return error.MxResolutionFailed;
        },
        error.PrivateAddress => {
            std.log.err("Refusing delivery to {s}: all resolved MX addresses are private or loopback", .{mx_host});
            return error.MxResolutionFailed;
        },
        else => err,
    };
}

test "a server without an IPv4 address is looked up over IPv6" {
    const t = std.testing;
    try t.expectError(error.NoAddress, connectOver(.ipv4, "::1", "::1"));
    // Found, and refused as an address of this machine.
    try t.expectError(error.PrivateAddress, connectOver(.ipv6, "::1", "::1"));
    try t.expectError(error.PrivateAddress, connectOver(.ipv4, "127.0.0.1", "127.0.0.1"));
}

/// error.NoAddress means the name has no address of this family. A lookup
/// that could not be answered is a failure of its own.
fn connectOver(family: socket_compat.AddressFamily, mx_host_z: [:0]const u8, mx_host: []const u8) !std.posix.socket_t {
    const af: @FieldType(std.c.addrinfo, "family") = if (family == .ipv4) std.posix.AF.INET else std.posix.AF.INET6;
    const hints = std.mem.zeroInit(std.c.addrinfo, .{
        .family = af,
        .socktype = std.posix.SOCK.STREAM,
    });

    var result: ?*std.c.addrinfo = null;
    const gai_ret = std.c.getaddrinfo(mx_host_z.ptr, "25", &hints, &result);
    if (gai_ret == .AGAIN) {
        std.log.warn("Could not look up MX host {s} for now", .{mx_host});
        return error.MxResolutionFailed;
    }
    if (@backingInt(gai_ret) != 0 or result == null) return error.NoAddress;
    defer std.c.freeaddrinfo(result.?);

    var saw_address = false;
    var saw_allowed = false;
    var cur = result;
    while (cur) |entry| : (cur = entry.next) {
        const addr = entry.addr orelse continue;
        switch (family) {
            .ipv4 => {
                if (entry.family != std.posix.AF.INET or entry.addrlen < @sizeOf(std.posix.sockaddr.in)) continue;
                saw_address = true;
                const sin: *const std.posix.sockaddr.in = @ptrCast(@alignCast(addr));
                const ip: [4]u8 = @bitCast(sin.addr);
                if (isBlockedOutboundIpv4(ip)) {
                    std.log.warn("Skipping private/loopback MX IP {d}.{d}.{d}.{d} for {s}", .{ ip[0], ip[1], ip[2], ip[3], mx_host });
                    continue;
                }
            },
            .ipv6 => {
                if (entry.family != std.posix.AF.INET6 or entry.addrlen < @sizeOf(std.posix.sockaddr.in6)) continue;
                saw_address = true;
                const sin6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(addr));
                if (isBlockedOutboundIpv6(sin6.addr)) {
                    std.log.warn("Skipping a private IPv6 address of MX host {s}", .{mx_host});
                    continue;
                }
            },
        }
        saw_allowed = true;

        const sock = socket_compat.openOutbound(family) catch |err| {
            // This machine may have no IPv6 at all.
            if (family == .ipv6) break;
            return err;
        };
        const tv: std.posix.timeval = .{ .sec = 30, .usec = 0 };
        socket_compat.setOption(sock, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
        socket_compat.setOption(sock, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};

        if (std.c.connect(sock, addr, entry.addrlen) == 0) {
            return sock;
        }
        _ = std.c.close(sock);
    }

    if (saw_address and !saw_allowed) return error.PrivateAddress;
    std.log.err("Failed to connect to MX host {s}:25", .{mx_host});
    return error.MxConnectFailed;
}

/// One delivery attempt to `mx_host` on port 25. When `attempt_tls` is set and
/// the server advertises STARTTLS, the connection is upgraded before MAIL FROM.
/// Returns error.TlsHandshakeFallback when STARTTLS was negotiated (server said
/// 220) but the TLS handshake failed, so the caller can retry in cleartext on a
/// fresh connection.
fn deliverOnce(
    allocator: std.mem.Allocator,
    from: []const u8,
    to: []const u8,
    raw_message: []const u8,
    our_hostname: []const u8,
    mx_host: []const u8,
    attempt_tls: bool,
) !void {
    const mx_host_z = try allocator.dupeSentinel(u8, mx_host, 0);
    defer allocator.free(mx_host_z);

    const sock = try connectOutboundMx(mx_host_z, mx_host);
    defer _ = std.c.close(sock);
    return deliverOver(allocator, sock, from, to, raw_message, our_hostname, mx_host, attempt_tls, setup_limit_ms);
}

/// The SMTP conversation of one delivery attempt, over a connected socket.
fn deliverOver(
    allocator: std.mem.Allocator,
    sock: std.posix.socket_t,
    from: []const u8,
    to: []const u8,
    raw_message: []const u8,
    our_hostname: []const u8,
    mx_host: []const u8,
    attempt_tls: bool,
    setup_ms: i64,
) !void {
    if (!isSafeEnvelopeFrom(from) or !isSafeAddress(to) or !isSafeHostname(our_hostname)) {
        return error.InvalidAddress;
    }
    const ends = time_compat.milliTimestamp() + setup_ms;

    // SMTP conversation
    var recv_buf: [4096]u8 = undefined;
    var transport: Transport = .{ .plain = sock };
    var tls_stream: smtp_tls.Stream = undefined;
    var used_tls = false;

    // Read greeting (220)
    const greeting = readReply(transport, &recv_buf, ends) catch return error.SmtpGreetingFailed;
    if (greeting.code != 220) {
        std.log.warn("MX server {s} greeting not 220: {s}", .{ mx_host, recv_buf[0..@min(greeting.len, 100)] });
        return error.SmtpGreetingFailed;
    }

    // EHLO (cleartext) — note whether STARTTLS is on offer.
    const ehlo_len = try ehlo(allocator, transport, our_hostname, &recv_buf, ends);
    const starttls_offered = containsIgnoreCase(recv_buf[0..ehlo_len], "STARTTLS");

    // STARTTLS upgrade (RFC 3207).
    if (attempt_tls and starttls_offered) {
        try transport.writeAll("STARTTLS\r\n");
        const st = readReply(transport, &recv_buf, ends) catch return error.SmtpStartTlsFailed;
        if (st.code == 220) {
            tls_stream = smtp_tls.clientHandshake(socket_compat.Connection{ .fd = sock }, mx_host) catch {
                // We already sent STARTTLS; this socket can't fall back to
                // cleartext. Ask the caller to reconnect plaintext.
                return error.TlsHandshakeFallback;
            };
            transport = .{ .tls = &tls_stream };
            used_tls = true;
            // Re-EHLO over the encrypted channel (the prior EHLO is discarded).
            _ = try ehlo(allocator, transport, our_hostname, &recv_buf, ends);
        } else {
            std.log.warn("STARTTLS refused by {s} after advertising it: {s}", .{ mx_host, recv_buf[0..@min(st.len, 100)] });
            // Continue cleartext on the same connection.
        }
    }

    // MAIL FROM
    {
        const cmd = try std.fmt.allocPrint(allocator, "MAIL FROM:<{s}>\r\n", .{from});
        defer allocator.free(cmd);
        try transport.writeAll(cmd);
        const reply = readReply(transport, &recv_buf, ends) catch return error.SmtpMailFromFailed;
        if (reply.code != 250) {
            std.log.warn("MAIL FROM rejected by {s}: {s}", .{ mx_host, recv_buf[0..@min(reply.len, 100)] });
            return unexpectedReply(reply.code, error.SmtpMailFromFailed);
        }
    }

    // RCPT TO
    {
        const cmd = try std.fmt.allocPrint(allocator, "RCPT TO:<{s}>\r\n", .{to});
        defer allocator.free(cmd);
        try transport.writeAll(cmd);
        const reply = readReply(transport, &recv_buf, ends) catch return error.SmtpRcptToFailed;
        if (reply.code != 250 and reply.code != 251) {
            std.log.warn("RCPT TO rejected by {s}: {s}", .{ mx_host, recv_buf[0..@min(reply.len, 100)] });
            // The address does not exist: no later attempt can change that.
            if (recipientRefusedForGood(recv_buf[0..reply.len])) return error.SmtpRecipientRejected;
            return unexpectedReply(reply.code, error.SmtpRcptToFailed);
        }
    }

    // DATA
    try transport.writeAll("DATA\r\n");
    {
        const reply = readReply(transport, &recv_buf, ends) catch return error.SmtpDataFailed;
        if (reply.code != 354) {
            std.log.warn("DATA rejected by {s}: {s}", .{ mx_host, recv_buf[0..@min(reply.len, 100)] });
            return unexpectedReply(reply.code, error.SmtpDataFailed);
        }
    }

    // Normalize line endings to CRLF and re-apply dot-stuffing before sending
    // the body downstream. The body was reassembled internally with bare LF
    // and without transparency, so sending it raw would enable SMTP smuggling.
    const smtp_body = try normalizeForSmtp(allocator, raw_message);
    defer allocator.free(smtp_body);

    try transport.writeWithin(smtp_body, bodyLimitMs(smtp_body.len));

    // Ensure message ends with \r\n.\r\n (normalizeForSmtp guarantees CRLF
    // line endings, so we only need to add the terminator when missing).
    if (!std.mem.endsWith(u8, smtp_body, "\r\n")) {
        try transport.writeAll("\r\n");
    }
    // From here on the server may have taken the message whatever happens to
    // the connection, so a missing answer is not a failure to send again.
    transport.writeAll(".\r\n") catch return error.SmtpOutcomeUnknown;
    const patience: std.posix.timeval = .{ .sec = final_reply_limit_s, .usec = 0 };
    socket_compat.setOption(sock, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&patience)) catch {};

    {
        const reply = readReplyWithin(transport, &recv_buf, final_reply_limit_s * 1000) catch return error.SmtpOutcomeUnknown;
        if (reply.code / 100 != 2) {
            std.log.warn("Message rejected by {s}: {s}", .{ mx_host, recv_buf[0..@min(reply.len, 100)] });
            return unexpectedReply(reply.code, error.SmtpDeliveryRejected);
        }
    }

    // QUIT (best effort, socket closed by defer)
    transport.writeAll("QUIT\r\n") catch {};

    std.log.info("Email delivered to {s} via direct SMTP to {s} ({s})", .{
        to, mx_host, if (used_tls) "STARTTLS" else "cleartext",
    });
}

/// A mail server for tests: greets, then answers each command or message with
/// the next reply, and hangs up when they run out.
const ScriptedServer = struct {
    fd: std.posix.socket_t,
    replies: []const []const u8,
    delay_ms: u64 = 0,

    fn run(self: ScriptedServer) void {
        defer _ = std.c.close(self.fd);
        sendAll(self.fd, "220 test\r\n") catch return;
        var buf: [4096]u8 = undefined;
        var used: usize = 0;
        for (self.replies, 0..) |reply, i| {
            // EHLO, MAIL, RCPT, DATA, then the message itself.
            const end: []const u8 = if (i == 4) "\r\n.\r\n" else "\r\n";
            while (std.mem.indexOf(u8, buf[0..used], end) == null) {
                const n = std.c.read(self.fd, buf[used..].ptr, buf.len - used);
                if (n <= 0) return;
                used += @intCast(n);
            }
            used = 0;
            if (self.delay_ms > 0) time_compat.sleepMs(self.delay_ms);
            sendAll(self.fd, reply) catch return;
        }
        if (self.replies.len == 4) while (std.mem.indexOf(u8, buf[0..used], "\r\n.\r\n") == null) {
            const n = std.c.read(self.fd, buf[used..].ptr, buf.len - used);
            if (n <= 0) return;
            used += @intCast(n);
        };
    }
};

fn deliverToScript(replies: []const []const u8) !void {
    return deliverToSlowScript(replies, 0, setup_limit_ms);
}

fn deliverToSlowScript(replies: []const []const u8, delay_ms: u64, setup_ms: i64) !void {
    var pair: [2]std.posix.socket_t = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &pair) != 0) return error.SocketPairFailed;
    const server = try std.Thread.spawn(.{}, ScriptedServer.run, .{ScriptedServer{ .fd = pair[1], .replies = replies, .delay_ms = delay_ms }});
    defer server.join();
    defer _ = std.c.close(pair[0]);
    return deliverOver(std.testing.allocator, pair[0], "me@test.local", "you@test.local", "Subject: hi\r\n\r\nbody\r\n", "test.local", "mx.test.local", false, setup_ms);
}

test "a server that answers slowly every time is left for later" {
    const ok = "250 ok\r\n";
    if (deliverToSlowScript(&.{ ok, ok, ok, "354 go\r\n", ok }, 50, 80)) |_| {
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expect(mayTryNextServer(err));
    }
}

test "a server that reads a message too slowly is given up on" {
    const SlowReader = struct {
        fn run(fd: std.posix.socket_t) void {
            defer _ = std.c.close(fd);
            var buf: [2048]u8 = undefined;
            while (std.c.read(fd, &buf, buf.len) > 0) time_compat.sleepMs(10);
        }
    };
    const t = std.testing;
    var pair: [2]std.posix.socket_t = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &pair) != 0) return error.SocketPairFailed;
    const reader = try std.Thread.spawn(.{}, SlowReader.run, .{pair[1]});
    defer reader.join();
    defer {
        _ = std.c.shutdown(pair[0], std.c.SHUT.RDWR);
        _ = std.c.close(pair[0]);
    }
    const transport: Transport = .{ .plain = pair[0] };
    const body = try t.allocator.alloc(u8, 4 * 1024 * 1024);
    defer t.allocator.free(body);
    @memset(body, 'x');
    // At this pace the whole of it would take 20 seconds.
    try t.expectError(error.SocketWriteFailed, transport.writeWithin(body, 200));
    try t.expectEqual(@as(i64, 120_000), bodyLimitMs(0));
    try t.expect(bodyLimitMs(32 * 1024 * 1024) < 20 * 60_000);
}

test "a server that hangs up after taking the message leaves the outcome unknown" {
    const t = std.testing;
    const ok = "250 ok\r\n";
    const go = "354 go\r\n";
    try deliverToScript(&.{ ok, ok, ok, go, ok });
    try t.expectError(error.SmtpOutcomeUnknown, deliverToScript(&.{ ok, ok, ok, go }));
    try t.expectError(error.SmtpRefused, deliverToScript(&.{ ok, ok, ok, go, "554 5.7.1 looks like spam\r\n" }));
    try t.expectError(error.SmtpDeliveryRejected, deliverToScript(&.{ ok, ok, ok, go, "451 4.3.0 later\r\n" }));
    try t.expectError(error.SmtpRecipientRejected, deliverToScript(&.{ ok, ok, "550 5.1.1 no such user\r\n" }));
    try t.expectError(error.SmtpRefused, deliverToScript(&.{ ok, ok, "550 5.7.1 blocked\r\n" }));
    try t.expectError(error.SmtpRcptToFailed, deliverToScript(&.{ ok, ok, "450 4.2.0 greylisted\r\n" }));
}

/// Send EHLO (with a HELO fallback) and require a 250. Returns the byte length
/// of the reply left in `recv_buf` so the caller can scan it for capabilities.
fn ehlo(allocator: std.mem.Allocator, transport: Transport, our_hostname: []const u8, recv_buf: []u8, ends_ms: i64) !usize {
    const ehlo_cmd = try std.fmt.allocPrint(allocator, "EHLO {s}\r\n", .{our_hostname});
    defer allocator.free(ehlo_cmd);
    try transport.writeAll(ehlo_cmd);
    const ehlo_reply = readReply(transport, recv_buf, ends_ms) catch return error.SmtpEhloFailed;
    if (ehlo_reply.code == 250) return ehlo_reply.len;

    // HELO fallback for non-ESMTP servers.
    const helo_cmd = try std.fmt.allocPrint(allocator, "HELO {s}\r\n", .{our_hostname});
    defer allocator.free(helo_cmd);
    try transport.writeAll(helo_cmd);
    const helo_reply = readReply(transport, recv_buf, ends_ms) catch return error.SmtpHeloFailed;
    if (helo_reply.code != 250) return error.SmtpHeloFailed;
    return helo_reply.len;
}

/// Send all bytes over a socket without triggering SIGPIPE on peer close.
fn sendAll(sock: std.posix.socket_t, data: []const u8) !void {
    var sent: usize = 0;
    while (sent < data.len) {
        const n = if (@hasDecl(std.c.MSG, "NOSIGNAL"))
            std.c.send(sock, data[sent..].ptr, data.len - sent, std.c.MSG.NOSIGNAL)
        else
            std.c.write(sock, data[sent..].ptr, data.len - sent);
        if (n < 0) {
            const err: std.posix.E = @fromBackingInt(@intCast(std.c._errno().*));
            if (err == .INTR) continue;
            return error.SocketWriteFailed;
        }
        if (n == 0) return error.SocketWriteFailed;
        sent += @intCast(n);
    }
}

/// Look up MX records for a domain using the built-in DNS resolver (in-process
/// UDP query with a 5s timeout — replaces shelling out to `dig` via a temp
/// Return the preference-ordered list of MX hostnames for `domain`, or the
/// domain itself when DNS returns NOERROR with zero MX records (RFC 5321 §5.1).
/// Transient DNS errors return `error.MxLookupTempFail` instead of falling back
/// to the A record, per RFC 5321 §5.1.
fn lookupMxList(allocator: std.mem.Allocator, domain: []const u8) ![][]u8 {
    if (!isSafeHostname(domain)) {
        std.log.err("Refusing MX lookup: unsafe domain", .{});
        return error.MxResolutionFailed;
    }

    var key_buf: [320]u8 = undefined;
    const cache_key: ?[]const u8 = std.fmt.bufPrint(&key_buf, "mxlist:{s}", .{domain}) catch null;
    if (cache_key) |key| {
        switch (dns_cache.get(allocator, key)) {
            .hit => |v| {
                defer allocator.free(v);
                var hosts: std.ArrayList([]u8) = .empty;
                errdefer {
                    for (hosts.items) |h| allocator.free(h);
                    hosts.deinit(allocator);
                }
                var it = std.mem.splitScalar(u8, v, ',');
                while (it.next()) |h| {
                    if (h.len > 0) try hosts.append(allocator, try allocator.dupe(u8, h));
                }
                if (hosts.items.len > 0) return hosts.toOwnedSlice(allocator);
            },
            .negative => {
                var single = try allocator.alloc([]u8, 1);
                errdefer allocator.free(single);
                single[0] = try allocator.dupe(u8, domain);
                return single;
            },
            .miss => {},
        }
    }

    const records = spf.dnsQueryMxRecords(allocator, domain) catch |err| switch (err) {
        error.DNSNameError => return error.RecipientDomainNotFound,
        else => return error.MxLookupTempFail,
    };
    defer {
        for (records) |r| allocator.free(r.host);
        allocator.free(records);
    }

    if (records.len == 0) {
        if (cache_key) |key| dns_cache.put(key, null, dns_cache.negative_ttl);
        var single = try allocator.alloc([]u8, 1);
        errdefer allocator.free(single);
        single[0] = try allocator.dupe(u8, domain);
        return single;
    }

    // RFC 7505 Null MX (`MX 0 .`) explicitly signals that the domain accepts
    // no email; never fall back to the domain's A record.
    if (records.len == 1 and records[0].preference == 0 and std.mem.eql(u8, records[0].host, ".")) {
        return error.SmtpRecipientRejected;
    }

    var hosts: std.ArrayList([]u8) = .empty;
    errdefer {
        for (hosts.items) |h| allocator.free(h);
        hosts.deinit(allocator);
    }
    var joined: std.ArrayList(u8) = .empty;
    defer joined.deinit(allocator);

    for (records) |rec| {
        if (std.mem.eql(u8, rec.host, ".")) continue;
        if (hosts.items.len >= 8) break;
        try hosts.append(allocator, try allocator.dupe(u8, rec.host));
        if (joined.items.len > 0) try joined.append(allocator, ',');
        try joined.appendSlice(allocator, rec.host);
    }
    if (hosts.items.len == 0) return error.SmtpRecipientRejected;
    if (cache_key) |key| dns_cache.put(key, joined.items, dns_cache.positive_ttl);
    return hosts.toOwnedSlice(allocator);
}

fn lookupMx(allocator: std.mem.Allocator, domain: []const u8) ![]u8 {
    const list = try lookupMxList(allocator, domain);
    defer {
        for (list[1..]) |h| allocator.free(h);
        allocator.free(list);
    }
    return list[0];
}

/// Deliver an email via AWS SES.
/// Base64-encodes the raw message, writes a JSON input file, and calls
/// `aws ses send-raw-email --cli-input-json`.
fn deliverViaSes(
    allocator: std.mem.Allocator,
    from: []const u8,
    to: []const u8,
    message_data: []const u8,
    ses_region: []const u8,
) !void {
    // Build the full RFC 5322 message if not already present.
    var raw_message: []const u8 = message_data;
    var owned_message: ?[]u8 = null;
    defer if (owned_message) |m| allocator.free(m);

    if (!hasHeader(message_data, "From:")) {
        owned_message = try std.fmt.allocPrint(allocator, "From: {s}\r\nTo: {s}\r\n{s}", .{ from, to, message_data });
        raw_message = owned_message.?;
    }

    // Base64-encode the raw message
    const encoder = std.base64.standard;
    const b64_len = encoder.Encoder.calcSize(raw_message.len);
    const b64_buf = try allocator.alloc(u8, b64_len);
    defer allocator.free(b64_buf);
    const b64_data = encoder.Encoder.encode(b64_buf, raw_message);

    // Build JSON input for AWS CLI. `from`/`to` are interpolated into the JSON
    // string, so they must not contain JSON-significant characters (quotes,
    // backslashes) or control characters that could break out of the string
    // and inject additional JSON fields. deliverToRemote already validates
    // these, but we re-check here as defense-in-depth since this function
    // builds untrusted-data JSON directly. b64_data is base64 and therefore
    // safe by construction.
    if (!isSafeAddress(from) or !isSafeAddress(to)) {
        std.log.err("Refusing SES delivery: unsafe characters in envelope address", .{});
        return error.InvalidAddress;
    }
    const json_input = try std.fmt.allocPrint(
        allocator,
        "{{\"Source\":\"{s}\",\"Destinations\":[\"{s}\"],\"RawMessage\":{{\"Data\":\"{s}\"}}}}",
        .{ from, to, b64_data },
    );
    defer allocator.free(json_input);

    // Raw MIME can include account verification and password reset secrets.
    var nonce: [16]u8 = undefined;
    io_compat.randomBytes(&nonce);
    const path = try std.fmt.allocPrint(allocator, "/tmp/ses-input-{s}.json", .{std.fmt.bytesToHex(nonce, .lower)});
    defer allocator.free(path);
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);

    const fd = std.c.open(path_z.ptr, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .CLOEXEC = true,
    }, @as(std.c.mode_t, 0o600));
    if (fd < 0) return error.TempFileCreateFailed;
    defer _ = std.c.unlink(path_z.ptr);
    {
        defer _ = std.c.close(fd);
        var written: usize = 0;
        while (written < json_input.len) {
            const n = std.c.write(fd, json_input[written..].ptr, json_input.len - written);
            if (n <= 0) return error.TempFileWriteFailed;
            written += @intCast(n);
        }
    }

    // Build file:// argument for AWS CLI
    const file_arg = try std.fmt.allocPrint(allocator, "file://{s}", .{path});
    defer allocator.free(file_arg);

    const io = io_compat.getIo();

    // Pass the file path so the raw MIME never appears in the command arguments.
    var child = try std.process.spawn(io, .{
        .argv = &[_][]const u8{
            "aws",            "ses",
            "send-raw-email", "--region",
            ses_region,       "--cli-input-json",
            file_arg,
        },
    });

    const term = try child.wait(io);

    // Check exit status
    switch (term) {
        .exited => |code| {
            if (code != 0) {
                std.log.err("aws ses send-raw-email exited with code {d} for recipient {s}", .{ code, to });
                return error.SesDeliveryFailed;
            }
        },
        else => {
            std.log.err("aws ses send-raw-email terminated abnormally for recipient {s}", .{to});
            return error.SesDeliveryFailed;
        },
    }

    std.log.info("Email delivered to {s} via AWS SES", .{to});
}

/// Check if a message contains a specific header.
fn hasHeader(data: []const u8, header: []const u8) bool {
    var pos: usize = 0;
    while (pos < data.len) {
        // Empty line = end of headers (including at pos == 0 when body has no headers)
        if (data[pos] == '\n' or
            (pos + 1 < data.len and data[pos] == '\r' and data[pos + 1] == '\n'))
        {
            break;
        }

        if (pos + header.len <= data.len) {
            if (std.ascii.startsWithIgnoreCase(data[pos..], header)) {
                return true;
            }
        }

        // Find next line
        while (pos < data.len and data[pos] != '\n') : (pos += 1) {}
        if (pos < data.len) pos += 1;
    }
    return false;
}

/// Whether a reply to RCPT TO says the address itself cannot receive mail,
/// now or later: a 5xx whose enhanced code is in the bad-destination class
/// (5.1.x: no such user, bad domain, moved) or names a disabled mailbox
/// (5.2.1).
///
/// Deliberately narrow. A 5xx with any other code, or none, is as often a
/// verdict on the sender as on the address (5.7.1 blocked, 5.7.26
/// unauthenticated), and returning that as "no such address" would have a
/// sender strike good addresses off its list. Those keep being retried.
pub fn recipientRefusedForGood(reply: []const u8) bool {
    if (reply.len < 4 or reply[0] != '5') return false;
    var i: usize = 3;
    while (i < reply.len and (reply[i] == ' ' or reply[i] == '-')) : (i += 1) {}
    const rest = reply[i..];
    return std.mem.startsWith(u8, rest, "5.1.") or std.mem.startsWith(u8, rest, "5.2.1 ") or std.mem.eql(u8, rest, "5.2.1");
}

test "only a reply about the address itself ends the attempts" {
    const testing = std.testing;
    try testing.expect(recipientRefusedForGood("550-5.1.1 The email account that you tried to reach does not exist."));
    try testing.expect(recipientRefusedForGood("550 5.1.1 User unknown"));
    try testing.expect(recipientRefusedForGood("550 5.1.10 Recipient not found"));
    try testing.expect(recipientRefusedForGood("553 5.1.3 Bad address syntax"));
    try testing.expect(recipientRefusedForGood("550 5.2.1 The email account is disabled"));
    // About the sender, temporary, unlabelled, or nothing at all.
    try testing.expect(!recipientRefusedForGood("550 5.7.1 Our system has detected that this message is likely unsolicited"));
    try testing.expect(!recipientRefusedForGood("550-5.7.26 This mail is unauthenticated"));
    try testing.expect(!recipientRefusedForGood("452 4.2.2 The recipient's inbox is out of storage space"));
    try testing.expect(!recipientRefusedForGood("450 4.1.1 Try again later"));
    try testing.expect(!recipientRefusedForGood("550 Requested action not taken"));
    try testing.expect(!recipientRefusedForGood("550 5.2.10 something else"));
    try testing.expect(!recipientRefusedForGood(""));
}

test "hasHeader stops at leading blank line and never matches body" {
    const testing = std.testing;
    try testing.expect(!hasHeader("\r\nFrom: spoofed@example.com\r\n", "From:"));
    try testing.expect(!hasHeader("\nFrom: spoofed@example.com\n", "From:"));
    try testing.expect(hasHeader("From: real@example.com\r\n\r\nBody", "From:"));
    try testing.expect(!hasHeader("Subject: hi\r\n\r\nFrom: body@example.com", "From:"));
    try testing.expect(isSafeEnvelopeFrom(""));
    try testing.expect(isSafeEnvelopeFrom("user@example.com"));
    try testing.expect(!isSafeEnvelopeFrom("bad\r\n@example.com"));
}
