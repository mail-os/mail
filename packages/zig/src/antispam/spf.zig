const std = @import("std");
const socket_compat = @import("../core/socket_compat.zig");
const posix = std.posix;
const io_compat = @import("../core/io_compat.zig");
const time_compat = @import("../core/time_compat.zig");
const dns_cache = @import("dns_cache.zig");

// =============================================================================
// DNS query helpers (TXT / A / MX over UDP) - RFC 1035
// =============================================================================
//
// The repository does not ship a TXT/MX-capable resolver (the existing
// `infrastructure/dns_resolver.zig` only wraps getAddressList for A/AAAA), so
// SPF/DMARC need raw DNS queries. We implement a minimal, self-contained UDP
// resolver here and expose it for reuse (DMARC imports `dnsQueryTxt`).
//
// We talk to the system resolver. The nameserver is read from
// /etc/resolv.conf (first `nameserver` line); if that is unavailable we fall
// back to the public resolver 1.1.1.1.
// =============================================================================

pub const DnsError = error{
    DNSTimeout,
    DNSTemporaryFailure,
    DNSFormatError,
    DNSNameError, // NXDOMAIN
    DNSNoAnswer,
    MultipleRecords,
    LookupLimitExceeded,
    OutOfMemory,
};

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_MX: u16 = 15;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;

const NameserverList = struct {
    bufs: [3][32]u8 = undefined,
    lens: [3]usize = .{ 0, 0, 0 },
    count: usize = 0,

    fn slice(self: *const NameserverList, idx: usize) []const u8 {
        return self.bufs[idx][0..self.lens[idx]];
    }
};

/// Read up to 3 IPv4 nameservers from /etc/resolv.conf.
fn readSystemNameservers() NameserverList {
    var list: NameserverList = .{};
    const fd = std.c.open("/etc/resolv.conf".ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(std.c.mode_t, 0));
    if (fd < 0) return list;
    defer _ = std.c.close(fd);

    var file_buf: [4096]u8 = undefined;
    const n = std.c.read(fd, &file_buf, file_buf.len);
    if (n <= 0) return list;
    const contents = file_buf[0..@intCast(n)];

    var lines = std.mem.splitScalar(u8, contents, '\n');
    while (lines.next()) |line| {
        if (list.count >= 3) break;
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (!std.mem.startsWith(u8, trimmed, "nameserver")) continue;
        const rest = std.mem.trim(u8, trimmed["nameserver".len..], " \t\r");
        if (rest.len == 0 or rest.len > 32) continue;
        if (parseIp4(rest) == null) continue;
        @memcpy(list.bufs[list.count][0..rest.len], rest);
        list.lens[list.count] = rest.len;
        list.count += 1;
    }
    return list;
}

/// Read the first nameserver from /etc/resolv.conf into `buf`.
/// Returns the IPv4 string slice or null if none found.
fn readSystemNameserver(buf: []u8) ?[]const u8 {
    const list = readSystemNameservers();
    if (list.count == 0) return null;
    const first = list.slice(0);
    if (first.len > buf.len) return null;
    @memcpy(buf[0..first.len], first);
    return buf[0..first.len];
}

/// Parse a dotted-quad IPv4 string into a host-order u32 (null if malformed).
fn parseIp4(s: []const u8) ?u32 {
    var octets: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, s, '.');
    var i: usize = 0;
    while (it.next()) |part| {
        if (i >= 4) return null;
        octets[i] = std.fmt.parseInt(u8, part, 10) catch return null;
        i += 1;
    }
    if (i != 4) return null;
    return (@as(u32, octets[0]) << 24) | (@as(u32, octets[1]) << 16) | (@as(u32, octets[2]) << 8) | @as(u32, octets[3]);
}

/// Parse an IPv6 string (full form, one "::", or a trailing embedded IPv4
/// like ::ffff:1.2.3.4) into 16 bytes (null on error). Pub so DNSBL can
/// reuse it for nibble-format queries.
pub fn parseIp6(s: []const u8) ?[16]u8 {
    // Embedded IPv4 tail: rewrite "...:a.b.c.d" into two 16-bit hex groups
    // so the group parser below handles everything uniformly.
    if (std.mem.indexOfScalar(u8, s, '.') != null) {
        const last_colon = std.mem.lastIndexOfScalar(u8, s, ':') orelse return null;
        const v4 = parseIp4(s[last_colon + 1 ..]) orelse return null;
        var buf: [64]u8 = undefined;
        const rewritten = std.fmt.bufPrint(&buf, "{s}{x}:{x}", .{
            s[0 .. last_colon + 1],
            v4 >> 16,
            v4 & 0xffff,
        }) catch return null;
        return parseIp6Groups(rewritten);
    }
    return parseIp6Groups(s);
}

fn parseIp6Groups(s: []const u8) ?[16]u8 {
    var out: [16]u8 = std.mem.zeroes([16]u8);
    if (std.mem.indexOf(u8, s, "::")) |pos| {
        // RFC 4291: "::" may appear at most once in an IPv6 literal.
        if (std.mem.indexOf(u8, s[pos + 2 ..], "::") != null) return null;
        var head: [8]u16 = undefined;
        var hn: usize = 0;
        var tail: [8]u16 = undefined;
        var tn: usize = 0;
        if (pos > 0) {
            var it = std.mem.splitScalar(u8, s[0..pos], ':');
            while (it.next()) |g| {
                if (g.len == 0) return null;
                if (hn >= 8) return null;
                head[hn] = std.fmt.parseInt(u16, g, 16) catch return null;
                hn += 1;
            }
        }
        const tpart = s[pos + 2 ..];
        if (tpart.len > 0) {
            var it = std.mem.splitScalar(u8, tpart, ':');
            while (it.next()) |g| {
                if (g.len == 0) return null;
                if (tn >= 8) return null;
                tail[tn] = std.fmt.parseInt(u16, g, 16) catch return null;
                tn += 1;
            }
        }
        if (hn + tn > 8) return null;
        var idx: usize = 0;
        var k: usize = 0;
        while (k < hn) : (k += 1) {
            out[idx] = @intCast(head[k] >> 8);
            out[idx + 1] = @intCast(head[k] & 0xff);
            idx += 2;
        }
        idx = 16 - tn * 2;
        k = 0;
        while (k < tn) : (k += 1) {
            out[idx] = @intCast(tail[k] >> 8);
            out[idx + 1] = @intCast(tail[k] & 0xff);
            idx += 2;
        }
    } else {
        var groups: [8]u16 = undefined;
        var n: usize = 0;
        var it = std.mem.splitScalar(u8, s, ':');
        while (it.next()) |g| {
            if (n >= 8) return null;
            groups[n] = std.fmt.parseInt(u16, g, 16) catch return null;
            n += 1;
        }
        if (n != 8) return null;
        var k: usize = 0;
        while (k < 8) : (k += 1) {
            out[k * 2] = @intCast(groups[k] >> 8);
            out[k * 2 + 1] = @intCast(groups[k] & 0xff);
        }
    }
    return out;
}

/// Encode a DNS QNAME (sequence of length-prefixed labels) into `out`.
/// Returns number of bytes written.
fn encodeQName(name: []const u8, out: []u8) !usize {
    var pos: usize = 0;
    var labels = std.mem.splitScalar(u8, name, '.');
    while (labels.next()) |label| {
        if (label.len == 0) continue; // skip empty (e.g. trailing dot)
        if (label.len > 63) return error.DNSFormatError;
        if (pos + 1 + label.len + 1 > out.len) return error.DNSFormatError;
        out[pos] = @intCast(label.len);
        pos += 1;
        @memcpy(out[pos .. pos + label.len], label);
        pos += label.len;
    }
    if (pos + 1 > out.len) return error.DNSFormatError;
    out[pos] = 0; // root label terminator
    pos += 1;
    return pos;
}

/// Build a DNS query packet for `name`/`qtype`. Returns bytes written.
fn buildQuery(id: u16, name: []const u8, qtype: u16, out: []u8) !usize {
    if (out.len < 12) return error.DNSFormatError;
    // Header
    std.mem.writeInt(u16, out[0..2], id, .big);
    std.mem.writeInt(u16, out[2..4], 0x0100, .big); // RD = 1 (recursion desired)
    std.mem.writeInt(u16, out[4..6], 1, .big); // QDCOUNT
    std.mem.writeInt(u16, out[6..8], 0, .big); // ANCOUNT
    std.mem.writeInt(u16, out[8..10], 0, .big); // NSCOUNT
    std.mem.writeInt(u16, out[10..12], 1, .big); // ARCOUNT (EDNS0 OPT below)

    var pos: usize = 12;
    pos += try encodeQName(name, out[pos..]);
    if (pos + 4 > out.len) return error.DNSFormatError;
    std.mem.writeInt(u16, out[pos..][0..2], qtype, .big);
    std.mem.writeInt(u16, out[pos + 2 ..][0..2], DNS_CLASS_IN, .big);
    pos += 4;

    // EDNS0 OPT pseudo-RR (RFC 6891). Without it responses are capped at 512
    // bytes and resolvers TRUNCATE large answers — e.g. outlook.com's DKIM key
    // (CNAME chain + 2048-bit TXT) or fat SPF record sets — which then looked
    // like a missing record (dkim=permerror). Advertise our 4096-byte buffer.
    if (pos + 11 > out.len) return error.DNSFormatError;
    out[pos] = 0; // root name
    std.mem.writeInt(u16, out[pos + 1 ..][0..2], 41, .big); // TYPE = OPT
    std.mem.writeInt(u16, out[pos + 3 ..][0..2], 4096, .big); // CLASS = UDP payload size
    std.mem.writeInt(u32, out[pos + 5 ..][0..4], 0, .big); // TTL = extended RCODE/flags
    std.mem.writeInt(u16, out[pos + 9 ..][0..2], 0, .big); // RDLENGTH
    pos += 11;
    return pos;
}

/// Skip a (possibly compressed) name in the answer, return offset just after it.
fn skipName(msg: []const u8, start: usize) !usize {
    var pos = start;
    while (true) {
        if (pos >= msg.len) return error.DNSFormatError;
        const len = msg[pos];
        if (len == 0) return pos + 1;
        if ((len & 0xC0) == 0xC0) {
            // Compression pointer: 2 bytes, name ends here for skipping purposes
            if (pos + 2 > msg.len) return error.DNSFormatError;
            return pos + 2;
        }
        // RFC 1035 §4.1.4: label types 0x40 and 0x80 are reserved/invalid.
        if ((len & 0xC0) != 0) return error.DNSFormatError;
        if (pos + 1 + len > msg.len) return error.DNSFormatError;
        pos += 1 + len;
    }
}

/// Send one UDP DNS query to `server` (IPv4 string) and read the reply into `recv`.
/// Returns the number of bytes received.
fn udpExchange(server: []const u8, query: []const u8, recv: []u8) DnsError!usize {
    const server_ip = parseIp4(server) orelse return error.DNSTemporaryFailure;

    const family: c_uint = @intCast(@as(u32, posix.AF.INET));
    const sock_type: c_uint = @intCast(@as(u32, posix.SOCK.DGRAM));
    const raw_fd = std.c.socket(family, sock_type, 0);
    if (raw_fd < 0) return error.DNSTemporaryFailure;
    const fd: posix.socket_t = @intCast(raw_fd);
    defer _ = std.c.close(fd);

    // 5 second receive timeout so we never block forever.
    const tv: posix.timeval = .{ .sec = 5, .usec = 0 };
    socket_compat.setOption(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
    socket_compat.setOption(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};

    // Build the destination sockaddr_in for <server>:53 (addr in network order).
    const sa: posix.sockaddr.in = .{
        .family = posix.AF.INET,
        .port = std.mem.nativeToBig(u16, 53),
        .addr = std.mem.nativeToBig(u32, server_ip),
    };
    if (std.c.connect(fd, @ptrCast(&sa), @sizeOf(@TypeOf(sa))) < 0) {
        return error.DNSTemporaryFailure;
    }

    if (std.c.write(fd, query.ptr, query.len) < 0) {
        return error.DNSTemporaryFailure;
    }

    const n = std.c.read(fd, recv.ptr, recv.len);
    if (n <= 0) return error.DNSTimeout;
    return @intCast(n);
}

/// Send one TCP DNS query (RFC 1035 §4.2.2) when a UDP response is truncated (TC=1).
fn tcpExchange(server: []const u8, query: []const u8, recv: []u8) DnsError!usize {
    if (query.len > 65535) return error.DNSFormatError;
    const server_ip = parseIp4(server) orelse return error.DNSTemporaryFailure;

    const family: c_uint = @intCast(@as(u32, posix.AF.INET));
    const sock_type: c_uint = @intCast(@as(u32, posix.SOCK.STREAM));
    const raw_fd = std.c.socket(family, sock_type, 0);
    if (raw_fd < 0) return error.DNSTemporaryFailure;
    const fd: posix.socket_t = @intCast(raw_fd);
    defer _ = std.c.close(fd);

    const tv: posix.timeval = .{ .sec = 5, .usec = 0 };
    socket_compat.setOption(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
    socket_compat.setOption(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};

    const sa: posix.sockaddr.in = .{
        .family = posix.AF.INET,
        .port = std.mem.nativeToBig(u16, 53),
        .addr = std.mem.nativeToBig(u32, server_ip),
    };
    if (std.c.connect(fd, @ptrCast(&sa), @sizeOf(@TypeOf(sa))) < 0) {
        return error.DNSTemporaryFailure;
    }

    var framed: [514]u8 = undefined;
    if (2 + query.len > framed.len) return error.DNSFormatError;
    std.mem.writeInt(u16, framed[0..2], @intCast(query.len), .big);
    @memcpy(framed[2..][0..query.len], query);
    var sent: usize = 0;
    const total_send = 2 + query.len;
    while (sent < total_send) {
        const w = std.c.write(fd, framed[sent..].ptr, total_send - sent);
        if (w <= 0) return error.DNSTemporaryFailure;
        sent += @intCast(w);
    }

    var len_buf: [2]u8 = undefined;
    var got: usize = 0;
    while (got < 2) {
        const r = std.c.read(fd, len_buf[got..].ptr, 2 - got);
        if (r <= 0) return error.DNSTimeout;
        got += @intCast(r);
    }
    const resp_len: usize = std.mem.readInt(u16, &len_buf, .big);
    if (resp_len < 12 or resp_len > recv.len) return error.DNSFormatError;

    var read_so_far: usize = 0;
    while (read_so_far < resp_len) {
        const r = std.c.read(fd, recv[read_so_far..].ptr, resp_len - read_so_far);
        if (r <= 0) return error.DNSTimeout;
        read_so_far += @intCast(r);
    }
    return resp_len;
}

/// Exchange one DNS query with automatic TCP fallback on TC=1 and secondary
/// `/etc/resolv.conf` nameserver fallback on timeout/temporary failure.
fn exchangeWithFallback(primary_server: []const u8, id: u16, query: []const u8, recv: []u8) DnsError!usize {
    const sys = readSystemNameservers();
    var candidates: [4][]const u8 = undefined;
    var num_candidates: usize = 0;
    candidates[num_candidates] = primary_server;
    num_candidates += 1;
    for (0..sys.count) |i| {
        const ns = sys.slice(i);
        var dup = false;
        for (candidates[0..num_candidates]) |existing| {
            if (std.mem.eql(u8, existing, ns)) {
                dup = true;
                break;
            }
        }
        if (!dup and num_candidates < candidates.len) {
            candidates[num_candidates] = ns;
            num_candidates += 1;
        }
    }

    var last_err: DnsError = error.DNSTemporaryFailure;
    for (candidates[0..num_candidates]) |ns| {
        const rlen = udpExchange(ns, query, recv) catch |err| {
            last_err = err;
            continue;
        };
        if (rlen >= 12) {
            const resp_id = std.mem.readInt(u16, recv[0..2], .big);
            const flags = std.mem.readInt(u16, recv[2..4], .big);
            if (resp_id == id and (flags & 0x0200) != 0) {
                // Truncated (TC=1): retry over TCP (RFC 1035 §4.2.2) before failing.
                const tcp_len = tcpExchange(ns, query, recv) catch |err| {
                    last_err = err;
                    continue;
                };
                return tcp_len;
            }
            // This server cannot answer (SERVFAIL, REFUSED); another may.
            const rcode = flags & 0x000F;
            if (resp_id == id and (rcode == 2 or rcode == 5)) {
                last_err = error.DNSTemporaryFailure;
                continue;
            }
        }
        return rlen;
    }
    return last_err;
}

/// Generic DNS query. Calls `handler` for each answer RR matching `qtype`.
/// The handler receives the full message and the RDATA slice.
fn dnsQuery(
    name: []const u8,
    qtype: u16,
    server: []const u8,
    comptime Ctx: type,
    ctx: Ctx,
    comptime handler: fn (Ctx, msg: []const u8, rdata: []const u8) anyerror!void,
) DnsError!void {
    var qbuf: [512]u8 = undefined;
    var id_bytes: [2]u8 = undefined;
    io_compat.randomBytes(&id_bytes);
    const id: u16 = std.mem.readInt(u16, &id_bytes, .big);
    const qlen = buildQuery(id, name, qtype, &qbuf) catch return error.DNSFormatError;

    var recv: [16384]u8 = undefined;
    const rlen = try exchangeWithFallback(server, id, qbuf[0..qlen], &recv);
    const msg = recv[0..rlen];

    if (msg.len < 12) return error.DNSFormatError;

    // Verify response transaction ID and QR (response) bit (RFC 1035 §4.1.1).
    const resp_id = std.mem.readInt(u16, msg[0..2], .big);
    if (resp_id != id) return error.DNSFormatError;

    // RCODE is low nibble of byte 3; QR is high bit (0x8000).
    const flags = std.mem.readInt(u16, msg[2..4], .big);
    if ((flags & 0x8000) == 0) return error.DNSFormatError;
    const rcode: u4 = @truncate(flags & 0x000F);
    switch (rcode) {
        0 => {},
        2, 5 => return error.DNSTemporaryFailure, // SERVFAIL, REFUSED
        3 => return error.DNSNameError, // NXDOMAIN
        else => return error.DNSFormatError,
    }
    if ((flags & 0x0200) != 0) return error.DNSTemporaryFailure;

    const qdcount = std.mem.readInt(u16, msg[4..6], .big);
    const ancount = std.mem.readInt(u16, msg[6..8], .big);

    var pos: usize = 12;

    // Skip the questions.
    var q: u16 = 0;
    while (q < qdcount) : (q += 1) {
        pos = skipName(msg, pos) catch return error.DNSFormatError;
        if (pos + 4 > msg.len) return error.DNSFormatError;
        pos += 4; // QTYPE + QCLASS
    }

    // Walk the answers.
    var a: u16 = 0;
    while (a < ancount) : (a += 1) {
        pos = skipName(msg, pos) catch return error.DNSFormatError;
        if (pos + 10 > msg.len) return error.DNSFormatError;
        const rr_type = std.mem.readInt(u16, msg[pos..][0..2], .big);
        const rr_class = std.mem.readInt(u16, msg[pos + 2 ..][0..2], .big);
        const rdlength = std.mem.readInt(u16, msg[pos + 8 ..][0..2], .big);
        pos += 10;
        if (pos + rdlength > msg.len) return error.DNSFormatError;
        const rdata = msg[pos .. pos + rdlength];
        pos += rdlength;

        if (rr_type == qtype and rr_class == DNS_CLASS_IN) {
            handler(ctx, msg, rdata) catch return error.DNSFormatError;
        }
    }
}

/// Resolve the nameserver to use. Falls back to public resolvers.
fn pickNameserver(buf: []u8) []const u8 {
    if (readSystemNameserver(buf)) |ns| return ns;
    return "1.1.1.1";
}

/// Query a TXT record. Returns the first concatenated TXT string that starts
/// with `prefix` (use "" to accept the first TXT). Caller owns the result.
/// Answers are served from the process-wide TTL cache when possible — this
/// single choke point covers SPF records, DKIM public keys, and DMARC
/// policies (dkim.zig and dmarc.zig both resolve through here).
pub fn dnsQueryTxt(
    allocator: std.mem.Allocator,
    name: []const u8,
    prefix: []const u8,
) DnsError!?[]const u8 {
    var lower_buf: [256]u8 = undefined;
    const norm_name = if (name.len <= lower_buf.len)
        std.ascii.lowerString(lower_buf[0..name.len], name)
    else
        name;
    var key_buf: [512]u8 = undefined;
    const cache_key: ?[]const u8 = std.fmt.bufPrint(&key_buf, "txt:{s}:{s}", .{ norm_name, prefix }) catch null;

    if (cache_key) |key| {
        switch (dns_cache.get(allocator, key)) {
            .hit => |v| return v,
            .negative => return null,
            .miss => {},
        }
    }

    const result = dnsQueryTxtUncached(allocator, name, prefix) catch |err| {
        // Don't cache transient failures or multi-record permerrors.
        return err;
    };
    if (cache_key) |key| {
        dns_cache.put(key, result, if (result != null) dns_cache.positive_ttl else dns_cache.negative_ttl);
    }
    return result;
}

fn dnsQueryTxtUncached(
    allocator: std.mem.Allocator,
    name: []const u8,
    prefix: []const u8,
) DnsError!?[]const u8 {
    const Collector = struct {
        allocator: std.mem.Allocator,
        prefix: []const u8,
        result: ?[]const u8 = null,
        match_count: usize = 0,

        fn onRr(self: *@This(), msg: []const u8, rdata: []const u8) anyerror!void {
            _ = msg;
            // TXT RDATA is one or more <len><bytes> character-strings; concat them.
            var combined: std.ArrayList(u8) = .empty;
            defer combined.deinit(self.allocator);
            var i: usize = 0;
            while (i < rdata.len) {
                const seg_len = rdata[i];
                i += 1;
                if (i + seg_len > rdata.len) break;
                try combined.appendSlice(self.allocator, rdata[i .. i + seg_len]);
                i += seg_len;
            }
            const is_spf = std.ascii.eqlIgnoreCase(self.prefix, "v=spf1");
            const is_dmarc = std.mem.eql(u8, self.prefix, "v=DMARC1");
            const matches = if (self.prefix.len == 0)
                true
            else if (is_spf)
                std.ascii.startsWithIgnoreCase(combined.items, "v=spf1") and
                    (combined.items.len == 6 or combined.items[6] == ' ')
            else if (is_dmarc)
                std.mem.startsWith(u8, combined.items, "v=DMARC1") and
                    (combined.items.len == 8 or combined.items[8] == ';' or combined.items[8] == ' ' or combined.items[8] == '\t')
            else
                std.mem.startsWith(u8, combined.items, self.prefix);
            if (matches) {
                self.match_count += 1;
                if (self.result == null) {
                    self.result = try self.allocator.dupe(u8, combined.items);
                }
            }
        }
    };

    var ns_buf: [64]u8 = undefined;
    const ns = pickNameserver(&ns_buf);

    var collector = Collector{ .allocator = allocator, .prefix = prefix };
    dnsQuery(name, DNS_TYPE_TXT, ns, *Collector, &collector, Collector.onRr) catch |err| switch (err) {
        error.DNSNameError, error.DNSNoAnswer => {
            if (collector.result) |r| allocator.free(r);
            return null;
        },
        else => {
            if (collector.result) |r| allocator.free(r);
            return err;
        },
    };
    // RFC 7208 §4.5 (SPF) and RFC 7489 §6.6.3 (DMARC): multiple matching
    // policy TXT records are invalid.
    if (collector.match_count > 1 and
        (std.ascii.eqlIgnoreCase(prefix, "v=spf1") or std.mem.eql(u8, prefix, "v=DMARC1")))
    {
        if (collector.result) |r| allocator.free(r);
        return error.MultipleRecords;
    }
    return collector.result;
}

/// Query AAAA records, collecting IPv6 addresses into `out`.
fn dnsQueryAAAA(name: []const u8, out: *std.ArrayList([16]u8), allocator: std.mem.Allocator) DnsError!void {
    const Collector = struct {
        list: *std.ArrayList([16]u8),
        allocator: std.mem.Allocator,

        fn onRr(self: *@This(), msg: []const u8, rdata: []const u8) anyerror!void {
            _ = msg;
            if (rdata.len != 16) return;
            var ip: [16]u8 = undefined;
            @memcpy(&ip, rdata[0..16]);
            try self.list.append(self.allocator, ip);
        }
    };

    var ns_buf: [64]u8 = undefined;
    const ns = pickNameserver(&ns_buf);

    var collector = Collector{ .list = out, .allocator = allocator };
    dnsQuery(name, DNS_TYPE_AAAA, ns, *Collector, &collector, Collector.onRr) catch |err| switch (err) {
        error.DNSNameError, error.DNSNoAnswer => {},
        else => return err,
    };
}

/// Query A records, collecting IPv4 addresses (as u32 big-endian-host values)
/// into `out`. Returns the number of addresses written.
fn dnsQueryA(name: []const u8, out: *std.ArrayList([4]u8), allocator: std.mem.Allocator) DnsError!void {
    const Collector = struct {
        list: *std.ArrayList([4]u8),
        allocator: std.mem.Allocator,

        fn onRr(self: *@This(), msg: []const u8, rdata: []const u8) anyerror!void {
            _ = msg;
            if (rdata.len != 4) return;
            try self.list.append(self.allocator, .{ rdata[0], rdata[1], rdata[2], rdata[3] });
        }
    };

    var ns_buf: [64]u8 = undefined;
    const ns = pickNameserver(&ns_buf);

    var collector = Collector{ .list = out, .allocator = allocator };
    dnsQuery(name, DNS_TYPE_A, ns, *Collector, &collector, Collector.onRr) catch |err| switch (err) {
        // No record / no answer is not fatal for a/mx — just no matches.
        error.DNSNameError, error.DNSNoAnswer => {},
        else => return err,
    };
}

/// Read a (possibly compressed) domain name from `msg` at `start` into `out`.
/// Returns the decoded name length written to `out`.
fn readNameInto(msg: []const u8, start: usize, out: []u8) !usize {
    var pos = start;
    var out_pos: usize = 0;
    var guard: usize = 0;
    while (true) {
        if (pos >= msg.len) return error.DNSFormatError;
        const len = msg[pos];
        if (len == 0) {
            break;
        } else if ((len & 0xC0) == 0xC0) {
            if (pos + 2 > msg.len) return error.DNSFormatError;
            const ptr = (@as(usize, len & 0x3F) << 8) | msg[pos + 1];
            pos = ptr;
            guard += 1;
            if (guard > 128) return error.DNSFormatError;
            continue;
        } else if ((len & 0xC0) != 0) {
            // RFC 1035 §4.1.4: label types 0x40 and 0x80 are reserved/invalid.
            return error.DNSFormatError;
        } else {
            if (out_pos != 0) {
                if (out_pos + 1 > out.len) return error.DNSFormatError;
                out[out_pos] = '.';
                out_pos += 1;
            }
            if (pos + 1 + len > msg.len) return error.DNSFormatError;
            if (out_pos + len > out.len) return error.DNSFormatError;
            @memcpy(out[out_pos .. out_pos + len], msg[pos + 1 .. pos + 1 + len]);
            out_pos += len;
            pos += 1 + len;
        }
    }
    return out_pos;
}

pub const MxHost = struct {
    preference: u16,
    host: []const u8,
};

/// Query MX records, returning exchange hosts sorted by preference (best
/// first). Caller owns the slice and each host string. An empty slice means
/// the domain has no MX records (implicit-MX rules apply, RFC 5321 §5.1).
///
/// A domain that does not exist is `DNSNameError`; one without MX records is
/// an empty list, because mail for it goes to the domain itself.
pub fn dnsQueryMxRecords(allocator: std.mem.Allocator, name: []const u8) DnsError![]MxHost {
    const Collector = struct {
        list: *std.ArrayList(MxHost),
        allocator: std.mem.Allocator,

        fn onRr(self: *@This(), msg: []const u8, rdata: []const u8) anyerror!void {
            // MX RDATA: 2-byte preference + exchange name (may be compressed).
            if (rdata.len < 3) return;
            const pref = std.mem.readInt(u16, rdata[0..2], .big);
            const rdata_off = @intFromPtr(rdata.ptr) - @intFromPtr(msg.ptr);
            var namebuf: [256]u8 = undefined;
            const nlen = readNameInto(msg, rdata_off + 2, &namebuf) catch return;
            // RFC 7505 Null MX (`MX 0 .`) decodes to length 0; preserve "." so
            // outbound callers can distinguish Null MX from missing MX records.
            const host = try self.allocator.dupe(u8, if (nlen == 0) "." else namebuf[0..nlen]);
            errdefer self.allocator.free(host);
            try self.list.append(self.allocator, .{ .preference = pref, .host = host });
        }
    };

    var ns_buf: [64]u8 = undefined;
    const ns = pickNameserver(&ns_buf);

    var list: std.ArrayList(MxHost) = .empty;
    errdefer {
        for (list.items) |h| allocator.free(h.host);
        list.deinit(allocator);
    }

    var collector = Collector{ .list = &list, .allocator = allocator };
    dnsQuery(name, DNS_TYPE_MX, ns, *Collector, &collector, Collector.onRr) catch |err| switch (err) {
        error.DNSNoAnswer => {},
        else => return err,
    };

    std.mem.sort(MxHost, list.items, {}, struct {
        fn lessThan(_: void, a: MxHost, b: MxHost) bool {
            return a.preference < b.preference;
        }
    }.lessThan);

    return list.toOwnedSlice(allocator) catch return error.DNSTemporaryFailure;
}

/// Query MX records and resolve each exchange host's A records, appending the
/// IPv4 addresses to `out`.
///
/// Returns false when some host could not be looked up just now, or time ran
/// out: a sender missing from `out` may still be one of them.
fn dnsQueryMxAddrs(name: []const u8, out: *std.ArrayList([4]u8), allocator: std.mem.Allocator, deadline_ms: i64) DnsError!bool {
    const Collector = struct {
        hosts: std.ArrayList([]const u8),
        allocator: std.mem.Allocator,

        fn onRr(self: *@This(), msg: []const u8, rdata: []const u8) anyerror!void {
            // MX RDATA: 2-byte preference + exchange name (may be compressed).
            if (rdata.len < 3) return;
            // rdata is a slice of msg; compute its absolute offset to resolve
            // compression pointers correctly.
            const rdata_off = @intFromPtr(rdata.ptr) - @intFromPtr(msg.ptr);
            var namebuf: [256]u8 = undefined;
            const nlen = readNameInto(msg, rdata_off + 2, &namebuf) catch return;
            if (nlen == 0) return;
            const host = try self.allocator.dupe(u8, namebuf[0..nlen]);
            try self.hosts.append(self.allocator, host);
        }
    };

    var ns_buf: [64]u8 = undefined;
    const ns = pickNameserver(&ns_buf);

    var collector = Collector{ .hosts = .empty, .allocator = allocator };
    defer {
        for (collector.hosts.items) |h| allocator.free(h);
        collector.hosts.deinit(allocator);
    }

    dnsQuery(name, DNS_TYPE_MX, ns, *Collector, &collector, Collector.onRr) catch |err| switch (err) {
        error.DNSNameError, error.DNSNoAnswer => {},
        else => return err,
    };

    // RFC 7208 §4.6.4: a single `mx` mechanism MUST NOT cause more than 10
    // address lookups; exceeding 10 MX records returns permerror.
    if (collector.hosts.items.len > 10) return error.LookupLimitExceeded;

    var complete = true;
    for (collector.hosts.items) |host| {
        if (time_compat.milliTimestamp() > deadline_ms) return false;
        dnsQueryA(host, out, allocator) catch |err| {
            if (err == error.DNSTimeout or err == error.DNSTemporaryFailure) complete = false;
        };
    }
    return complete;
}

/// Query MX records and resolve each exchange host's AAAA records (capped at 10
/// exchanges per RFC 7208 §4.6.4).
fn dnsQueryMxAddrs6(name: []const u8, out: *std.ArrayList([16]u8), allocator: std.mem.Allocator, deadline_ms: i64) DnsError!bool {
    const records = dnsQueryMxRecords(allocator, name) catch |err| switch (err) {
        error.DNSNameError => return true,
        else => return err,
    };
    defer {
        for (records) |r| allocator.free(r.host);
        allocator.free(records);
    }
    if (records.len > 10) return error.LookupLimitExceeded;
    var complete = true;
    for (records) |rec| {
        if (time_compat.milliTimestamp() > deadline_ms) return false;
        dnsQueryAAAA(rec.host, out, allocator) catch |err| {
            if (err == error.DNSTimeout or err == error.DNSTemporaryFailure) complete = false;
        };
    }
    return complete;
}

// =============================================================================
// SPF (Sender Policy Framework) Implementation - RFC 7208
// =============================================================================
//
// ## Overview
// SPF is an email authentication method that allows domain owners to specify
// which mail servers are authorized to send email on behalf of their domain.
// This prevents email spoofing by verifying the sending server's IP address
// against the domain's published SPF record in DNS.
//
// ## Algorithm Flow
// 1. Extract the domain from the MAIL FROM address (or HELO if empty)
// 2. Query DNS for TXT records at the domain
// 3. Find the record starting with "v=spf1"
// 4. Evaluate each mechanism in order (left to right)
// 5. Return the result of the first matching mechanism (or default neutral)
//
// ## Mechanism Evaluation Order (RFC 7208 Section 4.6)
// Mechanisms are evaluated strictly in order. First match wins:
//
//   +all    → PASS      (IP is authorized)
//   -all    → FAIL      (IP is NOT authorized - reject)
//   ~all    → SOFTFAIL  (IP probably not authorized - accept but mark)
//   ?all    → NEUTRAL   (No policy assertion)
//
// ## Supported Mechanisms
// - `all`          : Matches all IPs (usually last, with qualifier)
// - `ip4:x.x.x.x`  : Match specific IPv4 address or CIDR range
// - `ip6:xxxx::xx` : Match specific IPv6 address or CIDR range
// - `a`            : Match if IP is in domain's A/AAAA records
// - `mx`           : Match if IP is in domain's MX records
// - `include:dom`  : Recursively check another domain's SPF
//
// ## CIDR Matching Algorithm
// For `ip4:192.168.1.0/24`:
// 1. Parse the IP address from the mechanism (192.168.1.0)
// 2. Parse the prefix length (24)
// 3. Create a bitmask: ~0 << (32 - prefix_len) = 0xFFFFFF00
// 4. Compare: (client_ip & mask) == (network_ip & mask)
//
// Example: Client IP 192.168.1.100 vs 192.168.1.0/24
//   Client:  192.168.1.100 = 0xC0A80164
//   Network: 192.168.1.0   = 0xC0A80100
//   Mask:    /24           = 0xFFFFFF00
//   Client & Mask  = 0xC0A80100
//   Network & Mask = 0xC0A80100  → MATCH!
//
// ## Security Considerations
// - Limit DNS lookups to 10 to prevent DoS (RFC 7208 Section 4.6.4)
// - Void lookups (failed DNS) count toward the limit
// - Handle DNS timeouts gracefully with TempError result
// =============================================================================

/// SPF validation result
pub const SPFResult = enum {
    none, // No SPF record found
    neutral, // Domain does not assert policy
    pass, // IP is authorized
    fail, // IP is not authorized
    softfail, // IP is probably not authorized
    temperror, // Temporary error during lookup
    permerror, // Permanent error in SPF record

    pub fn toString(self: SPFResult) []const u8 {
        return switch (self) {
            .none => "none",
            .neutral => "neutral",
            .pass => "pass",
            .fail => "fail",
            .softfail => "softfail",
            .temperror => "temperror",
            .permerror => "permerror",
        };
    }

    pub fn shouldAccept(self: SPFResult) bool {
        return switch (self) {
            .pass, .neutral, .none, .softfail => true,
            .fail, .temperror, .permerror => false,
        };
    }
};

/// SPF validator for incoming mail (RFC 7208)
pub const SPFValidator = struct {
    allocator: std.mem.Allocator,
    /// The sender being checked, for macros. Set by `validate`.
    sender: []const u8 = "",
    helo: []const u8 = "",
    deadline_ms: i64 = std.math.maxInt(i64),

    /// A record can ask for over a hundred lookups, each as slow as the
    /// sender's name servers like. RFC 7208 §4.6.4 suggests 20 seconds.
    const time_limit_ms = 20_000;

    pub fn init(allocator: std.mem.Allocator) SPFValidator {
        return .{ .allocator = allocator };
    }

    /// Validate SPF for a given sender and IP
    /// Returns SPFResult indicating whether the IP is authorized
    pub fn validate(
        self: *SPFValidator,
        ip_addr: []const u8,
        mail_from: []const u8,
        helo_domain: []const u8,
    ) !SPFResult {
        // RFC 7208 §2.4: the checked identity is MAIL FROM; if it is empty
        // (e.g. bounce), fall back to the HELO domain.
        const domain = self.extractDomain(mail_from) orelse blk: {
            if (helo_domain.len == 0) return .none;
            break :blk helo_domain;
        };

        self.sender = mail_from;
        self.helo = helo_domain;
        self.deadline_ms = time_compat.milliTimestamp() + time_limit_ms;

        // DNS lookup budget (RFC 7208 §4.6.4): max 10 mechanism lookups, max 2 void lookups.
        var lookups: u32 = 0;
        var void_lookups: u32 = 0;
        return self.checkHost(domain, ip_addr, &lookups, &void_lookups) catch |err| switch (err) {
            error.DNSTemporaryFailure => .temperror,
            else => .permerror, // InvalidSPF, LookupLimitExceeded, OOM, etc.
        };
    }

    /// check_host() per RFC 7208 §4: query the SPF record for `domain` and
    /// evaluate its mechanisms against `ip_addr`.
    fn checkHost(self: *SPFValidator, domain: []const u8, ip_addr: []const u8, lookups: *u32, void_lookups: *u32) !SPFResult {
        if (time_compat.milliTimestamp() > self.deadline_ms) return error.DNSTemporaryFailure;
        const spf_record = dnsQueryTxt(self.allocator, domain, "v=spf1") catch |err| switch (err) {
            // Genuine DNS transient failures => SPF temperror; multiple SPF
            // records => permerror (RFC 7208 §4.5); NXDOMAIN/no answer => none.
            error.DNSTimeout, error.DNSTemporaryFailure => return error.DNSTemporaryFailure,
            error.MultipleRecords => return error.InvalidSPF,
            else => return .none,
        };
        defer if (spf_record) |record| self.allocator.free(record);

        if (spf_record == null) {
            void_lookups.* += 1;
            if (void_lookups.* > 2) return error.LookupLimitExceeded;
            return .none;
        }

        return self.evaluateSPF(spf_record.?, ip_addr, domain, lookups, void_lookups);
    }

    fn extractDomain(self: *SPFValidator, email: []const u8) ?[]const u8 {
        _ = self;
        const at_pos = std.mem.lastIndexOfScalar(u8, email, '@') orelse return null;
        if (at_pos + 1 >= email.len) return null;
        return email[at_pos + 1 ..];
    }

    fn evaluateSPF(self: *SPFValidator, record: []const u8, ip_addr: []const u8, domain: []const u8, lookups: *u32, void_lookups: *u32) anyerror!SPFResult {
        // Parse SPF mechanisms
        var mechanisms = std.mem.splitScalar(u8, record, ' ');

        // First should be version (RFC 7208 §4.5, case-insensitive)
        const version = mechanisms.next() orelse return error.InvalidSPF;
        if (!std.ascii.eqlIgnoreCase(version, "v=spf1")) {
            return error.InvalidSPF;
        }

        // RFC 7208 §6.1: redirect= modifier only takes effect if no mechanism
        // matches and no `all` mechanism is present; duplicate redirect= is permerror.
        var redirect_target: ?[]const u8 = null;
        var saw_all = false;

        // Evaluate mechanisms in order
        while (mechanisms.next()) |mechanism| {
            const trimmed = std.mem.trim(u8, mechanism, " \t");
            if (trimmed.len == 0) continue;

            // Check modifiers (contain '=' before any ':')
            if (std.mem.indexOfScalar(u8, trimmed, '=')) |eq| {
                const colon = std.mem.indexOfScalar(u8, trimmed, ':');
                if (colon == null or eq < colon.?) {
                    if (std.ascii.startsWithIgnoreCase(trimmed, "redirect=")) {
                        if (redirect_target != null) return error.InvalidSPF;
                        const target = trimmed["redirect=".len..];
                        if (target.len == 0) return error.InvalidSPF;
                        redirect_target = target;
                    }
                    continue;
                }
            }

            if (try self.evaluateMechanism(trimmed, ip_addr, domain, lookups, void_lookups, &saw_all)) |result| {
                return result;
            }
        }

        if (!saw_all) {
            if (redirect_target) |target| {
                lookups.* += 1;
                if (lookups.* > 10) return error.LookupLimitExceeded;
                const name = try self.expand(target, ip_addr, domain);
                defer self.allocator.free(name);
                const redir = try self.checkHost(name, ip_addr, lookups, void_lookups);
                // RFC 7208 §6.1: if the redirect target has no SPF record, return permerror.
                return if (redir == .none) .permerror else redir;
            }
        }

        // Default is neutral
        return .neutral;
    }

    // Explicit error set (anyerror) breaks the inferred-error-set dependency
    // loop between checkHost -> evaluateSPF -> evaluateMechanism -> checkHost.
    // Returns null when the mechanism does NOT match (distinct from `?` neutral match).
    fn evaluateMechanism(
        self: *SPFValidator,
        trimmed: []const u8,
        ip_addr: []const u8,
        domain: []const u8,
        lookups: *u32,
        void_lookups: *u32,
        saw_all: *bool,
    ) anyerror!?SPFResult {
        if (trimmed.len == 0) return null;

        // Parse qualifier (+ - ~ ?)
        var qualifier: u8 = '+';
        var mech = trimmed;

        if (trimmed[0] == '+' or trimmed[0] == '-' or trimmed[0] == '~' or trimmed[0] == '?') {
            qualifier = trimmed[0];
            mech = trimmed[1..];
        }

        // Evaluate mechanism type (RFC 7208 §4.6: mechanism names are case-insensitive)
        const is_match = blk: {
            if (std.ascii.eqlIgnoreCase(mech, "all")) {
                saw_all.* = true;
                break :blk true;
            } else if (std.ascii.startsWithIgnoreCase(mech, "ip4:")) {
                break :blk try self.matchIPv4Strict(ip_addr, mech[4..]);
            } else if (std.ascii.startsWithIgnoreCase(mech, "ip6:")) {
                break :blk try self.matchIPv6Strict(ip_addr, mech[4..]);
            } else if (std.ascii.eqlIgnoreCase(mech, "a") or std.ascii.startsWithIgnoreCase(mech, "a:") or std.ascii.startsWithIgnoreCase(mech, "a/")) {
                lookups.* += 1;
                if (lookups.* > 10) return error.LookupLimitExceeded;
                break :blk try self.matchA(mech, ip_addr, domain, void_lookups);
            } else if (std.ascii.eqlIgnoreCase(mech, "mx") or std.ascii.startsWithIgnoreCase(mech, "mx:") or std.ascii.startsWithIgnoreCase(mech, "mx/")) {
                lookups.* += 1;
                if (lookups.* > 10) return error.LookupLimitExceeded;
                break :blk try self.matchMX(mech, ip_addr, domain, void_lookups);
            } else if (std.ascii.startsWithIgnoreCase(mech, "include:")) {
                lookups.* += 1;
                if (lookups.* > 10) return error.LookupLimitExceeded;
                const inc_domain = try self.expand(mech["include:".len..], ip_addr, domain);
                defer self.allocator.free(inc_domain);
                const inc_result = try self.checkHost(inc_domain, ip_addr, lookups, void_lookups);
                // RFC 7208 §5.2: propagate temperror/permerror/none; only pass matches.
                switch (inc_result) {
                    .pass => break :blk true,
                    .temperror => return error.DNSTemporaryFailure,
                    .permerror, .none => return error.InvalidSPF,
                    .fail, .softfail, .neutral => break :blk false,
                }
            } else if (std.ascii.startsWithIgnoreCase(mech, "exists:")) {
                lookups.* += 1;
                if (lookups.* > 10) return error.LookupLimitExceeded;
                if (time_compat.milliTimestamp() > self.deadline_ms) return error.DNSTemporaryFailure;
                const name = try self.expand(mech["exists:".len..], ip_addr, domain);
                defer self.allocator.free(name);
                break :blk try self.nameExists(name, void_lookups);
            } else if (std.ascii.eqlIgnoreCase(mech, "ptr") or std.ascii.startsWithIgnoreCase(mech, "ptr:")) {
                // Deprecated (RFC 7208 §5.5) and never matched here; counts toward the lookup limit.
                lookups.* += 1;
                if (lookups.* > 10) return error.LookupLimitExceeded;
                break :blk false;
            } else {
                // RFC 7208 §4.6.1: unknown mechanisms are a syntax error (permerror).
                return error.InvalidSPF;
            }
        };

        if (!is_match) {
            return null;
        }

        // Return result based on qualifier
        return switch (qualifier) {
            '+' => .pass,
            '-' => .fail,
            '~' => .softfail,
            '?' => .neutral,
            else => .neutral,
        };
    }

    fn nameExists(self: *SPFValidator, name: []const u8, void_lookups: *u32) !bool {
        // Always an A lookup, also for an IPv6 sender (RFC 7208 §5.7).
        var found: std.ArrayList([4]u8) = .empty;
        defer found.deinit(self.allocator);
        dnsQueryA(name, &found, self.allocator) catch |err| switch (err) {
            error.DNSTimeout, error.DNSTemporaryFailure => return error.DNSTemporaryFailure,
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        };
        if (found.items.len != 0) return true;
        void_lookups.* += 1;
        if (void_lookups.* > 2) return error.LookupLimitExceeded;
        return false;
    }

    /// Replace the macros in a domain name (RFC 7208 §7), such as the
    /// `%{ir}.%{v}.%{d}` that large senders publish. Caller owns the result.
    fn expand(self: *SPFValidator, spec: []const u8, ip_addr: []const u8, domain: []const u8) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);
        var rest = spec;
        while (std.mem.indexOfScalar(u8, rest, '%')) |percent| {
            try out.appendSlice(self.allocator, rest[0..percent]);
            rest = rest[percent + 1 ..];
            if (rest.len == 0) return error.InvalidSPF;
            switch (rest[0]) {
                '%' => try out.append(self.allocator, '%'),
                '_' => try out.append(self.allocator, ' '),
                '-' => try out.appendSlice(self.allocator, "%20"),
                '{' => {
                    const close = std.mem.indexOfScalar(u8, rest, '}') orelse return error.InvalidSPF;
                    if (close < 2) return error.InvalidSPF;
                    try self.expandMacro(&out, rest[1..close], ip_addr, domain);
                    rest = rest[close + 1 ..];
                    continue;
                },
                else => return error.InvalidSPF,
            }
            rest = rest[1..];
        }
        try out.appendSlice(self.allocator, rest);
        // A name that grew past the DNS limit loses labels from the left.
        while (out.items.len > 253) {
            const dot = std.mem.indexOfScalar(u8, out.items, '.') orelse return error.InvalidSPF;
            out.replaceRangeAssumeCapacity(0, dot + 1, "");
        }
        return out.toOwnedSlice(self.allocator);
    }

    fn expandMacro(self: *SPFValidator, out: *std.ArrayList(u8), macro: []const u8, ip_addr: []const u8, domain: []const u8) !void {
        const at = std.mem.lastIndexOfScalar(u8, self.sender, '@');
        const client6 = parseIp6(ip_addr);
        // An IPv4 client on a dual-stack socket arrives as ::ffff:a.b.c.d.
        const mapped = client6 != null and std.mem.eql(u8, client6.?[0..12], &(@as([10]u8, @splat(0)) ++ [_]u8{ 0xff, 0xff }));
        var ip_buf: [64]u8 = undefined;
        const ip: []const u8 = if (client6) |bytes| blk: {
            if (mapped) break :blk try std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}", .{ bytes[12], bytes[13], bytes[14], bytes[15] });
            const digits = std.fmt.bytesToHex(bytes, .lower);
            for (digits, 0..) |digit, i| {
                ip_buf[i * 2] = digit;
                ip_buf[i * 2 + 1] = '.';
            }
            break :blk ip_buf[0..63];
        } else ip_addr;
        var sender_buf: [512]u8 = undefined;
        const value: []const u8 = switch (std.ascii.toLower(macro[0])) {
            's' => if (at != null) self.sender else try std.fmt.bufPrint(&sender_buf, "postmaster@{s}", .{self.helo}),
            'l' => if (at) |i| self.sender[0..i] else "postmaster",
            'o' => if (at) |i| self.sender[i + 1 ..] else self.helo,
            'd' => domain,
            'i' => ip,
            'v' => if (client6 != null and !mapped) "ip6" else "in-addr",
            'h' => self.helo,
            // The validated name of the client. RFC 7208 §5.5 advises against
            // looking it up, and names this as the answer when there is none.
            'p' => "unknown",
            else => return error.InvalidSPF,
        };

        // Transformers: how many labels to keep, whether to reverse, and
        // which characters separate labels.
        var i: usize = 1;
        while (i < macro.len and std.ascii.isDigit(macro[i])) i += 1;
        const keep: usize = if (i == 1) std.math.maxInt(usize) else std.fmt.parseInt(usize, macro[1..i], 10) catch return error.InvalidSPF;
        if (keep == 0) return error.InvalidSPF;
        const reverse = i < macro.len and std.ascii.toLower(macro[i]) == 'r';
        if (reverse) i += 1;
        const separators = if (i < macro.len) macro[i..] else ".";
        for (separators) |c| if (std.mem.indexOfScalar(u8, ".-+,/_=", c) == null) return error.InvalidSPF;

        var labels: std.ArrayList([]const u8) = .empty;
        defer labels.deinit(self.allocator);
        var parts = std.mem.splitAny(u8, value, separators);
        while (parts.next()) |label| try labels.append(self.allocator, label);
        if (reverse) std.mem.reverse([]const u8, labels.items);
        const first = labels.items.len -| keep;
        for (labels.items[first..], 0..) |label, n| {
            if (n != 0) try out.append(self.allocator, '.');
            try out.appendSlice(self.allocator, label);
        }
    }

    /// Parse optional `/v4`, `//v6`, or `/v4//v6` dual-CIDR suffixes and target
    /// domain from an a/mx mechanism per RFC 7208 §5.3/§5.4.
    fn parseDomainSpec(mech: []const u8, kind_len: usize, default_domain: []const u8) !struct { domain: []const u8, prefix4: u8, prefix6: u8 } {
        var rest = mech[kind_len..];
        var prefix4: u8 = 32;
        var prefix6: u8 = 128;
        if (std.mem.indexOf(u8, rest, "//")) |dslash| {
            const p6 = std.fmt.parseInt(u8, rest[dslash + 2 ..], 10) catch return error.InvalidSPF;
            if (p6 > 128) return error.InvalidSPF;
            prefix6 = p6;
            rest = rest[0..dslash];
        }
        if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
            const p4 = std.fmt.parseInt(u8, rest[slash + 1 ..], 10) catch return error.InvalidSPF;
            if (p4 > 32) return error.InvalidSPF;
            prefix4 = p4;
            rest = rest[0..slash];
        }
        var dom = default_domain;
        if (rest.len > 0) {
            if (rest[0] != ':' or rest.len == 1) return error.InvalidSPF;
            dom = rest[1..];
        }
        return .{ .domain = dom, .prefix4 = prefix4, .prefix6 = prefix6 };
    }

    fn matchA(self: *SPFValidator, mech: []const u8, ip_addr: []const u8, domain: []const u8, void_lookups: *u32) !bool {
        if (time_compat.milliTimestamp() > self.deadline_ms) return error.DNSTemporaryFailure;
        var spec = try parseDomainSpec(mech, 1, domain); // "a".len == 1
        const target = try self.expand(spec.domain, ip_addr, domain);
        defer self.allocator.free(target);
        spec.domain = target;
        if (parseIp6(ip_addr)) |client6| {
            var addrs6: std.ArrayList([16]u8) = .empty;
            defer addrs6.deinit(self.allocator);
            dnsQueryAAAA(spec.domain, &addrs6, self.allocator) catch |err| switch (err) {
                error.DNSTimeout, error.DNSTemporaryFailure => return error.DNSTemporaryFailure,
                error.OutOfMemory => return error.OutOfMemory,
                else => return false,
            };
            if (addrs6.items.len == 0) {
                void_lookups.* += 1;
                if (void_lookups.* > 2) return error.LookupLimitExceeded;
            }
            return matchAnyAddr6(client6, addrs6.items, spec.prefix6);
        }
        var addrs: std.ArrayList([4]u8) = .empty;
        defer addrs.deinit(self.allocator);
        dnsQueryA(spec.domain, &addrs, self.allocator) catch |err| switch (err) {
            error.DNSTimeout, error.DNSTemporaryFailure => return error.DNSTemporaryFailure,
            error.OutOfMemory => return error.OutOfMemory,
            else => return false,
        };
        if (addrs.items.len == 0) {
            void_lookups.* += 1;
            if (void_lookups.* > 2) return error.LookupLimitExceeded;
        }
        return self.matchAnyAddr(ip_addr, addrs.items, spec.prefix4);
    }

    fn matchMX(self: *SPFValidator, mech: []const u8, ip_addr: []const u8, domain: []const u8, void_lookups: *u32) !bool {
        if (time_compat.milliTimestamp() > self.deadline_ms) return error.DNSTemporaryFailure;
        var spec = try parseDomainSpec(mech, 2, domain); // "mx".len == 2
        const target = try self.expand(spec.domain, ip_addr, domain);
        defer self.allocator.free(target);
        spec.domain = target;
        if (parseIp6(ip_addr)) |client6| {
            var addrs6: std.ArrayList([16]u8) = .empty;
            defer addrs6.deinit(self.allocator);
            const complete = dnsQueryMxAddrs6(spec.domain, &addrs6, self.allocator, self.deadline_ms) catch |err| switch (err) {
                error.DNSTimeout, error.DNSTemporaryFailure => return error.DNSTemporaryFailure,
                error.LookupLimitExceeded => return error.LookupLimitExceeded,
                error.OutOfMemory => return error.OutOfMemory,
                else => return false,
            };
            if (addrs6.items.len == 0 and complete) {
                void_lookups.* += 1;
                if (void_lookups.* > 2) return error.LookupLimitExceeded;
            }
            if (matchAnyAddr6(client6, addrs6.items, spec.prefix6)) return true;
            return if (complete) false else error.DNSTemporaryFailure;
        }
        var addrs: std.ArrayList([4]u8) = .empty;
        defer addrs.deinit(self.allocator);
        const complete = dnsQueryMxAddrs(spec.domain, &addrs, self.allocator, self.deadline_ms) catch |err| switch (err) {
            error.DNSTimeout, error.DNSTemporaryFailure => return error.DNSTemporaryFailure,
            error.LookupLimitExceeded => return error.LookupLimitExceeded,
            error.OutOfMemory => return error.OutOfMemory,
            else => return false,
        };
        if (addrs.items.len == 0 and complete) {
            void_lookups.* += 1;
            if (void_lookups.* > 2) return error.LookupLimitExceeded;
        }
        if (self.matchAnyAddr(ip_addr, addrs.items, spec.prefix4)) return true;
        return if (complete) false else error.DNSTemporaryFailure;
    }

    fn matchAnyAddr6(addr_bytes: [16]u8, nets: []const [16]u8, prefix_len: u8) bool {
        for (nets) |net_bytes| {
            var bits_left: u16 = prefix_len;
            var i: usize = 0;
            var matched = true;
            while (i < 16) : (i += 1) {
                if (bits_left == 0) break;
                if (bits_left >= 8) {
                    if (addr_bytes[i] != net_bytes[i]) {
                        matched = false;
                        break;
                    }
                    bits_left -= 8;
                } else {
                    const mask: u8 = @as(u8, 0xFF) << @intCast(8 - bits_left);
                    if ((addr_bytes[i] & mask) != (net_bytes[i] & mask)) {
                        matched = false;
                        break;
                    }
                    bits_left = 0;
                }
            }
            if (matched) return true;
        }
        return false;
    }

    fn matchAnyAddr(self: *SPFValidator, ip_addr: []const u8, addrs: []const [4]u8, prefix: u8) bool {
        for (addrs) |a| {
            var netbuf: [16]u8 = undefined;
            const net = std.fmt.bufPrint(&netbuf, "{d}.{d}.{d}.{d}", .{ a[0], a[1], a[2], a[3] }) catch continue;
            if (self.matchCIDR(ip_addr, net, prefix)) return true;
        }
        return false;
    }

    fn matchIPv6Strict(self: *SPFValidator, ip_addr: []const u8, ip_spec: []const u8) !bool {
        _ = self;
        var prefix_len: u8 = 128;
        var network = ip_spec;
        if (std.mem.indexOfScalar(u8, ip_spec, '/')) |slash_pos| {
            network = ip_spec[0..slash_pos];
            prefix_len = std.fmt.parseInt(u8, ip_spec[slash_pos + 1 ..], 10) catch return error.InvalidSPF;
            if (prefix_len > 128) return error.InvalidSPF;
        }
        const net_bytes: [16]u8 = parseIp6(network) orelse return error.InvalidSPF;
        const addr_bytes: [16]u8 = parseIp6(ip_addr) orelse return false;
        return matchAnyAddr6(addr_bytes, &.{net_bytes}, prefix_len);
    }

    fn matchIPv4Strict(self: *SPFValidator, ip_addr: []const u8, ip_spec: []const u8) !bool {
        var prefix_len: u8 = 32;
        var network = ip_spec;
        if (std.mem.indexOfScalar(u8, ip_spec, '/')) |slash_pos| {
            network = ip_spec[0..slash_pos];
            prefix_len = std.fmt.parseInt(u8, ip_spec[slash_pos + 1 ..], 10) catch return error.InvalidSPF;
            if (prefix_len > 32) return error.InvalidSPF;
        }
        if (parseIp4(network) == null) return error.InvalidSPF;
        return self.matchCIDR(ip_addr, network, prefix_len);
    }

    fn matchIPv6(self: *SPFValidator, ip_addr: []const u8, ip_spec: []const u8) bool {
        return self.matchIPv6Strict(ip_addr, ip_spec) catch false;
    }

    fn matchIPv4(self: *SPFValidator, ip_addr: []const u8, ip_spec: []const u8) bool {
        return self.matchIPv4Strict(ip_addr, ip_spec) catch false;
    }

    fn matchCIDR(self: *SPFValidator, ip_addr: []const u8, network: []const u8, prefix_len: u8) bool {
        _ = self;

        // Parse both addresses as IPv4 (host order), unwrapping IPv4-mapped IPv6 (::ffff:a.b.c.d).
        const addr_bits = parseIp4(ip_addr) orelse blk: {
            const v6 = parseIp6(ip_addr) orelse return false;
            if (!std.mem.allEqual(u8, v6[0..10], 0) or v6[10] != 0xFF or v6[11] != 0xFF) return false;
            break :blk (@as(u32, v6[12]) << 24) | (@as(u32, v6[13]) << 16) | (@as(u32, v6[14]) << 8) | @as(u32, v6[15]);
        };
        const net_bits = parseIp4(network) orelse return false;

        // Create network mask (guard prefix_len to avoid shift overflow).
        const mask: u32 = if (prefix_len == 0) 0 else if (prefix_len >= 32) ~@as(u32, 0) else ~@as(u32, 0) << @intCast(32 - prefix_len);

        return (addr_bits & mask) == (net_bits & mask);
    }
};

/// SPF record builder for publishing
pub const SPFRecordBuilder = struct {
    mechanisms: std.ArrayList([]const u8),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) SPFRecordBuilder {
        return .{
            .mechanisms = .empty,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *SPFRecordBuilder) void {
        for (self.mechanisms.items) |mech| {
            self.allocator.free(mech);
        }
        self.mechanisms.deinit(self.allocator);
    }

    pub fn allowIP(self: *SPFRecordBuilder, ip: []const u8) !void {
        const mech = try std.fmt.allocPrint(self.allocator, "ip4:{s}", .{ip});
        try self.mechanisms.append(self.allocator, mech);
    }

    pub fn allowMX(self: *SPFRecordBuilder) !void {
        const mech = try self.allocator.dupe(u8, "mx");
        try self.mechanisms.append(self.allocator, mech);
    }

    pub fn allowA(self: *SPFRecordBuilder) !void {
        const mech = try self.allocator.dupe(u8, "a");
        try self.mechanisms.append(self.allocator, mech);
    }

    pub fn includeDomain(self: *SPFRecordBuilder, domain: []const u8) !void {
        const mech = try std.fmt.allocPrint(self.allocator, "include:{s}", .{domain});
        try self.mechanisms.append(self.allocator, mech);
    }

    pub fn setAll(self: *SPFRecordBuilder, policy: SPFResult) !void {
        const qualifier: []const u8 = switch (policy) {
            .pass => "+",
            .fail => "-",
            .softfail => "~",
            .neutral => "?",
            else => "?",
        };
        const mech = try std.fmt.allocPrint(self.allocator, "{s}all", .{qualifier});
        try self.mechanisms.append(self.allocator, mech);
    }

    pub fn build(self: *SPFRecordBuilder) ![]const u8 {
        var record: std.ArrayList(u8) = .empty;
        defer record.deinit(self.allocator);

        try record.appendSlice(self.allocator, "v=spf1");

        for (self.mechanisms.items) |mech| {
            try record.appendSlice(self.allocator, " ");
            try record.appendSlice(self.allocator, mech);
        }

        return try record.toOwnedSlice(self.allocator);
    }
};

test "SPF macros expand as RFC 7208 section 7.4 shows" {
    const t = std.testing;
    var v = SPFValidator.init(t.allocator);
    v.sender = "strong-bad@email.example.com";
    v.helo = "mx.example.org";
    const cases = [_][3][]const u8{
        .{ "%{s}", "192.0.2.3", "strong-bad@email.example.com" },
        .{ "%{o}", "192.0.2.3", "email.example.com" },
        .{ "%{d4}", "192.0.2.3", "email.example.com" },
        .{ "%{d2}", "192.0.2.3", "example.com" },
        .{ "%{dr}", "192.0.2.3", "com.example.email" },
        .{ "%{d2r}", "192.0.2.3", "example.email" },
        .{ "%{l-}", "192.0.2.3", "strong.bad" },
        .{ "%{lr-}", "192.0.2.3", "bad.strong" },
        .{ "%{ir}.%{v}._spf.%{d2}", "192.0.2.3", "3.2.0.192.in-addr._spf.example.com" },
        .{ "%{ir}.%{v}._spf.%{d2}", "::ffff:192.0.2.3", "3.2.0.192.in-addr._spf.example.com" },
        .{ "%{ir}.%{v}._spf.%{d2}", "2001:db8::cb01", "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com" },
        .{ "spf.%{h}", "192.0.2.3", "spf.mx.example.org" },
        .{ "plain.example.com", "192.0.2.3", "plain.example.com" },
    };
    for (cases) |case| {
        const got = try v.expand(case[0], case[1], "email.example.com");
        defer t.allocator.free(got);
        try t.expectEqualStrings(case[2], got);
    }
    for ([_][]const u8{ "%", "%{", "%{}", "%{x}", "%{d0}", "%{d2!}", "%a" }) |bad|
        try t.expectError(error.InvalidSPF, v.expand(bad, "192.0.2.3", "example.com"));
    const long = try v.expand("%{d}.%{d}.%{d}.%{d}.%{d}.%{d}.%{d}.%{d}.%{d}.%{d}.%{d}.%{d}.%{d}.%{d}.%{d}.%{d}", "192.0.2.3", "email.example.com");
    defer t.allocator.free(long);
    try t.expect(long.len <= 253 and std.mem.endsWith(u8, long, ".email.example.com"));
}

test "SPF gives up as a temporary error once time runs out" {
    var v = SPFValidator.init(std.testing.allocator);
    v.deadline_ms = 0;
    var lookups: u32 = 0;
    var voids: u32 = 0;
    try std.testing.expectError(error.DNSTemporaryFailure, v.checkHost("example.com", "192.0.2.3", &lookups, &voids));
    try std.testing.expectError(error.DNSTemporaryFailure, v.evaluateSPF("v=spf1 mx -all", "192.0.2.3", "example.com", &lookups, &voids));
}

test "SPF result conversion" {
    const testing = std.testing;

    try testing.expectEqualStrings("pass", SPFResult.pass.toString());
    try testing.expectEqualStrings("fail", SPFResult.fail.toString());

    try testing.expect(SPFResult.pass.shouldAccept());
    try testing.expect(!SPFResult.fail.shouldAccept());
}

test "SPF domain extraction" {
    const testing = std.testing;
    var validator = SPFValidator.init(testing.allocator);

    const domain = validator.extractDomain("user@example.com");
    try testing.expectEqualStrings("example.com", domain.?);
}

test "SPF IPv4 CIDR matching" {
    const testing = std.testing;
    var validator = SPFValidator.init(testing.allocator);

    // Same network
    try testing.expect(validator.matchCIDR("192.168.1.100", "192.168.1.0", 24));

    // Different network
    try testing.expect(!validator.matchCIDR("192.168.2.100", "192.168.1.0", 24));

    // Exact match with /32
    try testing.expect(validator.matchCIDR("192.168.1.100", "192.168.1.100", 32));
}

test "SPF record builder" {
    const testing = std.testing;
    var builder = SPFRecordBuilder.init(testing.allocator);
    defer builder.deinit();

    try builder.allowIP("192.168.1.1");
    try builder.allowMX();
    try builder.setAll(.softfail);

    const record = try builder.build();
    defer testing.allocator.free(record);

    try testing.expectEqualStrings("v=spf1 ip4:192.168.1.1 mx ~all", record);
}

test "SPF neutral qualifier, case-insensitive mechanisms, and deferred redirect" {
    const testing = std.testing;
    var validator = SPFValidator.init(testing.allocator);

    // ? qualifier must return .neutral immediately instead of falling through to -all
    var lookups: u32 = 0;
    var voids: u32 = 0;
    const neutral_res = try validator.evaluateSPF("v=spf1 ?ip4:192.0.2.1 -all", "192.0.2.1", "example.com", &lookups, &voids);
    try testing.expectEqual(SPFResult.neutral, neutral_res);

    // Case-insensitive version and mechanism names
    lookups = 0;
    voids = 0;
    const upper_res = try validator.evaluateSPF("V=SPF1 IP4:192.0.2.0/24 -ALL", "192.0.2.42", "example.com", &lookups, &voids);
    try testing.expectEqual(SPFResult.pass, upper_res);

    // redirect= before a matching mechanism is ignored (RFC 7208 §6.1)
    lookups = 0;
    voids = 0;
    const redir_ignored = try validator.evaluateSPF("v=spf1 redirect=nonexistent.invalid ip4:192.0.2.1 -all", "192.0.2.1", "example.com", &lookups, &voids);
    try testing.expectEqual(SPFResult.pass, redir_ignored);

    // Duplicate redirect=, unknown mechanism, and invalid CIDRs are permerror (InvalidSPF)
    lookups = 0;
    voids = 0;
    try testing.expectError(error.InvalidSPF, validator.evaluateSPF("v=spf1 redirect=a.example redirect=b.example", "192.0.2.1", "example.com", &lookups, &voids));
    try testing.expectError(error.InvalidSPF, validator.evaluateSPF("v=spf1 bogusmech -all", "192.0.2.1", "example.com", &lookups, &voids));
    try testing.expectError(error.InvalidSPF, validator.evaluateSPF("v=spf1 ip4:192.0.2.1/33 -all", "192.0.2.1", "example.com", &lookups, &voids));
    try testing.expectError(error.InvalidSPF, validator.evaluateSPF("v=spf1 ip6:2001::db8::1 -all", "2001:db8::1", "example.com", &lookups, &voids));
    try testing.expect(parseIp6("2001::db8::1") == null);
    try testing.expectError(error.DNSFormatError, skipName(&[_]u8{ 0x40, 'a', 0 }, 0));
}
