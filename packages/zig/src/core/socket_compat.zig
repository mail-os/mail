// Socket compatibility layer for Zig 0.16
// Provides synchronous socket operations using posix APIs
const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;

/// Open an outbound IPv4 stream socket with close-on-exec enabled.
pub fn openOutbound(family: AddressFamily) !posix.socket_t {
    // Linux can set the flag atomically. Darwin's libc rejects the shim bit.
    const flags = if (builtin.os.tag == .linux) posix.SOCK.CLOEXEC else 0;
    const domain: c_uint = if (family == .ipv4) posix.AF.INET else posix.AF.INET6;
    const fd = std.c.socket(domain, posix.SOCK.STREAM | flags, 0);
    if (fd < 0) return error.SocketCreateFailed;
    errdefer _ = std.c.close(fd);
    if (builtin.os.tag != .linux and std.c.fcntl(fd, std.c.F.SETFD, @as(c_int, std.c.FD_CLOEXEC)) < 0)
        return error.SocketSetupFailed;
    if (@hasDecl(posix.SO, "NOSIGPIPE")) {
        const one: c_int = 1;
        _ = setOption(fd, posix.SOL.SOCKET, posix.SO.NOSIGPIPE, std.mem.asBytes(&one)) catch {};
    }
    return fd;
}

test "outbound sockets are close-on-exec" {
    for ([_]AddressFamily{ .ipv4, .ipv6 }) |family| {
        const fd = openOutbound(family) catch |err| {
            // A host can run without IPv6.
            if (family == .ipv6) continue;
            return err;
        };
        defer _ = std.c.close(fd);
        const flags = std.c.fcntl(fd, std.c.F.GETFD, @as(c_int, 0));
        try std.testing.expect(flags >= 0 and (flags & std.c.FD_CLOEXEC) != 0);
    }
}

pub const AddressFamily = enum { ipv4, ipv6 };

pub const Address = struct {
    family: AddressFamily,
    port: u16,
    addr: union {
        ipv4: [4]u8,
        ipv6: [16]u8,
    },

    pub fn parseIp(host: []const u8, port: u16) !Address {
        // Try IPv4 first
        if (parseIpv4(host)) |ipv4| {
            return .{
                .family = .ipv4,
                .port = port,
                .addr = .{ .ipv4 = ipv4 },
            };
        }
        // Try IPv6
        if (parseIpv6(host)) |ipv6| {
            return .{
                .family = .ipv6,
                .port = port,
                .addr = .{ .ipv6 = ipv6 },
            };
        }
        return error.InvalidAddress;
    }

    fn parseIpv4(s: []const u8) ?[4]u8 {
        var result: [4]u8 = undefined;
        var idx: usize = 0;
        var octet: u8 = 0;
        var digits: u8 = 0;

        for (s) |c| {
            if (c == '.') {
                if (digits == 0 or idx >= 3) return null;
                result[idx] = octet;
                idx += 1;
                octet = 0;
                digits = 0;
            } else if (c >= '0' and c <= '9') {
                const new_octet = @as(u16, octet) * 10 + (c - '0');
                if (new_octet > 255) return null;
                octet = @intCast(new_octet);
                digits += 1;
                if (digits > 3) return null;
            } else {
                return null;
            }
        }
        if (digits == 0 or idx != 3) return null;
        result[3] = octet;
        return result;
    }

    fn parseIpv6(raw: []const u8) ?[16]u8 {
        var s = raw;
        if (s.len >= 2 and s[0] == '[' and s[s.len - 1] == ']') {
            s = s[1 .. s.len - 1];
        }
        if (s.len == 0 or s.len > 45) return null;

        // Handle optional embedded IPv4 tail (e.g. ::ffff:192.0.2.128)
        var rewritten_buf: [64]u8 = undefined;
        if (std.mem.indexOfScalar(u8, s, '.') != null) {
            const last_colon = std.mem.lastIndexOfScalar(u8, s, ':') orelse return null;
            const v4 = parseIpv4(s[last_colon + 1 ..]) orelse return null;
            const hi: u16 = (@as(u16, v4[0]) << 8) | v4[1];
            const lo: u16 = (@as(u16, v4[2]) << 8) | v4[3];
            s = std.fmt.bufPrint(&rewritten_buf, "{s}{x}:{x}", .{ s[0 .. last_colon + 1], hi, lo }) catch return null;
        }

        var groups: [8]u16 = .{ 0, 0, 0, 0, 0, 0, 0, 0 };
        var head_count: usize = 0;
        var tail: [8]u16 = .{ 0, 0, 0, 0, 0, 0, 0, 0 };
        var tail_count: usize = 0;

        if (std.mem.indexOf(u8, s, "::")) |dc| {
            // Only one "::" compression is valid (RFC 4291).
            if (std.mem.indexOfPos(u8, s, dc + 2, "::") != null) return null;
            const left = s[0..dc];
            const right = s[dc + 2 ..];
            if (left.len > 0) {
                var it = std.mem.splitScalar(u8, left, ':');
                while (it.next()) |part| {
                    if (part.len == 0 or part.len > 4 or head_count >= 8) return null;
                    groups[head_count] = std.fmt.parseInt(u16, part, 16) catch return null;
                    head_count += 1;
                }
            }
            if (right.len > 0) {
                var it = std.mem.splitScalar(u8, right, ':');
                while (it.next()) |part| {
                    if (part.len == 0 or part.len > 4 or tail_count >= 8) return null;
                    tail[tail_count] = std.fmt.parseInt(u16, part, 16) catch return null;
                    tail_count += 1;
                }
            }
            if (head_count + tail_count > 7) return null;
            for (0..tail_count) |i| {
                groups[8 - tail_count + i] = tail[i];
            }
        } else {
            var it = std.mem.splitScalar(u8, s, ':');
            while (it.next()) |part| {
                if (part.len == 0 or part.len > 4 or head_count >= 8) return null;
                groups[head_count] = std.fmt.parseInt(u16, part, 16) catch return null;
                head_count += 1;
            }
            if (head_count != 8) return null;
        }

        var out: [16]u8 = undefined;
        for (groups, 0..) |g, i| {
            out[i * 2] = @truncate(g >> 8);
            out[i * 2 + 1] = @truncate(g & 0xFF);
        }
        return out;
    }

    pub fn toSockaddrIn(self: Address) posix.sockaddr.in {
        return .{
            .family = posix.AF.INET,
            .port = std.mem.nativeToBig(u16, self.port),
            .addr = std.mem.bytesToValue(u32, &self.addr.ipv4),
        };
    }

    pub fn toSockaddrIn6(self: Address) posix.sockaddr.in6 {
        return .{
            .family = posix.AF.INET6,
            .port = std.mem.nativeToBig(u16, self.port),
            .addr = self.addr.ipv6,
            .flowinfo = 0,
            .scope_id = 0,
        };
    }

    pub fn getPosixFamily(self: Address) u32 {
        return if (self.family == .ipv4) posix.AF.INET else posix.AF.INET6;
    }
};

pub const Server = struct {
    fd: posix.socket_t,
    address: Address,

    pub fn listen(address: Address, options: ListenOptions) !Server {
        const family: c_uint = @intCast(address.getPosixFamily());
        // SOCK_CLOEXEC in the socket() type argument is a Linux extension; macOS
        // (and other BSDs) reject it with EINVAL, so set close-on-exec via fcntl
        // after creation instead. On Linux both paths yield the same result.
        const sock_type: c_uint = @intCast(@as(u32, posix.SOCK.STREAM));
        const raw_fd = std.c.socket(family, sock_type, 0);
        if (raw_fd < 0) return error.Unexpected;
        const fd: posix.socket_t = @intCast(raw_fd);
        errdefer _ = std.c.close(fd);

        // Best-effort close-on-exec so child processes don't inherit the socket.
        // Failures are non-fatal but worth a diagnostic — a leaked listen socket
        // could otherwise be inherited by a spawned process.
        const fd_flags = std.c.fcntl(fd, std.c.F.GETFD, @as(c_int, 0));
        if (fd_flags >= 0) {
            if (std.c.fcntl(fd, std.c.F.SETFD, fd_flags | std.c.FD_CLOEXEC) < 0) {
                std.log.warn("Failed to set FD_CLOEXEC on listen socket (port {d}): errno={d}", .{ address.port, std.c._errno().* });
            }
        } else {
            std.log.warn("Failed to read socket flags for FD_CLOEXEC (port {d}): errno={d}", .{ address.port, std.c._errno().* });
        }

        if (options.reuse_address) {
            const one: c_int = 1;
            try setOption(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&one));
            if (options.reuse_port)
                setOption(fd, posix.SOL.SOCKET, posix.SO.REUSEPORT, std.mem.asBytes(&one)) catch {};
        }

        if (address.family == .ipv4) {
            const sockaddr = address.toSockaddrIn();
            if (std.c.bind(fd, @ptrCast(&sockaddr), @sizeOf(@TypeOf(sockaddr))) < 0) {
                const e: posix.E = @fromBackingInt(@intCast(std.c._errno().*));
                std.log.err("bind() failed on port {d}: errno={d}", .{ address.port, @backingInt(e) });
                return switch (e) {
                    .ADDRINUSE => error.AddressInUse,
                    .ADDRNOTAVAIL => error.AddressNotAvailable,
                    .ACCES => error.PermissionDenied,
                    else => error.Unexpected,
                };
            }
        } else {
            const sockaddr = address.toSockaddrIn6();
            if (std.c.bind(fd, @ptrCast(&sockaddr), @sizeOf(@TypeOf(sockaddr))) < 0) {
                const e: posix.E = @fromBackingInt(@intCast(std.c._errno().*));
                std.log.err("bind() failed on port {d}: errno={d}", .{ address.port, @backingInt(e) });
                return switch (e) {
                    .ADDRINUSE => error.AddressInUse,
                    .ADDRNOTAVAIL => error.AddressNotAvailable,
                    .ACCES => error.PermissionDenied,
                    else => error.Unexpected,
                };
            }
        }
        if (std.c.listen(fd, options.kernel_backlog) < 0) return error.Unexpected;

        return .{ .fd = fd, .address = address };
    }

    pub const AcceptError = error{
        ConnectionAborted,
        ProcessFdQuotaExceeded,
        SystemFdQuotaExceeded,
        SystemResources,
        Unexpected,
        WouldBlock,
        OperationCancelled,
    };

    pub fn accept(self: *Server) AcceptError!Connection {
        var client_addr: posix.sockaddr.storage = undefined;
        var addr_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
        // Use raw syscall to avoid Zig 0.16 error type mismatch
        const rc = std.c.accept(self.fd, @ptrCast(&client_addr), &addr_len);
        if (rc < 0) {
            const err: posix.E = @fromBackingInt(@intCast(std.c._errno().*));
            return switch (err) {
                .AGAIN => error.WouldBlock,
                .INTR => error.OperationCancelled,
                .CONNABORTED => error.ConnectionAborted,
                .MFILE => error.ProcessFdQuotaExceeded,
                .NFILE => error.SystemFdQuotaExceeded,
                .NOBUFS, .NOMEM => error.SystemResources,
                else => error.Unexpected,
            };
        }
        const fd: posix.socket_t = @intCast(rc);

        // Prevent accepted client sockets from leaking into child processes.
        const fd_flags = std.c.fcntl(fd, std.c.F.GETFD, @as(c_int, 0));
        if (fd_flags >= 0) {
            _ = std.c.fcntl(fd, std.c.F.SETFD, fd_flags | @as(c_int, std.c.FD_CLOEXEC));
        }

        // Set TCP_NODELAY to disable Nagle's algorithm for TLS handshake
        // This ensures all TLS records are sent immediately without coalescing
        const one: c_int = 1;
        // TCP_NODELAY = 1 on Linux, macOS, and most POSIX systems
        const TCP_NODELAY: u32 = 1;
        _ = setOption(fd, posix.IPPROTO.TCP, TCP_NODELAY, std.mem.asBytes(&one)) catch {};
        if (@hasDecl(posix.SO, "NOSIGPIPE")) {
            _ = setOption(fd, posix.SOL.SOCKET, posix.SO.NOSIGPIPE, std.mem.asBytes(&one)) catch {};
        }

        // Enable TCP keepalive so dead peers (crashed clients, NAT drops)
        // release their connection slot instead of holding it forever.
        // Keepalive never drops an idle-but-alive client, so this is safe
        // even for protocols with long mandated idle windows (IMAP).
        _ = setOption(fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE, std.mem.asBytes(&one)) catch {};
        switch (builtin.os.tag) {
            .linux => {
                const idle: c_int = 300; // probe after 5 min idle
                const intvl: c_int = 60; // then every 60s
                const cnt: c_int = 4; // give up after 4 failed probes
                const TCP_KEEPIDLE: u32 = 4;
                const TCP_KEEPINTVL: u32 = 5;
                const TCP_KEEPCNT: u32 = 6;
                _ = setOption(fd, posix.IPPROTO.TCP, TCP_KEEPIDLE, std.mem.asBytes(&idle)) catch {};
                _ = setOption(fd, posix.IPPROTO.TCP, TCP_KEEPINTVL, std.mem.asBytes(&intvl)) catch {};
                _ = setOption(fd, posix.IPPROTO.TCP, TCP_KEEPCNT, std.mem.asBytes(&cnt)) catch {};
            },
            .macos => {
                const idle: c_int = 300;
                const TCP_KEEPALIVE: u32 = 0x10; // idle time before probes
                _ = setOption(fd, posix.IPPROTO.TCP, TCP_KEEPALIVE, std.mem.asBytes(&idle)) catch {};
            },
            else => {},
        }

        var conn = Connection{ .fd = fd };
        // Record the peer IP as text (for SPF/DNSBL/logging). Best-effort and
        // defensive: any unexpected family just leaves peer_ip_len = 0.
        if (client_addr.family == posix.AF.INET and addr_len >= @sizeOf(posix.sockaddr.in)) {
            const sin: *align(1) const posix.sockaddr.in = @ptrCast(&client_addr);
            const a: [4]u8 = @bitCast(sin.addr);
            const s = std.fmt.bufPrint(&conn.peer_ip_buf, "{d}.{d}.{d}.{d}", .{ a[0], a[1], a[2], a[3] }) catch "";
            conn.peer_ip_len = s.len;
        } else if (client_addr.family == posix.AF.INET6 and addr_len >= @sizeOf(posix.sockaddr.in6)) {
            const sin6: *align(1) const posix.sockaddr.in6 = @ptrCast(&client_addr);
            const g = sin6.addr;
            const s = std.fmt.bufPrint(&conn.peer_ip_buf, "{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}", .{ g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15] }) catch "";
            conn.peer_ip_len = s.len;
        }
        return conn;
    }

    /// Block until the listener has a pending connection or `timeout_ms`
    /// elapses. Lets accept loops park in poll() instead of sleeping a fixed
    /// 100ms between accept attempts (which both wasted wakeups and added up
    /// to 100ms latency to every new connection).
    pub fn waitReadable(self: *Server, timeout_ms: i32) void {
        var fds = [1]std.c.pollfd{.{ .fd = self.fd, .events = std.c.POLL.IN, .revents = 0 }};
        _ = std.c.poll(&fds, 1, timeout_ms);
    }

    pub fn setNonBlocking(self: *Server, enabled: bool) !void {
        const flags = std.c.fcntl(self.fd, std.c.F.GETFL, @as(c_int, 0));
        if (flags < 0) return error.Unexpected;
        const nonblock_flag: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
        const new_flags = if (enabled)
            flags | nonblock_flag
        else
            flags & ~nonblock_flag;
        if (std.c.fcntl(self.fd, std.c.F.SETFL, new_flags) < 0) return error.Unexpected;
    }

    pub fn close(self: *Server) void {
        _ = std.c.close(self.fd);
    }
};

pub const ListenOptions = struct {
    reuse_address: bool = false,
    reuse_port: bool = true,
    kernel_backlog: u31 = 128,
};

pub const Connection = struct {
    fd: posix.socket_t,
    /// Peer IP address as text, filled by Server.accept. Empty if unknown.
    peer_ip_buf: [46]u8 = undefined,
    peer_ip_len: usize = 0,

    /// The peer's IP address as text ("" if it could not be determined).
    pub fn peerIp(self: *const Connection) []const u8 {
        return self.peer_ip_buf[0..self.peer_ip_len];
    }

    pub fn read(self: Connection, buf: []u8) !usize {
        return posix.read(self.fd, buf);
    }

    pub fn write(self: Connection, data: []const u8) !usize {
        while (true) {
            const result = if (@hasDecl(std.c.MSG, "NOSIGNAL"))
                std.c.send(self.fd, data.ptr, data.len, std.c.MSG.NOSIGNAL)
            else
                std.c.write(self.fd, data.ptr, data.len);
            if (result >= 0) return @intCast(result);
            const err: posix.E = @fromBackingInt(@intCast(std.c._errno().*));
            switch (err) {
                .INTR => continue,
                .AGAIN => return error.WouldBlock,
                .PIPE => return error.BrokenPipe,
                .CONNRESET => return error.ConnectionResetByPeer,
                else => return error.Unexpected,
            }
        }
    }

    /// Force this connection into blocking mode. A connection accepted from a
    /// non-blocking listener can inherit O_NONBLOCK on some platforms, which
    /// makes a straightforward read() return WouldBlock; callers that want to
    /// block (e.g. a TLS handshake loop) call this once after accept.
    pub fn setBlocking(self: Connection) void {
        const flags = std.c.fcntl(self.fd, std.c.F.GETFL, @as(c_int, 0));
        if (flags < 0) return;
        const nonblock_flag: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
        _ = std.c.fcntl(self.fd, std.c.F.SETFL, flags & ~nonblock_flag);
    }

    pub fn close(self: Connection) void {
        _ = std.c.close(self.fd);
    }
};

/// std.posix.setsockopt treats EINVAL as impossible and stops the program. On
/// macOS that is what a socket gives once its peer has hung up, which any
/// client can do between connecting and the first option being set.
pub fn setOption(fd: posix.socket_t, level: i32, option: u32, value: []const u8) error{SocketOptionFailed}!void {
    if (std.c.setsockopt(fd, level, option, value.ptr, @intCast(value.len)) != 0) return error.SocketOptionFailed;
}

test "setting an option on a connection the client has left is not fatal" {
    var fds: [2]std.c.fd_t = undefined;
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds) != 0) return error.SkipZigTest;
    defer _ = std.c.close(fds[0]);
    _ = std.c.close(fds[1]);
    const patience: posix.timeval = .{ .sec = 1, .usec = 0 };
    // Whether it works depends on the system.
    setOption(fds[0], posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&patience)) catch {};
    // A descriptor that is not a socket is always refused.
    try std.testing.expectError(error.SocketOptionFailed, setOption(-1, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&patience)));
}

test "Address.parseIp supports IPv6 loopback, unspecified, compressed, and IPv4-mapped" {
    const t = std.testing;
    const lo = try Address.parseIp("::1", 2525);
    try t.expect(lo.family == .ipv6);
    try t.expectEqual(@as(u8, 1), lo.addr.ipv6[15]);
    try t.expectEqual(@as(u8, 0), lo.addr.ipv6[0]);

    const any = try Address.parseIp("::", 25);
    try t.expect(any.family == .ipv6);
    try t.expect(std.mem.allEqual(u8, &any.addr.ipv6, 0));

    const v4m = try Address.parseIp("::ffff:127.0.0.1", 587);
    try t.expect(v4m.family == .ipv6);
    try t.expectEqual(@as(u8, 0xFF), v4m.addr.ipv6[10]);
    try t.expectEqual(@as(u8, 0xFF), v4m.addr.ipv6[11]);
    try t.expectEqual(@as(u8, 127), v4m.addr.ipv6[12]);
    try t.expectEqual(@as(u8, 1), v4m.addr.ipv6[15]);

    const full = try Address.parseIp("2001:db8::1", 465);
    try t.expectEqual(@as(u8, 0x20), full.addr.ipv6[0]);
    try t.expectEqual(@as(u8, 0x01), full.addr.ipv6[1]);
    try t.expectEqual(@as(u8, 0x0d), full.addr.ipv6[2]);
    try t.expectEqual(@as(u8, 0xb8), full.addr.ipv6[3]);
    try t.expectEqual(@as(u8, 0x01), full.addr.ipv6[15]);

    try t.expectError(error.InvalidAddress, Address.parseIp("2001::db8::1", 25));
}
