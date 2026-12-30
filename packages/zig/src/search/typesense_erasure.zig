//! Inspect the Mail-owned external search collections (SearchHQ / `zig-search`
//! or legacy Typesense) and delete verified document IDs during hosted erasure.
const std = @import("std");
const socket_compat = @import("../core/socket_compat.zig");
const se = @import("search-engine");
const env = @import("../core/env.zig");
const searchhq = @import("searchhq.zig");
const Allocator = std.mem.Allocator;

pub const names = [_][]const u8{ "messages", "messages_v2", searchhq.collection };
pub const Stamps = [names.len]?i64;
const Id = searchhq.MessageId;

pub const Endpoint = struct {
    host: []const u8 = "",
    port: u16 = 0,
    /// Full base URL for SearchHQ (`https://pool.searchhq.org`) or self-hosted
    /// `zig-search` (`http://127.0.0.1:8108`). When empty, `http://{host}:{port}` is used.
    url: ?[]const u8 = null,

    pub fn formatOrigin(self: Endpoint, a: Allocator) ![]u8 {
        if (self.url) |u| return a.dupe(u8, std.mem.trimEnd(u8, u, "/"));
        return std.fmt.allocPrint(a, "{s}:{d}", .{ self.host, self.port });
    }
};

pub const Collection = struct {
    created_at: i64,
    ids: std.ArrayList(Id) = .empty,
};

pub const Mode = enum {
    searchhq,
    typesense,
};

pub const Service = struct {
    mode: Mode,
    base_url: []const u8,
    auth_header_name: []const u8,
    auth_header_value: []const u8,
    namespace: ?[]const u8 = null,

    /// Canonical origin string persisted in the erasure journal so legacy
    /// `{ .host, .port }` and URL endpoints produce identical identifiers,
    /// and any namespace change between erase and closeout is detected.
    pub fn canonicalOrigin(self: *const Service, a: Allocator) ![]u8 {
        if (self.namespace) |ns| {
            return std.fmt.allocPrint(a, "{s}#ns={s}", .{ self.base_url, ns });
        }
        return a.dupe(u8, self.base_url);
    }

    /// Resolve active external search configuration from environment.
    /// Returns true if any SearchHQ, `zig-search`, or Typesense env var is set.
    pub fn hasAnyConfig() bool {
        return hasNonEmpty("SEARCHHQ_API_KEY") or
            hasNonEmpty("SEARCHHQ_KEY") or
            env.get("SEARCHHQ_URL") != null or
            env.get("SEARCHHQ_HOST") != null or
            env.get("SEARCHHQ_PORT") != null or
            hasNonEmpty("ZIG_SEARCH_API_KEY") or
            hasNonEmpty("ZIG_SEARCH_KEY") or
            env.get("ZIG_SEARCH_URL") != null or
            env.get("ZIG_SEARCH_HOST") != null or
            env.get("ZIG_SEARCH_PORT") != null or
            hasNonEmpty("TYPESENSE_API_KEY") or
            env.get("TYPESENSE_HOST") != null or
            env.get("TYPESENSE_PORT") != null;
    }

    /// Derive the configured endpoint from environment for closeout verification.
    pub fn configuredEndpoint(a: Allocator) !?Endpoint {
        if (getNonEmpty("SEARCHHQ_API_KEY") orelse getNonEmpty("SEARCHHQ_KEY")) |_| {
            const url = try resolveSearchHQUrl(
                a,
                getNonEmpty("SEARCHHQ_URL"),
                getNonEmpty("SEARCHHQ_HOST"),
                getNonEmpty("SEARCHHQ_PORT"),
                se.searchhq.default_url,
            );
            return .{ .url = url };
        }
        if (getNonEmpty("ZIG_SEARCH_API_KEY") orelse getNonEmpty("ZIG_SEARCH_KEY")) |_| {
            const url = try resolveSearchHQUrl(
                a,
                getNonEmpty("ZIG_SEARCH_URL"),
                getNonEmpty("ZIG_SEARCH_HOST"),
                getNonEmpty("ZIG_SEARCH_PORT"),
                "http://127.0.0.1:8108",
            );
            return .{ .url = url };
        }
        if (getNonEmpty("TYPESENSE_API_KEY")) |_| {
            const host = env.get("TYPESENSE_HOST") orelse "127.0.0.1";
            const port = std.fmt.parseInt(u16, env.get("TYPESENSE_PORT") orelse "8108", 10) catch
                return error.ErasureTypesenseEndpointMismatch;
            return .{ .host = host, .port = port };
        }
        return null;
    }

    pub fn reviewed(a: Allocator, endpoint: Endpoint) !Service {
        // 1. Hosted SearchHQ (or custom SEARCHHQ_URL)
        if (getNonEmpty("SEARCHHQ_API_KEY") orelse getNonEmpty("SEARCHHQ_KEY")) |key| {
            return buildSearchHQService(
                a,
                endpoint,
                key,
                getNonEmpty("SEARCHHQ_URL"),
                getNonEmpty("SEARCHHQ_HOST"),
                getNonEmpty("SEARCHHQ_PORT"),
                getNonEmpty("SEARCHHQ_NAMESPACE"),
                se.searchhq.default_url,
            );
        }

        // 2. Self-hosted zig-search
        if (getNonEmpty("ZIG_SEARCH_API_KEY") orelse getNonEmpty("ZIG_SEARCH_KEY")) |key| {
            return buildSearchHQService(
                a,
                endpoint,
                key,
                getNonEmpty("ZIG_SEARCH_URL"),
                getNonEmpty("ZIG_SEARCH_HOST"),
                getNonEmpty("ZIG_SEARCH_PORT"),
                getNonEmpty("ZIG_SEARCH_NAMESPACE"),
                "http://127.0.0.1:8108",
            );
        }

        // 3. Legacy Typesense
        if (endpoint.url != null) return error.ErasureTypesenseEndpointMismatch;
        const host = env.get("TYPESENSE_HOST") orelse "127.0.0.1";
        const port = std.fmt.parseInt(u16, env.get("TYPESENSE_PORT") orelse "8108", 10) catch
            return error.ErasureTypesenseEndpointMismatch;
        if (host.len == 0 or host.len > 253 or port == 0 or
            !std.mem.eql(u8, host, endpoint.host) or port != endpoint.port)
            return error.ErasureTypesenseEndpointMismatch;
        try validateHost(host);

        const key = getNonEmpty("TYPESENSE_API_KEY") orelse return error.ErasureTypesenseUnavailable;
        try validateKey(key);
        const base = try std.fmt.allocPrint(a, "http://{s}:{d}", .{ host, port });
        return .{
            .mode = .typesense,
            .base_url = base,
            .auth_header_name = "X-TYPESENSE-API-KEY",
            .auth_header_value = key,
        };
    }

    fn buildSearchHQService(
        a: Allocator,
        endpoint: Endpoint,
        key: []const u8,
        url_env: ?[]const u8,
        host_env: ?[]const u8,
        port_env: ?[]const u8,
        ns_env: ?[]const u8,
        default_url: []const u8,
    ) !Service {
        try validateKey(key);
        const configured = try resolveSearchHQUrl(a, url_env, host_env, port_env, default_url);
        const requested = if (endpoint.url) |u|
            std.mem.trimEnd(u8, u, "/")
        else if (endpoint.host.len > 0 and endpoint.port > 0)
            try std.fmt.allocPrint(a, "http://{s}:{d}", .{ endpoint.host, endpoint.port })
        else
            return error.ErasureTypesenseEndpointMismatch;

        if (!std.mem.eql(u8, configured, requested))
            return error.ErasureTypesenseEndpointMismatch;
        try validateBaseUrl(configured);

        if (ns_env) |ns| {
            if (ns.len > 128) return error.ErasureTypesenseUnavailable;
            for (ns) |byte| {
                if (!std.ascii.isPrint(byte)) return error.ErasureTypesenseUnavailable;
            }
        }

        const bearer = try std.fmt.allocPrint(a, "Bearer {s}", .{key});
        return .{
            .mode = .searchhq,
            .base_url = configured,
            .auth_header_name = "Authorization",
            .auth_header_value = bearer,
            .namespace = ns_env,
        };
    }

    fn request(self: *const Service, a: Allocator, client: *std.http.Client, method: std.http.Method, path: []const u8) !std.http.Client.Request {
        const address = try std.fmt.allocPrint(a, "{s}{s}", .{ self.base_url, path });
        errdefer a.free(address);

        var headers_buf: [2]std.http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = self.auth_header_name, .value = self.auth_header_value };
        count += 1;
        if (self.namespace) |ns| {
            headers_buf[count] = .{ .name = "X-Namespace", .value = ns };
            count += 1;
        }

        var req = try client.request(method, try std.Uri.parse(address), .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .headers = .{ .accept_encoding = .omit },
            .extra_headers = headers_buf[0..count],
        });
        errdefer req.deinit();
        const socket = req.connection.?.stream_reader.stream.socket.handle;
        const timeout: std.posix.timeval = .{ .sec = 15, .usec = 0 };
        try socket_compat.setOption(socket, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&timeout));
        try socket_compat.setOption(socket, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&timeout));
        try req.sendBodiless();
        return req;
    }

    fn requireFraming(response: std.http.Client.Response) !void {
        if (response.head.content_encoding != .identity or
            (response.head.transfer_encoding != .chunked and response.head.content_length == null))
            return error.ErasureTypesenseIncompleteResponse;
    }

    fn metadata(self: *const Service, a: Allocator, client: *std.http.Client, method: std.http.Method, path: []const u8) !struct { status: std.http.Status, value: std.json.Value } {
        var req = try self.request(a, client, method, path);
        defer req.deinit();
        var response = try req.receiveHead(&.{});
        try requireFraming(response);
        const status = response.head.status;
        var buffer: [4096]u8 = undefined;
        const bytes = try response.reader(&buffer).allocRemaining(a, .limited(128 * 1024));
        const data = try std.json.parseFromSliceLeaky(std.json.Value, a, bytes, .{});
        if (data != .object) return error.ErasureTypesenseIncompleteResponse;
        return .{ .status = status, .value = data };
    }

    pub fn verifyService(self: *const Service, a: Allocator, client: *std.http.Client) !void {
        const response = try self.metadata(a, client, .GET, "/health");
        if (response.status != .ok) return error.ErasureTypesenseUnavailable;
        const ok = response.value.object.get("ok") orelse return error.ErasureTypesenseUnavailable;
        if (ok != .bool or !ok.bool) return error.ErasureTypesenseUnavailable;
    }

    fn collectionStamp(self: *const Service, a: Allocator, client: *std.http.Client, name: []const u8) !?i64 {
        return switch (self.mode) {
            .searchhq => self.collectionStampSearchHQ(a, client, name),
            .typesense => self.collectionStampTypesense(a, client, name),
        };
    }

    fn collectionStampSearchHQ(self: *const Service, a: Allocator, client: *std.http.Client, name: []const u8) !?i64 {
        const path = try std.fmt.allocPrint(a, "/v1/collections/{s}", .{name});
        const response = try self.metadata(a, client, .GET, path);
        if (response.status == .not_found) return null;
        if (response.status != .ok) return error.ErasureTypesenseUnavailable;
        const actual = field(response.value, "name") orelse return error.ErasureTypesenseIncompleteResponse;
        if (!std.mem.eql(u8, actual, name)) return error.ErasureTypesenseCollectionAlias;
        // Derive a stable positive identity stamp from collection name + schema
        // (invariant across document deletions, changes if collection is recreated
        // with a different schema).
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update(actual);
        if (field(response.value, "id")) |id_field| h.update(id_field);
        if (response.value.object.get("fields")) |fields| {
            const s = try std.json.Stringify.valueAlloc(a, fields, .{});
            h.update(s);
        }
        if (response.value.object.get("columns")) |cols| {
            const s = try std.json.Stringify.valueAlloc(a, cols, .{});
            h.update(s);
        }
        var digest: [32]u8 = undefined;
        h.final(&digest);
        const raw = std.mem.readInt(u64, digest[0..8], .big) & 0x7fff_ffff_ffff_ffff;
        return @intCast(@max(raw, 1));
    }

    fn collectionStampTypesense(self: *const Service, a: Allocator, client: *std.http.Client, name: []const u8) !?i64 {
        const path = try std.fmt.allocPrint(a, "/collections/{s}", .{name});
        const response = try self.metadata(a, client, .GET, path);
        if (response.status == .not_found and std.mem.eql(u8, field(response.value, "message") orelse "", "Collection not found"))
            return null;
        if (response.status != .ok) return error.ErasureTypesenseUnavailable;
        const actual = field(response.value, "name") orelse return error.ErasureTypesenseIncompleteResponse;
        if (!std.mem.eql(u8, actual, name)) return error.ErasureTypesenseCollectionAlias;
        const stamp = response.value.object.get("created_at") orelse return error.ErasureTypesenseIncompleteResponse;
        if (stamp != .integer or stamp.integer < 1) return error.ErasureTypesenseIncompleteResponse;
        return stamp.integer;
    }

    pub fn inspect(self: *const Service, a: Allocator, client: *std.http.Client, name: []const u8, mailbox: []const u8) !?Collection {
        try validateMailbox(mailbox);
        return switch (self.mode) {
            .searchhq => self.inspectSearchHQ(a, client, name, mailbox),
            .typesense => self.inspectTypesense(a, client, name, mailbox),
        };
    }

    fn inspectSearchHQ(self: *const Service, a: Allocator, client: *std.http.Client, name: []const u8, mailbox: []const u8) !?Collection {
        const stamp = (try self.collectionStampSearchHQ(a, client, name)) orelse return null;
        var result: Collection = .{ .created_at = stamp };
        var cursor: ?[]u8 = null;
        defer if (cursor) |c| a.free(c);

        var frames = std.heap.ArenaAllocator.init(a);
        defer frames.deinit();

        var line_buf: std.ArrayList(u8) = .empty;
        defer line_buf.deinit(a);

        const max_pages: usize = 10_000;
        const max_line_bytes: usize = 256 * 1024;
        var page_count: usize = 0;

        while (true) {
            page_count += 1;
            if (page_count > max_pages) return error.ErasureTypesenseIncompleteResponse;

            var page_arena = std.heap.ArenaAllocator.init(a);
            defer page_arena.deinit();
            const pa = page_arena.allocator();

            var path: std.ArrayList(u8) = .empty;
            try path.appendSlice(pa, try std.fmt.allocPrint(pa, "/v1/collections/{s}/documents?limit=1000", .{name}));
            if (cursor) |c| {
                try path.appendSlice(pa, "&after=");
                try se.http.appendUrlEncoded(&path, pa, c);
            }

            var req = try self.request(pa, client, .GET, path.items);
            defer req.deinit();
            var response = try req.receiveHead(&.{});
            if (response.head.status != .ok) return error.ErasureTypesenseUnavailable;
            try requireFraming(response);

            var next_cursor: ?[]u8 = null;
            var hdr_it = response.head.iterateHeaders();
            while (hdr_it.next()) |hdr| {
                if (std.ascii.eqlIgnoreCase(hdr.name, "x-next") and hdr.value.len > 0) {
                    next_cursor = try a.dupe(u8, hdr.value);
                    break;
                }
            }
            errdefer if (next_cursor) |nc| a.free(nc);

            if (cursor != null and next_cursor != null and std.mem.eql(u8, cursor.?, next_cursor.?)) {
                return error.ErasureTypesenseIncompleteResponse;
            }

            // Stream NDJSON lines using an explicit bounded accumulator instead of
            // takeDelimiter() into an 8 KB stack buffer (indexed docs can be ~56 KB+).
            var io_buf: [8192]u8 = undefined;
            const reader = response.reader(&io_buf);
            var chunk: [4096]u8 = undefined;
            line_buf.clearRetainingCapacity();
            while (true) {
                const count = try reader.readSliceShort(&chunk);
                if (count == 0) break;
                var start: usize = 0;
                while (std.mem.indexOfScalarPos(u8, chunk[0..count], start, '\n')) |nl| {
                    const seg = chunk[start..nl];
                    if (line_buf.items.len + seg.len > max_line_bytes) return error.ErasureTypesenseIncompleteResponse;
                    try line_buf.appendSlice(a, seg);
                    const line = std.mem.trim(u8, line_buf.items, " \t\r");
                    if (line.len > 0) {
                        defer _ = frames.reset(.retain_capacity);
                        try verifyExportedLine(a, frames.allocator(), line, mailbox, &result);
                    }
                    line_buf.clearRetainingCapacity();
                    start = nl + 1;
                }
                const rem = chunk[start..count];
                if (rem.len > 0) {
                    if (line_buf.items.len + rem.len > max_line_bytes) return error.ErasureTypesenseIncompleteResponse;
                    try line_buf.appendSlice(a, rem);
                }
            }
            if (line_buf.items.len > 0) {
                const line = std.mem.trim(u8, line_buf.items, " \t\r");
                if (line.len > 0) {
                    defer _ = frames.reset(.retain_capacity);
                    try verifyExportedLine(a, frames.allocator(), line, mailbox, &result);
                }
                line_buf.clearRetainingCapacity();
            }

            if (cursor) |c| a.free(c);
            cursor = next_cursor;
            if (cursor == null) break;
        }

        try sortAndCheckUnique(&result);
        return result;
    }

    fn inspectTypesense(self: *const Service, a: Allocator, client: *std.http.Client, name: []const u8, mailbox: []const u8) !?Collection {
        const stamp = (try self.collectionStampTypesense(a, client, name)) orelse return null;
        const filter = try std.fmt.allocPrint(a, "username:=\x60{s}\x60", .{mailbox});
        var path: std.ArrayList(u8) = .empty;
        try path.appendSlice(a, try std.fmt.allocPrint(a, "/collections/{s}/documents/export?include_fields=id,username,mailbox,filename&filter_by=", .{name}));
        try se.http.appendUrlEncoded(&path, a, filter);

        var req = try self.request(a, client, .GET, path.items);
        defer req.deinit();
        var response = try req.receiveHead(&.{});
        if (response.head.status != .ok) return error.ErasureTypesenseUnavailable;
        try requireFraming(response);
        var buffer: [8192]u8 = undefined;
        const reader = response.reader(&buffer);
        var result: Collection = .{ .created_at = stamp };
        var frames = std.heap.ArenaAllocator.init(a);
        defer frames.deinit();
        while (try reader.takeDelimiter('\n')) |raw_line| {
            defer _ = frames.reset(.retain_capacity);
            const line = std.mem.trim(u8, raw_line, " \t\r");
            if (line.len == 0) continue;
            try verifyExportedLine(a, frames.allocator(), line, mailbox, &result);
        }
        try sortAndCheckUnique(&result);
        return result;
    }

    pub fn remove(self: *const Service, a: Allocator, client: *std.http.Client, name: []const u8, collection: Collection) !void {
        if (try self.collectionStamp(a, client, name) != collection.created_at)
            return error.ErasureTypesenseCollectionChanged;
        switch (self.mode) {
            .searchhq => try self.removeSearchHQ(a, client, name, collection),
            .typesense => try self.removeTypesense(a, client, name, collection),
        }
    }

    fn removeSearchHQ(self: *const Service, a: Allocator, client: *std.http.Client, name: []const u8, collection: Collection) !void {
        var request_memory = std.heap.ArenaAllocator.init(a);
        defer request_memory.deinit();
        const temporary = request_memory.allocator();
        for (collection.ids.items) |*id| {
            defer _ = request_memory.reset(.retain_capacity);
            const path = try std.fmt.allocPrint(temporary, "/v1/collections/{s}/documents/{s}", .{ name, id });
            var req = try self.request(temporary, client, .DELETE, path);
            defer req.deinit();
            var response = try req.receiveHead(&.{});
            const status = response.head.status;
            if (status == .not_found) return error.ErasureTypesenseCollectionChanged;
            if (status != .ok and status != .no_content) return error.ErasureTypesenseUnavailable;
            if (status == .ok) {
                try requireFraming(response);
                var buf: [2048]u8 = undefined;
                _ = try response.reader(&buf).allocRemaining(temporary, .limited(64 * 1024));
            }
        }
    }

    fn removeTypesense(self: *const Service, a: Allocator, client: *std.http.Client, name: []const u8, collection: Collection) !void {
        var request_memory = std.heap.ArenaAllocator.init(a);
        defer request_memory.deinit();
        const temporary = request_memory.allocator();
        var remaining: []const Id = collection.ids.items;
        while (remaining.len > 0) {
            const batch = remaining[0..@min(64, remaining.len)];
            remaining = remaining[batch.len..];
            defer _ = request_memory.reset(.retain_capacity);
            var filter: std.ArrayList(u8) = .empty;
            try filter.appendSlice(temporary, "id:=[");
            for (batch, 0..) |*id, index| {
                if (index != 0) try filter.append(temporary, ',');
                try filter.appendSlice(temporary, id);
            }
            try filter.append(temporary, ']');

            var path: std.ArrayList(u8) = .empty;
            try path.appendSlice(temporary, try std.fmt.allocPrint(temporary, "/collections/{s}/documents?filter_by=", .{name}));
            try se.http.appendUrlEncoded(&path, temporary, filter.items);
            const response = try self.metadata(temporary, client, .DELETE, path.items);
            if (response.status != .ok) return error.ErasureTypesenseUnavailable;
            const deleted = response.value.object.get("num_deleted") orelse return error.ErasureTypesenseIncompleteResponse;
            if (deleted != .integer or deleted.integer != batch.len) return error.ErasureTypesenseCollectionChanged;
        }
    }
};

fn verifyExportedLine(a: Allocator, frame_alloc: Allocator, line: []const u8, mailbox: []const u8, result: *Collection) !void {
    const document = try std.json.parseFromSliceLeaky(std.json.Value, frame_alloc, line, .{});
    const username = field(document, "username") orelse return error.ErasureTypesenseIncompleteResponse;
    // Exact ownership and native document identity decide scope.
    if (!std.mem.eql(u8, username, mailbox)) return;
    const id = field(document, "id") orelse return error.ErasureTypesenseDocumentUnverified;
    const folder = field(document, "mailbox") orelse return error.ErasureTypesenseDocumentUnverified;
    const filename = field(document, "filename") orelse return error.ErasureTypesenseDocumentUnverified;
    var expected: Id = undefined;
    if (folder.len == 0 or filename.len == 0 or
        !std.mem.eql(u8, id, searchhq.docId(&expected, username, folder, filename)))
        return error.ErasureTypesenseDocumentUnverified;
    try result.ids.append(a, expected);
}

fn sortAndCheckUnique(result: *Collection) !void {
    std.mem.sort(Id, result.ids.items, {}, lessId);
    for (result.ids.items, 0..) |*id, index| {
        if (index > 0 and std.mem.eql(u8, id, &result.ids.items[index - 1]))
            return error.ErasureTypesenseIncompleteResponse;
    }
}

fn getNonEmpty(name: [*:0]const u8) ?[]const u8 {
    const v = env.get(name) orelse return null;
    return if (v.len > 0) v else null;
}

fn hasNonEmpty(name: [*:0]const u8) bool {
    return getNonEmpty(name) != null;
}

fn resolveSearchHQUrl(
    a: Allocator,
    url_env: ?[]const u8,
    host_env: ?[]const u8,
    port_env: ?[]const u8,
    default_url: []const u8,
) ![]u8 {
    if (url_env) |u| {
        const trimmed = std.mem.trimEnd(u8, u, "/");
        if (trimmed.len == 0) return error.ErasureTypesenseEndpointMismatch;
        return a.dupe(u8, trimmed);
    }
    if (host_env != null or port_env != null) {
        const host = host_env orelse "127.0.0.1";
        const port = if (port_env) |p|
            std.fmt.parseInt(u16, p, 10) catch return error.ErasureTypesenseEndpointMismatch
        else
            8108;
        if (port == 0) return error.ErasureTypesenseEndpointMismatch;
        try validateHost(host);
        return std.fmt.allocPrint(a, "http://{s}:{d}", .{ host, port });
    }
    return a.dupe(u8, default_url);
}

fn validateHost(host: []const u8) !void {
    if (host.len == 0 or host.len > 253) return error.ErasureTypesenseEndpointMismatch;
    for (host) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '.')
            return error.ErasureTypesenseEndpointMismatch;
    }
}

fn validateBaseUrl(url: []const u8) !void {
    if (url.len == 0 or url.len > 512) return error.ErasureTypesenseEndpointMismatch;
    if (!std.mem.startsWith(u8, url, "https://") and !std.mem.startsWith(u8, url, "http://"))
        return error.ErasureTypesenseEndpointMismatch;
    for (url) |byte| {
        if (!std.ascii.isPrint(byte) or byte == ' ') return error.ErasureTypesenseEndpointMismatch;
    }
    _ = std.Uri.parse(url) catch return error.ErasureTypesenseEndpointMismatch;
}

fn validateKey(key: []const u8) !void {
    if (key.len == 0 or key.len > 256) return error.ErasureTypesenseUnavailable;
    for (key) |byte| {
        if (!std.ascii.isPrint(byte)) return error.ErasureTypesenseUnavailable;
    }
}

pub fn validateMailbox(mailbox: []const u8) !void {
    for (mailbox) |byte| {
        if (!std.ascii.isPrint(byte) or byte == 0x60 or byte == '\\' or byte == '"')
            return error.ErasureTypesenseDocumentUnverified;
    }
}

fn field(value: std.json.Value, name: []const u8) ?[]const u8 {
    if (value != .object) return null;
    const item = value.object.get(name) orelse return null;
    return if (item == .string) item.string else null;
}

fn lessId(_: void, left: Id, right: Id) bool {
    return std.mem.order(u8, &left, &right) == .lt;
}
