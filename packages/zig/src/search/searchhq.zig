//! Full-text message search, backed by SearchHQ / `zig-search` through the
//! `zig-search-engine` package (vendored at `vendor/zig-search-engine`).
//!
//! Works with both:
//!   - Hosted SearchHQ (`https://pool.searchhq.org`): set `SEARCHHQ_API_KEY`
//!     (optional `SEARCHHQ_URL`, `SEARCHHQ_NAMESPACE`)
//!   - Self-hosted `zig-search` (`http://127.0.0.1:8108`): set
//!     `ZIG_SEARCH_API_KEY` (optional `ZIG_SEARCH_URL`, `ZIG_SEARCH_HOST`,
//!     `ZIG_SEARCH_PORT`, `ZIG_SEARCH_NAMESPACE`) — or set `SEARCHHQ_URL` to
//!     your self-hosted `zig-search` URL with `SEARCHHQ_API_KEY`
//!   - Legacy Typesense fallback: set `TYPESENSE_API_KEY` (optional
//!     `TYPESENSE_HOST`, `TYPESENSE_PORT`)
//!
//! This adapter:
//!   - lazily ensures the `messages_v3` collection exists
//!   - publishes durable Maildir updates from the delivery-effects worker
//!   - answers IMAP SEARCH text criteria with matching message identities

const std = @import("std");
const se = @import("search-engine");
const mime = @import("../message/mime.zig").lib;
const address_header = @import("../message/address_header.zig");
const mutex_compat = @import("../core/mutex_compat.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

// Earlier collections contain raw, sometimes truncated header values.
pub const collection = "messages_v3";

/// The Message search model: which attributes are full-text searchable,
/// filterable (columns/facets), and sortable. This is the single source of
/// truth for the SearchHQ / `zig-search` collection structure.
pub const message_schema = se.Schema{
    .name = collection,
    .searchable = &.{
        .{ .name = "subject" },
        .{ .name = "sender" },
        .{ .name = "recipients" },
        .{ .name = "body" },
    },
    .filterable = &.{
        .{ .name = "username" },
        .{ .name = "mailbox" },
    },
    .sortable = &.{
        .{ .name = "date", .type = .int64 },
    },
    .displayed = &.{
        .{ .name = "filename" },
    },
};

/// Maximum body bytes indexed per message — enough for relevance, bounded
/// for index size.
pub const max_indexed_body = 32 * 1024;

// =============================================================================
// Engine configuration (env, read once)
// =============================================================================

pub const BackendKind = enum(u8) {
    none = 0,
    searchhq = 1,
    typesense = 2,
};

const Engine = union(enum) {
    searchhq: se.SearchHQ,
    typesense: se.Typesense,

    fn ensureCollection(self: *const Engine, allocator: std.mem.Allocator, schema: se.Schema) se.Error!void {
        return switch (self.*) {
            .searchhq => |*e| e.ensureCollection(allocator, schema),
            .typesense => |*e| e.ensureCollection(allocator, schema),
        };
    }

    fn upsertDocument(self: *const Engine, allocator: std.mem.Allocator, col: []const u8, json_doc: []const u8) se.Error!void {
        return switch (self.*) {
            .searchhq => |*e| e.upsertDocument(allocator, col, json_doc),
            .typesense => |*e| e.upsertDocument(allocator, col, json_doc),
        };
    }

    fn deleteDocument(self: *const Engine, allocator: std.mem.Allocator, col: []const u8, id: []const u8) se.Error!void {
        return switch (self.*) {
            .searchhq => |*e| e.deleteDocument(allocator, col, id),
            .typesense => |*e| e.deleteDocument(allocator, col, id),
        };
    }

    fn search(self: *const Engine, allocator: std.mem.Allocator, col: []const u8, params: se.SearchParams) se.Error!se.SearchResponse {
        return switch (self.*) {
            .searchhq => |*e| e.search(allocator, col, params),
            .typesense => |*e| e.search(allocator, col, params),
        };
    }

    fn buildFilter(self: *const Engine, allocator: std.mem.Allocator, username: []const u8, mailbox: ?[]const u8) ![]u8 {
        return switch (self.*) {
            .searchhq => buildNativeFilter(allocator, username, mailbox),
            .typesense => buildTypesenseFilter(allocator, username, mailbox),
        };
    }
};

var config_mutex = mutex_compat.Mutex{};
var config_once = std.atomic.Value(u8).init(0); // 0=unread 1=disabled 2=enabled
var config_backend: BackendKind = .none;
var config_url_buf: [512]u8 = undefined;
var config_url: []const u8 = se.searchhq.default_url;
var config_ns_buf: [128]u8 = undefined;
var config_ns: ?[]const u8 = null;
var config_host_buf: [256]u8 = undefined;
var config_host: [:0]const u8 = "127.0.0.1";
var config_port: u16 = 8108;
var config_key_buf: [256]u8 = undefined;
var config_key: []const u8 = "";
var collection_ready = std.atomic.Value(bool).init(false);

fn getEnvSlice(name: [*:0]const u8) ?[]const u8 {
    const raw = std.c.getenv(name) orelse return null;
    const s = std.mem.sliceTo(raw, 0);
    return if (s.len > 0) s else null;
}

fn currentEngineLocked() ?Engine {
    return switch (config_backend) {
        .none => null,
        .searchhq => .{ .searchhq = se.SearchHQ.init(.{
            .base_url = config_url,
            .api_key = config_key,
            .namespace = config_ns,
        }) },
        .typesense => .{ .typesense = se.Typesense.init(.{
            .host = config_host,
            .port = config_port,
            .api_key = config_key,
        }) },
    };
}

fn configureSearchHQ(
    key: []const u8,
    explicit_url: ?[]const u8,
    host_env: ?[]const u8,
    port_env: ?[]const u8,
    ns_env: ?[]const u8,
    default_base_url: []const u8,
) bool {
    if (key.len == 0 or key.len > config_key_buf.len) return false;
    @memcpy(config_key_buf[0..key.len], key);
    config_key = config_key_buf[0..key.len];

    if (explicit_url) |u| {
        const trimmed = std.mem.trimEnd(u8, u, "/");
        if (trimmed.len == 0 or trimmed.len > config_url_buf.len) return false;
        @memcpy(config_url_buf[0..trimmed.len], trimmed);
        config_url = config_url_buf[0..trimmed.len];
    } else if (host_env != null or port_env != null) {
        const host = host_env orelse "127.0.0.1";
        const port = if (port_env) |p| std.fmt.parseInt(u16, p, 10) catch 8108 else 8108;
        const formatted = std.fmt.bufPrint(&config_url_buf, "http://{s}:{d}", .{ host, port }) catch return false;
        config_url = formatted;
    } else {
        if (default_base_url.len > config_url_buf.len) return false;
        @memcpy(config_url_buf[0..default_base_url.len], default_base_url);
        config_url = config_url_buf[0..default_base_url.len];
    }

    if (ns_env) |ns| {
        if (ns.len > 0 and ns.len <= config_ns_buf.len) {
            @memcpy(config_ns_buf[0..ns.len], ns);
            config_ns = config_ns_buf[0..ns.len];
        } else {
            config_ns = null;
        }
    } else {
        config_ns = null;
    }

    config_backend = .searchhq;
    return true;
}

fn loadEngine() ?Engine {
    switch (config_once.load(.acquire)) {
        1 => return null,
        2 => return currentEngineLocked(),
        else => {},
    }

    config_mutex.lock();
    defer config_mutex.unlock();

    switch (config_once.load(.acquire)) {
        1 => return null,
        2 => return currentEngineLocked(),
        else => {},
    }

    // 1. Hosted SearchHQ (or custom SearchHQ / zig-search URL via SEARCHHQ_URL)
    if (getEnvSlice("SEARCHHQ_API_KEY") orelse getEnvSlice("SEARCHHQ_KEY")) |key| {
        if (configureSearchHQ(
            key,
            getEnvSlice("SEARCHHQ_URL"),
            getEnvSlice("SEARCHHQ_HOST"),
            getEnvSlice("SEARCHHQ_PORT"),
            getEnvSlice("SEARCHHQ_NAMESPACE"),
            se.searchhq.default_url,
        )) {
            config_once.store(2, .release);
            return currentEngineLocked();
        }
        config_once.store(1, .release);
        return null;
    }

    // 2. Self-hosted zig-search
    if (getEnvSlice("ZIG_SEARCH_API_KEY") orelse getEnvSlice("ZIG_SEARCH_KEY")) |key| {
        if (configureSearchHQ(
            key,
            getEnvSlice("ZIG_SEARCH_URL"),
            getEnvSlice("ZIG_SEARCH_HOST"),
            getEnvSlice("ZIG_SEARCH_PORT"),
            getEnvSlice("ZIG_SEARCH_NAMESPACE"),
            "http://127.0.0.1:8108",
        )) {
            config_once.store(2, .release);
            return currentEngineLocked();
        }
        config_once.store(1, .release);
        return null;
    }

    // 3. Legacy Typesense fallback (also works against zig-search's Typesense API)
    if (getEnvSlice("TYPESENSE_API_KEY")) |key| {
        if (key.len > config_key_buf.len) {
            config_once.store(1, .release);
            return null;
        }
        @memcpy(config_key_buf[0..key.len], key);
        config_key = config_key_buf[0..key.len];

        if (getEnvSlice("TYPESENSE_HOST")) |host| {
            if (host.len < config_host_buf.len) {
                @memcpy(config_host_buf[0..host.len], host);
                config_host_buf[host.len] = 0;
                config_host = config_host_buf[0..host.len :0];
            }
        }
        if (getEnvSlice("TYPESENSE_PORT")) |p| {
            config_port = std.fmt.parseInt(u16, p, 10) catch 8108;
        }

        config_backend = .typesense;
        config_once.store(2, .release);
        return currentEngineLocked();
    }

    config_once.store(1, .release);
    return null;
}

pub fn enabled() bool {
    return loadEngine() != null;
}

pub fn activeBackend() BackendKind {
    _ = loadEngine();
    return config_backend;
}

/// Make sure the collection exists, shaped by message_schema. Cheap once
/// it has succeeded (a process-wide flag short-circuits).
fn ensureReady(allocator: std.mem.Allocator, engine: *const Engine) bool {
    if (collection_ready.load(.acquire)) return true;
    engine.ensureCollection(allocator, message_schema) catch return false;
    collection_ready.store(true, .release);
    return true;
}

// =============================================================================
// Document identity
// =============================================================================

pub const MessageId = [32]u8;

/// Stable document id: hex SHA-256 over the identity triple, truncated to
/// 32 chars. The base filename omits the flag suffix so the id survives renames.
pub fn docId(out: *MessageId, username: []const u8, mailbox: []const u8, base_filename: []const u8) []const u8 {
    var h = Sha256.init(.{});
    h.update(username);
    h.update(&[_]u8{0});
    h.update(mailbox);
    h.update(&[_]u8{0});
    h.update(base_filename);
    var digest: [Sha256.digest_length]u8 = undefined;
    h.final(&digest);
    const hex = "0123456789abcdef";
    for (digest[0..16], 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0x0f];
    }
    return out[0..32];
}

// =============================================================================
// Indexing
// =============================================================================

/// Parse a raw RFC 5322 message and upsert it, synchronously.
pub fn indexRawMessage(allocator: std.mem.Allocator, username: []const u8, mailbox: []const u8, filename: []const u8, content: []const u8) !void {
    const engine = loadEngine() orelse return error.Disabled;
    if (!ensureReady(allocator, &engine)) return error.EngineUnavailable;

    const base = baseName(filename);

    const HeaderBodySplit = struct { hdr_end: usize, body_start: usize };
    const crlf = std.mem.indexOf(u8, content, "\r\n\r\n");
    const lf = std.mem.indexOf(u8, content, "\n\n");
    const split: HeaderBodySplit = if (crlf) |c|
        (if (lf) |l| (if (l < c) .{ .hdr_end = l, .body_start = l + 2 } else .{ .hdr_end = c, .body_start = c + 4 }) else .{ .hdr_end = c, .body_start = c + 4 })
    else if (lf) |l|
        .{ .hdr_end = l, .body_start = l + 2 }
    else
        .{ .hdr_end = content.len, .body_start = content.len };
    const headers = content[0..split.hdr_end];
    const body = content[split.body_start..];
    const header_copy = try allocator.dupe(u8, headers);
    defer allocator.free(header_copy);
    const unfolded: mime.Headers = .{ .block = mime.headers.unfold(header_copy) };

    var id_buf: [32]u8 = undefined;
    const id = docId(&id_buf, username, mailbox, base);

    var doc = se.DocBuilder.init(allocator);
    defer doc.deinit();
    try doc.putString("id", id);
    try doc.putString("username", username);
    try doc.putString("mailbox", mailbox);
    try doc.putString("filename", base);
    try putHeader(&doc, "sender", unfolded.get("From") orelse "", .addresses);
    try putHeader(&doc, "recipients", unfolded.get("To") orelse "", .addresses);
    try putHeader(&doc, "subject", unfolded.get("Subject") orelse "", .text);
    const clean_body = try sanitizeUtf8Truncated(allocator, body, max_indexed_body);
    defer allocator.free(clean_body);
    try doc.putString("body", clean_body);
    try doc.putInt("date", filenameTimestampSecs(base));
    const json = try doc.toOwned();
    defer allocator.free(json);

    try engine.upsertDocument(allocator, collection, json);
}

/// Delete a message document and report failures to the reconciliation worker.
pub fn deleteIndexedMessage(allocator: std.mem.Allocator, username: []const u8, mailbox: []const u8, filename: []const u8) !void {
    const engine = loadEngine() orelse return error.Disabled;
    var id_buf: [32]u8 = undefined;
    const id = docId(&id_buf, username, mailbox, baseName(filename));
    try engine.deleteDocument(allocator, collection, id);
}

// =============================================================================
// Search
// =============================================================================

pub const MessageIds = std.AutoHashMapUnmanaged(MessageId, void);

const IndexedIdentity = struct {
    username: []const u8,
    folder: []const u8,
    filename: []const u8,
    id: MessageId,

    fn fromDocument(doc: std.json.ObjectMap) !IndexedIdentity {
        const username = se.SearchResponse.docString(doc, "username");
        const folder = se.SearchResponse.docString(doc, "mailbox");
        const filename = se.SearchResponse.docString(doc, "filename");
        const id = se.SearchResponse.docString(doc, "id");
        var expected: MessageId = undefined;
        if (username.len == 0 or folder.len == 0 or filename.len == 0 or
            !std.mem.eql(u8, id, docId(&expected, username, folder, filename)))
            return error.IncompleteSearch;
        return .{ .username = username, .folder = folder, .filename = filename, .id = expected };
    }

    fn matches(self: IndexedIdentity, username: []const u8, folder: ?[]const u8) bool {
        return std.mem.eql(u8, self.username, username) and
            (folder == null or std.mem.eql(u8, self.folder, folder.?));
    }
};

/// Return a complete set of index hits scoped to the user and optional mailbox.
/// The caller owns the set. An incomplete result must fall back to a file scan.
pub fn searchMessageIds(
    allocator: std.mem.Allocator,
    username: []const u8,
    mailbox: ?[]const u8,
    query: []const u8,
    query_by: []const u8,
) !MessageIds {
    const engine = loadEngine() orelse return error.Disabled;

    const filter = try engine.buildFilter(allocator, username, mailbox);
    defer allocator.free(filter);

    var params: se.SearchParams = .{
        .query = query,
        .query_by = query_by,
        .filter_by = filter,
        .include_fields = "id,username,mailbox,filename",
        .per_page = 250,
    };
    var ids: MessageIds = .empty;
    errdefer ids.deinit(allocator);
    var seen: MessageIds = .empty;
    defer seen.deinit(allocator);
    var expected_total: ?u64 = null;
    while (true) {
        var result = try engine.search(allocator, collection, params);
        defer result.deinit();

        const total = try completeHitCount(&result);
        if (expected_total) |previous| {
            if (total != previous) return error.IncompleteSearch;
        }
        expected_total = total;

        // Track raw hits for paging, then enforce exact owner and folder when
        // building the caller's set so normalized comparisons cannot cross-match.
        const before = seen.count();
        var hits = result.hits();
        while (hits.next()) |doc| {
            const identity = try IndexedIdentity.fromDocument(doc);
            const entry = try seen.getOrPut(allocator, identity.id);
            if (entry.found_existing) return error.IncompleteSearch;
            if (identity.matches(username, mailbox)) try ids.put(allocator, identity.id, {});
        }
        if (seen.count() - before != @min(params.per_page, total - before))
            return error.IncompleteSearch;
        if (seen.count() == total) return ids;
        if (params.page == std.math.maxInt(u32)) return error.IncompleteSearch;
        params.page += 1;
    }
}

fn completeHitCount(result: *const se.SearchResponse) !u64 {
    const root = result.parsed.value;
    if (root != .object) return error.IncompleteSearch;
    const found = root.object.get("found") orelse return error.IncompleteSearch;
    const hits = root.object.get("hits") orelse return error.IncompleteSearch;
    if (found != .integer or found.integer < 0 or hits != .array) return error.IncompleteSearch;
    // Typesense completeness flag
    if (root.object.get("search_cutoff")) |cutoff| {
        if (cutoff != .bool or cutoff.bool) return error.IncompleteSearch;
    }
    // SearchHQ / zig-search native completeness flags
    if (root.object.get("partial")) |partial| {
        if (partial != .bool or partial.bool) return error.IncompleteSearch;
    }
    if (root.object.get("found_exact")) |exact| {
        if (exact != .bool or !exact.bool) return error.IncompleteSearch;
    }
    return @intCast(found.integer);
}

/// A full search hit (for the webmail/REST surface). All slices are owned
/// by the caller's allocator.
pub const MessageHit = struct {
    mailbox: []u8,
    filename: []u8,
    subject: []u8,
    sender: []u8,
    recipients: []u8,
    date: i64,

    pub fn deinit(self: *MessageHit, allocator: std.mem.Allocator) void {
        allocator.free(self.mailbox);
        allocator.free(self.filename);
        allocator.free(self.subject);
        allocator.free(self.sender);
        allocator.free(self.recipients);
    }
};

/// Search across all message fields, returning rich hits for UI surfaces.
/// Caller frees each hit (deinit) and the slice.
pub fn searchDocs(
    allocator: std.mem.Allocator,
    username: []const u8,
    mailbox: ?[]const u8,
    query: []const u8,
) ![]MessageHit {
    const engine = loadEngine() orelse return error.Disabled;

    const filter = try engine.buildFilter(allocator, username, mailbox);
    defer allocator.free(filter);

    var result = try engine.search(allocator, collection, .{
        .query = query,
        .query_by = "subject,sender,recipients,body",
        .filter_by = filter,
        .per_page = 50,
    });
    defer result.deinit();

    var out: std.ArrayList(MessageHit) = .empty;
    errdefer {
        for (out.items) |*h| h.deinit(allocator);
        out.deinit(allocator);
    }

    var it = result.hits();
    while (it.next()) |doc| {
        const identity = try IndexedIdentity.fromDocument(doc);
        if (!identity.matches(username, mailbox)) continue;

        const date_val: i64 = if (doc.get("date")) |v| switch (v) {
            .integer => |n| n,
            .string => |s| std.fmt.parseInt(i64, s, 10) catch 0,
            else => 0,
        } else 0;

        var hit = MessageHit{
            .mailbox = try allocator.dupe(u8, identity.folder),
            .filename = undefined,
            .subject = undefined,
            .sender = undefined,
            .recipients = undefined,
            .date = date_val,
        };
        errdefer allocator.free(hit.mailbox);
        hit.filename = try allocator.dupe(u8, identity.filename);
        errdefer allocator.free(hit.filename);
        hit.subject = try allocator.dupe(u8, se.SearchResponse.docString(doc, "subject"));
        errdefer allocator.free(hit.subject);
        hit.sender = try allocator.dupe(u8, se.SearchResponse.docString(doc, "sender"));
        errdefer allocator.free(hit.sender);
        hit.recipients = try allocator.dupe(u8, se.SearchResponse.docString(doc, "recipients"));
        errdefer allocator.free(hit.recipients);

        try out.append(allocator, hit);
    }

    return out.toOwnedSlice(allocator);
}

// =============================================================================
// Small helpers
// =============================================================================

fn baseName(filename: []const u8) []const u8 {
    if (std.mem.indexOf(u8, filename, ":2,")) |pos| return filename[0..pos];
    return filename;
}

pub fn buildNativeFilter(allocator: std.mem.Allocator, username: []const u8, mailbox: ?[]const u8) ![]u8 {
    var filter: std.ArrayList(u8) = .empty;
    errdefer filter.deinit(allocator);
    try filter.appendSlice(allocator, "username = ");
    try se.http.appendNativeFilterString(&filter, allocator, username);
    if (mailbox) |mb| {
        try filter.appendSlice(allocator, " AND mailbox = ");
        try se.http.appendNativeFilterString(&filter, allocator, mb);
    }
    return filter.toOwnedSlice(allocator);
}

pub fn buildTypesenseFilter(allocator: std.mem.Allocator, username: []const u8, mailbox: ?[]const u8) ![]u8 {
    var filter: std.ArrayList(u8) = .empty;
    errdefer filter.deinit(allocator);
    try filter.appendSlice(allocator, "username:=`");
    try appendEscapedFilterValue(allocator, &filter, username);
    try filter.appendSlice(allocator, "`");
    if (mailbox) |mb| {
        try filter.appendSlice(allocator, " && mailbox:=`");
        try appendEscapedFilterValue(allocator, &filter, mb);
        try filter.appendSlice(allocator, "`");
    }
    return filter.toOwnedSlice(allocator);
}

fn appendEscapedFilterValue(allocator: std.mem.Allocator, out: *std.ArrayList(u8), value: []const u8) !void {
    for (value) |c| {
        if (c == '`' or c == '\\') try out.append(allocator, '\\');
        try out.append(allocator, c);
    }
}

/// Sanitize arbitrary MIME bytes into valid UTF-8 truncated cleanly at a
/// codepoint boundary <= max_bytes so JSON ingestion never rejects malformed
/// or mid-sequence-truncated messages with HTTP 400.
fn sanitizeUtf8Truncated(allocator: std.mem.Allocator, input: []const u8, max_bytes: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < input.len) {
        const b = input[i];
        if (b == 0) {
            i += 1;
            continue;
        }
        if (b < 0x80) {
            if (out.items.len + 1 > max_bytes) break;
            try out.append(allocator, b);
            i += 1;
            continue;
        }
        const seq_len = std.unicode.utf8ByteSequenceLength(b) catch 0;
        if (seq_len != 0 and i + seq_len <= input.len) {
            const slice = input[i .. i + seq_len];
            if (std.unicode.utf8Decode(slice)) |_| {
                if (out.items.len + seq_len > max_bytes) break;
                try out.appendSlice(allocator, slice);
                i += seq_len;
                continue;
            } else |_| {}
        }
        const repl = "\xEF\xBF\xBD";
        if (out.items.len + repl.len > max_bytes) break;
        try out.appendSlice(allocator, repl);
        i += 1;
    }
    return out.toOwnedSlice(allocator);
}

fn putHeader(doc: *se.DocBuilder, name: []const u8, unfolded_value: []const u8, kind: enum { text, addresses }) !void {
    if (std.mem.indexOf(u8, unfolded_value, "=?") == null) {
        const clean = try sanitizeUtf8Truncated(doc.allocator, unfolded_value, 8192);
        defer doc.allocator.free(clean);
        return doc.putString(name, clean);
    }
    const decoded = try doc.allocator.alloc(u8, unfolded_value.len * 3);
    defer doc.allocator.free(decoded);
    const value = switch (kind) {
        .text => mime.decodeWords(unfolded_value, decoded).text,
        .addresses => decodeAddressNames(unfolded_value, decoded),
    };
    const clean = try sanitizeUtf8Truncated(doc.allocator, value, 8192);
    defer doc.allocator.free(clean);
    try doc.putString(name, clean);
}

fn decodeAddressNames(value: []const u8, out: []u8) []const u8 {
    var list: address_header.Iterator = .{ .value = value };
    var written: usize = 0;
    while (list.next()) |part| {
        // RFC 2047 applies to the display phrase, never the addr-spec.
        const name_end = if (part.separator == ':') part.text.len else part.angle_start orelse 0;
        written += decodeDisplayPhrase(part.text[0..name_end], out[written..]);
        const address = part.text[name_end..];
        @memcpy(out[written..][0..address.len], address);
        written += address.len;
        if (part.separator) |separator| {
            out[written] = separator;
            written += 1;
        }
    }
    return out[0..written];
}

fn decodeDisplayPhrase(value: []const u8, out: []u8) usize {
    var written: usize = 0;
    var start: usize = 0;
    var quoted = false;
    var escaped = false;
    for (value, 0..) |byte, index| {
        if (escaped) {
            escaped = false;
            continue;
        }
        if (quoted and byte == '\\') {
            escaped = true;
            continue;
        }
        if (byte != '"') continue;
        if (quoted) {
            const literal = value[start .. index + 1];
            @memcpy(out[written..][0..literal.len], literal);
            written += literal.len;
            start = index + 1;
        } else {
            written += mime.decodeWords(value[start..index], out[written..]).text.len;
            start = index;
        }
        quoted = !quoted;
    }
    if (!quoted) return written + mime.decodeWords(value[start..], out[written..]).text.len;
    const literal = value[start..];
    @memcpy(out[written..][0..literal.len], literal);
    return written + literal.len;
}

fn filenameTimestampSecs(base: []const u8) i64 {
    var end: usize = 0;
    while (end < base.len and base[end] >= '0' and base[end] <= '9') end += 1;
    const stamp = std.fmt.parseInt(i64, base[0..end], 10) catch return 0;
    // Maildir filenames may lead with Unix seconds (10 digits) or milliseconds (13 digits).
    return if (stamp > 9_999_999_999) @divTrunc(stamp, 1000) else stamp;
}

// =============================================================================
// Tests
// =============================================================================

test "docId is stable and differs across mailboxes" {
    var a: [32]u8 = undefined;
    var b: [32]u8 = undefined;
    const id1 = docId(&a, "chris", "INBOX", "1781094896.eml");
    const id2 = docId(&b, "chris", "INBOX", "1781094896.eml");
    try std.testing.expectEqualStrings(id1, id2);

    var c: [32]u8 = undefined;
    const id3 = docId(&c, "chris", "Archive", "1781094896.eml");
    try std.testing.expect(!std.mem.eql(u8, id1, id3));
}

test "search identity checks exact mailbox and folder and rejects a forged ID" {
    const a = std.testing.allocator;
    const owner = "index.owner@example.test";
    const folder = "Index.ed";
    const filename = "1781094896.eml";
    var id: MessageId = undefined;
    var builder = se.DocBuilder.init(a);
    defer builder.deinit();
    try builder.putString("id", docId(&id, owner, folder, filename));
    try builder.putString("username", owner);
    try builder.putString("mailbox", folder);
    try builder.putString("filename", filename);
    const json = try builder.toOwned();
    defer a.free(json);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, json, .{});
    defer parsed.deinit();
    const identity = try IndexedIdentity.fromDocument(parsed.value.object);
    try std.testing.expect(identity.matches(owner, folder));
    try std.testing.expect(identity.matches(owner, null));
    try std.testing.expect(!identity.matches("index-owner@example.test", folder));
    try std.testing.expect(!identity.matches(owner, "Indexed"));
    parsed.value.object.getPtr("username").?.* = .{ .string = "index-owner@example.test" };
    try std.testing.expectError(error.IncompleteSearch, IndexedIdentity.fromDocument(parsed.value.object));
}

test "message schema declares the search model" {
    try std.testing.expectEqualStrings("messages_v3", message_schema.name);
    try std.testing.expect(message_schema.searchable.len == 4);
    try std.testing.expect(message_schema.filterable.len == 2);
}

test "native SearchHQ filter escapes quotes and backslashes" {
    const a = std.testing.allocator;
    const filter = try buildNativeFilter(a, "a\"b\\c@example.com", "Work/\"2026\"");
    defer a.free(filter);
    try std.testing.expectEqualStrings(
        "username = \"a\\\"b\\\\c@example.com\" AND mailbox = \"Work/\\\"2026\\\"\"",
        filter,
    );
}

test "completeHitCount validates SearchHQ partial and found_exact flags" {
    const a = std.testing.allocator;
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"found\":3,\"found_exact\":true,\"partial\":false,\"hits\":[]}", .{});
        var resp = se.SearchResponse{ .parsed = parsed };
        defer resp.deinit();
        try std.testing.expectEqual(@as(u64, 3), try completeHitCount(&resp));
    }
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"found\":3,\"found_exact\":false,\"partial\":false,\"hits\":[]}", .{});
        var resp = se.SearchResponse{ .parsed = parsed };
        defer resp.deinit();
        try std.testing.expectError(error.IncompleteSearch, completeHitCount(&resp));
    }
    {
        const parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"found\":3,\"found_exact\":true,\"partial\":true,\"hits\":[]}", .{});
        var resp = se.SearchResponse{ .parsed = parsed };
        defer resp.deinit();
        try std.testing.expectError(error.IncompleteSearch, completeHitCount(&resp));
    }
}

test "search documents decode display names without losing addresses" {
    var doc = se.DocBuilder.init(std.testing.allocator);
    defer doc.deinit();
    try putHeader(&doc, "sender", "=?UTF-8?Q?Caf=C3=A9?= <=?UTF-8?Q?literal?=@example.test>", .addresses);
    try putHeader(&doc, "recipients", "=?UTF-8?Q?Team?=: =?UTF-8?Q?Caf=C3=A9?= <two@example.test>, =?UTF-8?Q?literal?=@example.test;", .addresses);
    try putHeader(&doc, "subject", "Plain subject", .text);
    const json = try doc.toOwned();
    defer std.testing.allocator.free(json);
    try std.testing.expectEqualStrings("{\"sender\":\"Café <=?UTF-8?Q?literal?=@example.test>\",\"recipients\":\"Team: Café <two@example.test>, =?UTF-8?Q?literal?=@example.test;\",\"subject\":\"Plain subject\"}", json);
    try std.testing.expectEqual(@as(i64, 1781094896), filenameTimestampSecs("1781094896.eml"));
    try std.testing.expectEqual(@as(i64, 1781094896), filenameTimestampSecs("1781094896123_abc.eml"));
}

test "encoded-looking text in quoted address phrases stays literal" {
    const value = "\"=?UTF-8?Q?literal?=\" =?UTF-8?Q?Caf=C3=A9?= <first@example.test>";
    var buffer: [value.len * 3]u8 = undefined;
    try std.testing.expectEqualStrings("\"=?UTF-8?Q?literal?=\" Café <first@example.test>", decodeAddressNames(value, &buffer));
}
