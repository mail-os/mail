//! SearchHQ / zig-search native v1 driver.
//!
//! Works seamlessly with both:
//! - Hosted SearchHQ (`https://pool.searchhq.org`, or dedicated clusters at
//!   `https://<cluster>.clusters.searchhq.org`)
//! - Self-hosted `zig-search` (`http://127.0.0.1:8108` or any HTTP/HTTPS URL)
//!
//! Speaks the native `/v1` API with `Authorization: Bearer <api_key>` (and
//! optional `X-Namespace` for multi-tenant admin keys). Writes use the native
//! `/v1` endpoints, which also replicate cleanly on Raft clusters.

const std = @import("std");
const http = @import("../http.zig");
const types = @import("../types.zig");
const typesense = @import("typesense.zig");

pub const SearchResponse = typesense.SearchResponse;
pub const DocBuilder = typesense.DocBuilder;

pub const default_url = "https://pool.searchhq.org";

pub const Config = struct {
    /// Base URL for SearchHQ or a self-hosted `zig-search` instance
    /// (e.g. "https://pool.searchhq.org" or "http://127.0.0.1:8108").
    base_url: []const u8 = default_url,
    /// Project API key or self-hosted `zig-search` admin/write/search key.
    api_key: []const u8,
    /// Optional `X-Namespace` header when authenticating with a node admin key.
    namespace: ?[]const u8 = null,
    /// Per-request socket timeout in seconds.
    timeout_seconds: u32 = 10,
};

pub const SearchHQ = struct {
    config: Config,

    pub fn init(config: Config) SearchHQ {
        return .{ .config = config };
    }

    fn request(
        self: *const SearchHQ,
        allocator: std.mem.Allocator,
        method: std.http.Method,
        path: []const u8,
        content_type: ?[]const u8,
        body: ?[]const u8,
    ) types.Error!http.Response {
        const auth_header = std.fmt.allocPrint(allocator, "Bearer {s}", .{self.config.api_key}) catch return error.OutOfMemory;
        defer allocator.free(auth_header);

        var headers_buf: [3]http.Header = undefined;
        var count: usize = 0;
        headers_buf[count] = .{ .name = "Authorization", .value = auth_header };
        count += 1;
        if (self.config.namespace) |ns| {
            if (ns.len > 0) {
                headers_buf[count] = .{ .name = "X-Namespace", .value = ns };
                count += 1;
            }
        }
        if (content_type) |ct| {
            headers_buf[count] = .{ .name = "Content-Type", .value = ct };
            count += 1;
        }

        return http.requestUrl(
            allocator,
            self.config.base_url,
            self.config.timeout_seconds,
            method,
            path,
            headers_buf[0..count],
            body,
        );
    }

    /// True when the engine answers 2xx on `/health`.
    pub fn healthy(self: *const SearchHQ, allocator: std.mem.Allocator) bool {
        const resp = self.request(allocator, .GET, "/health", null, null) catch return false;
        defer resp.deinit(allocator);
        return resp.ok();
    }

    /// True when the named collection exists in this project/namespace.
    pub fn collectionExists(self: *const SearchHQ, allocator: std.mem.Allocator, name: []const u8) types.Error!bool {
        const path = buildCollectionPath(allocator, name, "") catch return error.OutOfMemory;
        defer allocator.free(path);
        const resp = try self.request(allocator, .GET, path, null, null);
        defer resp.deinit(allocator);
        if (resp.ok()) return true;
        if (resp.status == 404) return false;
        return error.RequestFailed;
    }

    /// Create the collection for `schema` via `PUT /v1/collections/{name}` if
    /// it does not exist yet.
    ///
    /// Mapping:
    ///   searchable          -> `fields` (full-text searchable text fields)
    ///   filterable/sortable -> `columns` (`keyword`, `int`, `float`)
    ///   displayed           -> stored automatically in every JSON document
    pub fn ensureCollection(self: *const SearchHQ, allocator: std.mem.Allocator, schema: types.Schema) types.Error!void {
        if (try self.collectionExists(allocator, schema.name)) return;

        const body = try buildCreateCollectionBody(allocator, schema);
        defer allocator.free(body);

        const path = buildCollectionPath(allocator, schema.name, "") catch return error.OutOfMemory;
        defer allocator.free(path);

        const resp = try self.request(allocator, .PUT, path, "application/json", body);
        defer resp.deinit(allocator);
        // 201 Created or 409 Conflict (created concurrently) both mean ready.
        if (!resp.ok() and resp.status != 409) return error.RequestFailed;
    }

    pub fn deleteCollection(self: *const SearchHQ, allocator: std.mem.Allocator, name: []const u8) types.Error!void {
        const path = buildCollectionPath(allocator, name, "") catch return error.OutOfMemory;
        defer allocator.free(path);
        const resp = try self.request(allocator, .DELETE, path, null, null);
        resp.deinit(allocator);
    }

    /// Upsert one document via `POST /v1/collections/{name}/documents` (NDJSON).
    /// Fails if the engine reports any failed or quota-refused document.
    pub fn upsertDocument(self: *const SearchHQ, allocator: std.mem.Allocator, collection: []const u8, json_doc: []const u8) types.Error!void {
        const ndjson = std.fmt.allocPrint(allocator, "{s}\n", .{json_doc}) catch return error.OutOfMemory;
        defer allocator.free(ndjson);
        return self.importDocuments(allocator, collection, ndjson);
    }

    /// Bulk upsert documents given as NDJSON (one JSON object per line).
    pub fn importDocuments(self: *const SearchHQ, allocator: std.mem.Allocator, collection: []const u8, jsonl: []const u8) types.Error!void {
        const path = buildCollectionPath(allocator, collection, "/documents") catch return error.OutOfMemory;
        defer allocator.free(path);
        const resp = try self.request(allocator, .POST, path, "application/x-ndjson", jsonl);
        defer resp.deinit(allocator);
        if (!resp.ok()) return error.RequestFailed;
        try verifyWriteReceipt(allocator, resp.body);
    }

    /// Delete one document by ID (`DELETE /v1/collections/{name}/documents/{id}`).
    /// 404 is treated as already deleted.
    pub fn deleteDocument(self: *const SearchHQ, allocator: std.mem.Allocator, collection: []const u8, id: []const u8) types.Error!void {
        var path: std.ArrayList(u8) = .empty;
        defer path.deinit(allocator);
        path.appendSlice(allocator, "/v1/collections/") catch return error.OutOfMemory;
        http.appendUrlEncoded(&path, allocator, collection) catch return error.OutOfMemory;
        path.appendSlice(allocator, "/documents/") catch return error.OutOfMemory;
        http.appendUrlEncoded(&path, allocator, id) catch return error.OutOfMemory;

        const resp = try self.request(allocator, .DELETE, path.items, null, null);
        defer resp.deinit(allocator);
        if (!resp.ok() and resp.status != 404) return error.RequestFailed;
    }

    /// Search via `POST /v1/collections/{name}/search` with `count: true`.
    /// Translates wildcard `"*"` queries to native `""` (match-all with filter)
    /// and 1-indexed `page` + `per_page` to native `offset` + `limit`.
    pub fn search(self: *const SearchHQ, allocator: std.mem.Allocator, collection: []const u8, params: types.SearchParams) types.Error!SearchResponse {
        const path = buildCollectionPath(allocator, collection, "/search") catch return error.OutOfMemory;
        defer allocator.free(path);

        const body = try buildSearchBody(allocator, params);
        defer allocator.free(body);

        const resp = try self.request(allocator, .POST, path, "application/json", body);
        defer resp.deinit(allocator);
        if (!resp.ok()) return error.RequestFailed;

        const parsed = std.json.parseFromSlice(std.json.Value, allocator, resp.body, .{ .allocate = .alloc_always }) catch return error.BadResponse;
        return .{ .parsed = parsed };
    }
};

/// Alias for callers preferring the engine name when self-hosting `zig-search`.
pub const ZigSearch = SearchHQ;

fn buildCollectionPath(allocator: std.mem.Allocator, name: []const u8, suffix: []const u8) ![]u8 {
    var path: std.ArrayList(u8) = .empty;
    errdefer path.deinit(allocator);
    try path.appendSlice(allocator, "/v1/collections/");
    try http.appendUrlEncoded(&path, allocator, name);
    try path.appendSlice(allocator, suffix);
    return path.toOwnedSlice(allocator);
}

pub fn buildCreateCollectionBody(allocator: std.mem.Allocator, schema: types.Schema) types.Error![]u8 {
    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(allocator);

    body.appendSlice(allocator, "{\"id\":\"id\",\"fields\":[") catch return error.OutOfMemory;
    for (schema.searchable, 0..) |field, i| {
        if (i > 0) body.append(allocator, ',') catch return error.OutOfMemory;
        http.appendJsonString(&body, allocator, field.name) catch return error.OutOfMemory;
    }
    body.appendSlice(allocator, "],\"columns\":[") catch return error.OutOfMemory;

    var seen: std.StringHashMap(void) = std.StringHashMap(void).init(allocator);
    defer seen.deinit();
    var first_col = true;
    const col_groups = [_][]const types.Field{ schema.filterable, schema.sortable };
    for (col_groups) |group| {
        for (group) |field| {
            if (seen.contains(field.name)) continue;
            seen.put(field.name, {}) catch return error.OutOfMemory;
            if (!first_col) body.append(allocator, ',') catch return error.OutOfMemory;
            first_col = false;
            body.appendSlice(allocator, "{\"name\":") catch return error.OutOfMemory;
            http.appendJsonString(&body, allocator, field.name) catch return error.OutOfMemory;
            body.appendSlice(allocator, ",\"type\":") catch return error.OutOfMemory;
            http.appendJsonString(&body, allocator, field.type.searchhqColumnType()) catch return error.OutOfMemory;
            body.append(allocator, '}') catch return error.OutOfMemory;
        }
    }
    body.appendSlice(allocator, "]}") catch return error.OutOfMemory;
    return body.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

pub fn buildSearchBody(allocator: std.mem.Allocator, params: types.SearchParams) types.Error![]u8 {
    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(allocator);

    // Native zig-search matches all documents on empty `q`; map Typesense-style "*".
    const query = if (std.mem.eql(u8, params.query, "*")) "" else params.query;
    const page: u64 = if (params.page == 0) 1 else params.page;
    const limit: u64 = params.per_page;
    const offset: u64 = (page - 1) * limit;

    body.appendSlice(allocator, "{\"q\":") catch return error.OutOfMemory;
    http.appendJsonString(&body, allocator, query) catch return error.OutOfMemory;

    if (params.query_by.len > 0) {
        body.appendSlice(allocator, ",\"fields\":") catch return error.OutOfMemory;
        http.appendJsonString(&body, allocator, params.query_by) catch return error.OutOfMemory;
    }
    if (params.filter_by) |f| {
        if (f.len > 0) {
            body.appendSlice(allocator, ",\"filter\":") catch return error.OutOfMemory;
            http.appendJsonString(&body, allocator, f) catch return error.OutOfMemory;
        }
    }
    if (params.sort_by) |s| {
        if (s.len > 0) {
            body.appendSlice(allocator, ",\"sort\":") catch return error.OutOfMemory;
            http.appendJsonString(&body, allocator, s) catch return error.OutOfMemory;
        }
    }

    var num_buf: [128]u8 = undefined;
    const paging = std.fmt.bufPrint(&num_buf, ",\"limit\":{d},\"offset\":{d},\"count\":true}}", .{ limit, offset }) catch return error.OutOfMemory;
    body.appendSlice(allocator, paging) catch return error.OutOfMemory;
    return body.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn verifyWriteReceipt(allocator: std.mem.Allocator, resp_body: []const u8) types.Error!void {
    if (resp_body.len == 0) return;
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, resp_body, .{}) catch return error.BadResponse;
    defer parsed.deinit();
    if (parsed.value != .object) return error.BadResponse;
    if (parsed.value.object.get("failed")) |v| {
        if (v == .integer and v.integer > 0) return error.RequestFailed;
    }
    if (parsed.value.object.get("refused")) |v| {
        if (v == .integer and v.integer > 0) return error.RequestFailed;
    }
}

// =============================================================================
// Tests (no live server required)
// =============================================================================

test "buildCreateCollectionBody maps Schema to zig-search /v1 fields and columns" {
    const testing = std.testing;
    const schema = types.Schema{
        .name = "messages_v3",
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
    const json = try buildCreateCollectionBody(testing.allocator, schema);
    defer testing.allocator.free(json);
    try testing.expectEqualStrings(
        "{\"id\":\"id\",\"fields\":[\"subject\",\"sender\",\"recipients\",\"body\"],\"columns\":[{\"name\":\"username\",\"type\":\"keyword\"},{\"name\":\"mailbox\",\"type\":\"keyword\"},{\"name\":\"date\",\"type\":\"int\"}]}",
        json,
    );
}

test "buildSearchBody translates wildcard query and pagination for SearchHQ" {
    const testing = std.testing;
    const json = try buildSearchBody(testing.allocator, .{
        .query = "*",
        .query_by = "subject",
        .filter_by = "username = \"chris@example.com\" AND mailbox = \"INBOX\"",
        .page = 2,
        .per_page = 250,
    });
    defer testing.allocator.free(json);
    try testing.expectEqualStrings(
        "{\"q\":\"\",\"fields\":\"subject\",\"filter\":\"username = \\\"chris@example.com\\\" AND mailbox = \\\"INBOX\\\"\",\"limit\":250,\"offset\":250,\"count\":true}",
        json,
    );
}

test "verifyWriteReceipt rejects failed or quota-refused writes" {
    const testing = std.testing;
    try verifyWriteReceipt(testing.allocator, "{\"put\":1,\"failed\":0,\"refused\":0,\"errors\":[]}");
    try testing.expectError(error.RequestFailed, verifyWriteReceipt(testing.allocator, "{\"put\":0,\"failed\":1,\"refused\":0}"));
    try testing.expectError(error.RequestFailed, verifyWriteReceipt(testing.allocator, "{\"put\":0,\"failed\":0,\"refused\":1}"));
}
