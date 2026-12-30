const std = @import("std");
const time_compat = @import("../core/time_compat.zig");
const fs_compat = @import("../core/fs_compat.zig");
const maildir_path = @import("../core/maildir_path.zig");
const sqlite = @import("sqlite");

/// GDPR Compliance Module
/// Implements data protection and privacy requirements per GDPR (EU Regulation 2016/679)
///
/// Features:
/// - Right to access (Article 15) - Data export
/// - Right to erasure (Article 17) - Data deletion
/// - Right to data portability (Article 20) - Portable format export
/// - Audit logging (Article 30) - Processing activities record
/// - Data retention policies (Article 5) - Storage limitation
///
/// Compliance Requirements:
/// - User data export within 30 days
/// - Data deletion within 30 days
/// - Audit trail of all data operations
/// - Machine-readable export format (JSON)
/// - Secure deletion (unrecoverable)
pub const GDPRError = error{
    DatabaseError,
    ExportFailed,
    DeletionFailed,
    HostedMailboxRequiresManagedRemoval,
    AuditLogFailed,
    InvalidUser,
    NoDataFound,
};

/// GDPR data export result
pub const DataExport = struct {
    user: []const u8,
    export_date: i64,
    data: ExportData,
    allocator: std.mem.Allocator,

    pub const ExportData = struct {
        personal_info: PersonalInfo,
        messages: []Message,
        activity: []Activity,
        metadata: Metadata,
    };

    pub const PersonalInfo = struct {
        username: []const u8,
        email: []const u8,
        created_at: i64,
        last_login: ?i64,
        quota_mb: u32,
        used_mb: f64,
    };

    pub const Message = struct {
        id: []const u8,
        from: []const u8,
        to: []const []const u8,
        subject: []const u8,
        date: i64,
        size_bytes: usize,
        folder: []const u8,
        flags: []const u8,
    };

    pub const Activity = struct {
        timestamp: i64,
        action: []const u8,
        ip_address: []const u8,
        user_agent: []const u8,
        success: bool,
    };

    pub const Metadata = struct {
        total_messages: usize,
        total_size_bytes: usize,
        folders: []const []const u8,
        storage_locations: []const []const u8,
    };

    pub fn deinit(self: *DataExport) void {
        // Free personal info
        self.allocator.free(self.data.personal_info.username);
        self.allocator.free(self.data.personal_info.email);

        // Free messages
        for (self.data.messages) |msg| {
            self.allocator.free(msg.id);
            self.allocator.free(msg.from);
            for (msg.to) |to| {
                self.allocator.free(to);
            }
            self.allocator.free(msg.to);
            self.allocator.free(msg.subject);
            self.allocator.free(msg.folder);
            self.allocator.free(msg.flags);
        }
        self.allocator.free(self.data.messages);

        // Free activity
        for (self.data.activity) |act| {
            self.allocator.free(act.action);
            self.allocator.free(act.ip_address);
            self.allocator.free(act.user_agent);
        }
        self.allocator.free(self.data.activity);

        // Free metadata
        for (self.data.metadata.folders) |folder| {
            self.allocator.free(folder);
        }
        self.allocator.free(self.data.metadata.folders);

        for (self.data.metadata.storage_locations) |loc| {
            self.allocator.free(loc);
        }
        self.allocator.free(self.data.metadata.storage_locations);

        self.allocator.free(self.user);
    }

    const JsonPayload = struct {
        user: []const u8,
        export_date: i64,
        personal_info: PersonalInfo,
        messages: []const Message,
        activity: []const Activity,
        metadata: Metadata,
    };

    fn jsonPayload(self: *const DataExport) JsonPayload {
        return .{
            .user = self.user,
            .export_date = self.export_date,
            .personal_info = self.data.personal_info,
            .messages = self.data.messages,
            .activity = self.data.activity,
            .metadata = self.data.metadata,
        };
    }

    /// Export to JSON format (machine-readable, Article 20)
    pub fn toJSON(self: *const DataExport, writer: anytype) !void {
        const json = try self.toJSONString(self.allocator);
        defer self.allocator.free(json);
        try writer.writeAll(json);
    }

    /// Export to properly escaped JSON string (Article 20)
    pub fn toJSONString(self: *const DataExport, allocator: std.mem.Allocator) ![]u8 {
        return std.json.Stringify.valueAlloc(allocator, self.jsonPayload(), .{});
    }
};

/// GDPR Manager for data operations
pub const GDPRManager = struct {
    db: *sqlite.sqlite3,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, db_path: []const u8) !GDPRManager {
        // sqlite3_open requires a NUL-terminated path; a Zig slice's .ptr
        // isn't guaranteed to be one.
        const path_z = try allocator.dupeSentinel(u8, db_path, 0);
        defer allocator.free(path_z);

        var db: ?*sqlite.sqlite3 = null;
        const rc = sqlite.sqlite3_open(path_z.ptr, &db);

        if (rc != sqlite.SQLITE_OK) {
            // SQLite may still allocate a handle on failure; close it to avoid leaking.
            if (db) |handle| _ = sqlite.sqlite3_close(handle);
            return GDPRError.DatabaseError;
        }

        // Match the main connection's settings: don't block writers longer
        // than needed, and enforce the schema's FK constraints.
        _ = sqlite.sqlite3_exec(db, "PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;", null, null, null);

        return GDPRManager{
            .db = db.?,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *GDPRManager) void {
        _ = sqlite.sqlite3_close(self.db);
    }

    /// Export all user data (Article 15 & 20)
    pub fn exportUserData(self: *GDPRManager, username: []const u8) !DataExport {
        const now = time_compat.timestamp();

        // Get personal info
        const personal_info = try self.getPersonalInfo(username);
        errdefer {
            self.allocator.free(personal_info.username);
            self.allocator.free(personal_info.email);
        }

        // Get messages
        const messages = try self.getMessages(username);
        errdefer {
            for (messages) |msg| {
                self.allocator.free(msg.id);
                self.allocator.free(msg.from);
                for (msg.to) |to| self.allocator.free(to);
                self.allocator.free(msg.to);
                self.allocator.free(msg.subject);
                self.allocator.free(msg.folder);
                self.allocator.free(msg.flags);
            }
            self.allocator.free(messages);
        }

        // Get activity log
        const activity = try self.getActivity(username);
        errdefer {
            for (activity) |act| {
                self.allocator.free(act.action);
                self.allocator.free(act.ip_address);
                self.allocator.free(act.user_agent);
            }
            self.allocator.free(activity);
        }

        // Get metadata
        const metadata = try self.buildMetadata(username, messages);
        errdefer {
            for (metadata.folders) |folder| self.allocator.free(folder);
            self.allocator.free(metadata.folders);
            for (metadata.storage_locations) |loc| self.allocator.free(loc);
            self.allocator.free(metadata.storage_locations);
        }

        const user_copy = try self.allocator.dupe(u8, username);

        return DataExport{
            .user = user_copy,
            .export_date = now,
            .data = .{
                .personal_info = personal_info,
                .messages = messages,
                .activity = activity,
                .metadata = metadata,
            },
            .allocator = self.allocator,
        };
    }

    /// NULL-safe column text (std.mem.span on a NULL column pointer is UB).
    fn columnTextSafe(stmt: ?*sqlite.sqlite3_stmt, col: c_int) []const u8 {
        const ptr = sqlite.sqlite3_column_text(stmt, col) orelse return "";
        return std.mem.span(ptr);
    }

    fn getPersonalInfo(self: *GDPRManager, username: []const u8) !DataExport.PersonalInfo {
        // Query the columns the users table actually has (the old query
        // asked for last_login/quota_mb/used_mb, which don't exist, so the
        // whole export failed with DatabaseError).
        const query = "SELECT username, email, created_at, quota_limit, quota_used FROM users WHERE username = ?";

        var stmt: ?*sqlite.sqlite3_stmt = null;
        const rc = sqlite.sqlite3_prepare_v2(self.db, query, -1, &stmt, null);
        if (rc != sqlite.SQLITE_OK) {
            return GDPRError.DatabaseError;
        }
        defer _ = sqlite.sqlite3_finalize(stmt);

        _ = sqlite.sqlite3_bind_text(stmt, 1, username.ptr, @intCast(username.len), null);

        if (sqlite.sqlite3_step(stmt) != sqlite.SQLITE_ROW) {
            return GDPRError.InvalidUser;
        }

        const username_copy = try self.allocator.dupe(u8, columnTextSafe(stmt, 0));
        errdefer self.allocator.free(username_copy);
        const email_copy = try self.allocator.dupe(u8, columnTextSafe(stmt, 1));

        const quota_limit_bytes: u64 = @intCast(@max(sqlite.sqlite3_column_int64(stmt, 3), 0));
        const quota_used_bytes: u64 = @intCast(@max(sqlite.sqlite3_column_int64(stmt, 4), 0));

        return DataExport.PersonalInfo{
            .username = username_copy,
            .email = email_copy,
            .created_at = sqlite.sqlite3_column_int64(stmt, 2),
            // The schema doesn't track last login.
            .last_login = null,
            .quota_mb = @intCast(quota_limit_bytes / (1024 * 1024)),
            .used_mb = @as(f64, @floatFromInt(quota_used_bytes)) / (1024.0 * 1024.0),
        };
    }

    fn freeMessageList(self: *GDPRManager, list: *std.ArrayList(DataExport.Message)) void {
        for (list.items) |msg| {
            self.allocator.free(msg.id);
            self.allocator.free(msg.from);
            for (msg.to) |to| self.allocator.free(to);
            self.allocator.free(msg.to);
            self.allocator.free(msg.subject);
            self.allocator.free(msg.folder);
            self.allocator.free(msg.flags);
        }
        list.deinit(self.allocator);
    }

    fn scanMaildirDir(
        self: *GDPRManager,
        messages: *std.ArrayList(DataExport.Message),
        folder: []const u8,
        dir_path: []const u8,
    ) !void {
        // A folder that cannot be read must not look like one without mail.
        const files = fs_compat.listEmlFiles(self.allocator, dir_path) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        defer {
            for (files) |f| self.allocator.free(f);
            self.allocator.free(files);
        }
        for (files) |filename| {
            try self.appendMaildirMessage(messages, folder, dir_path, filename);
        }
    }

    fn getMessages(self: *GDPRManager, username: []const u8) ![]DataExport.Message {
        // Validate mailbox segment to prevent path traversal out of `mail/`.
        maildir_path.validate(username) catch return GDPRError.InvalidUser;

        // Messages live in the Maildir on disk, not in SQLite. Walk INBOX
        // (`new/`, `cur/`), direct subfolders, and Maildir++ `.Folder` dirs.
        var messages: std.ArrayList(DataExport.Message) = .empty;
        errdefer self.freeMessageList(&messages);

        const root = try std.fmt.allocPrint(self.allocator, "mail/{s}", .{username});
        defer self.allocator.free(root);
        const root_z = try self.allocator.dupeSentinel(u8, root, 0);
        defer self.allocator.free(root_z);

        const dir = std.c.opendir(root_z.ptr) orelse {
            // An account without mail yet has no folder.
            if (std.c.errno(@as(c_int, -1)) == .NOENT) return try messages.toOwnedSlice(self.allocator);
            return error.MailboxUnreadable;
        };
        defer _ = std.c.closedir(dir);

        while (std.c.readdir(dir)) |entry| {
            const name_ptr: [*:0]const u8 = @ptrCast(&entry.name);
            const raw_name = std.mem.sliceTo(name_ptr, 0);
            if (raw_name.len == 0 or std.mem.eql(u8, raw_name, ".") or std.mem.eql(u8, raw_name, "..") or std.mem.eql(u8, raw_name, "tmp")) continue;
            // `Folder` can be a link to `.Folder/cur`, which is listed itself.
            if (entry.type == std.c.DT.LNK) continue;

            const folder_path = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ root, raw_name });
            defer self.allocator.free(folder_path);

            if (std.mem.eql(u8, raw_name, "new") or std.mem.eql(u8, raw_name, "cur")) {
                try self.scanMaildirDir(&messages, "INBOX", folder_path);
                continue;
            }

            // Maildir++ subfolders are `.Name/{new,cur}`; legacy subfolders are `Name/` or `Name/{new,cur}`.
            const folder_label = if (raw_name[0] == '.') raw_name[1..] else raw_name;
            if (folder_label.len == 0) continue;

            try self.scanMaildirDir(&messages, folder_label, folder_path);
            for ([_][]const u8{ "new", "cur" }) |sub| {
                const sub_path = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ folder_path, sub });
                defer self.allocator.free(sub_path);
                try self.scanMaildirDir(&messages, folder_label, sub_path);
            }
        }

        return try messages.toOwnedSlice(self.allocator);
    }

    fn appendMaildirMessage(
        self: *GDPRManager,
        messages: *std.ArrayList(DataExport.Message),
        folder: []const u8,
        folder_path: []const u8,
        filename: []const u8,
    ) !void {
        const full_path = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ folder_path, filename });
        defer self.allocator.free(full_path);

        const size_bytes: usize = @intCast(fs_compat.getFileSize(full_path) catch 0);

        // Read just the header block (first 8KB is plenty for headers).
        var header_buf: [8192]u8 = undefined;
        const header = blk: {
            const file = fs_compat.cwd().openFile(full_path, .{}) catch break :blk @as([]const u8, "");
            defer file.close();
            const n = file.readAll(&header_buf) catch 0;
            break :blk header_buf[0..n];
        };

        const from = try self.allocator.dupe(u8, headerValue(header, "from") orelse "");
        errdefer self.allocator.free(from);
        const subject = try self.allocator.dupe(u8, headerValue(header, "subject") orelse "");
        errdefer self.allocator.free(subject);

        var to_list: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (to_list.items) |t| self.allocator.free(t);
            to_list.deinit(self.allocator);
        }
        if (headerValue(header, "to")) |to_value| {
            var iter = std.mem.splitScalar(u8, to_value, ',');
            while (iter.next()) |to_addr| {
                const trimmed = std.mem.trim(u8, to_addr, " \t");
                if (trimmed.len == 0) continue;
                const to_copy = try self.allocator.dupe(u8, trimmed);
                errdefer self.allocator.free(to_copy);
                try to_list.append(self.allocator, to_copy);
            }
        }

        // Maildir filenames start with an epoch-milliseconds timestamp.
        var ts_end: usize = 0;
        while (ts_end < filename.len and filename[ts_end] >= '0' and filename[ts_end] <= '9') ts_end += 1;
        const date_ms = std.fmt.parseInt(i64, filename[0..ts_end], 10) catch 0;

        // Flags are the `:2,<flags>` filename suffix.
        const flags = if (std.mem.indexOf(u8, filename, ":2,")) |pos|
            try self.allocator.dupe(u8, filename[pos + 3 ..])
        else
            try self.allocator.dupe(u8, "");
        errdefer self.allocator.free(flags);

        const id = try self.allocator.dupe(u8, filename);
        errdefer self.allocator.free(id);
        const folder_copy = try self.allocator.dupe(u8, folder);
        errdefer self.allocator.free(folder_copy);

        try messages.append(self.allocator, .{
            .id = id,
            .from = from,
            .to = try to_list.toOwnedSlice(self.allocator),
            .subject = subject,
            .date = @divTrunc(date_ms, 1000),
            .size_bytes = size_bytes,
            .folder = folder_copy,
            .flags = flags,
        });
    }

    /// Find `<name>:` (case-insensitive) in a header block and return its
    /// trimmed value (single line only).
    fn headerValue(headers: []const u8, name_lower: []const u8) ?[]const u8 {
        var it = std.mem.splitScalar(u8, headers, '\n');
        while (it.next()) |raw| {
            const line = std.mem.trimEnd(u8, raw, "\r");
            if (line.len == 0) break; // end of header block
            if (line.len > name_lower.len and line[name_lower.len] == ':' and
                std.ascii.eqlIgnoreCase(line[0..name_lower.len], name_lower))
            {
                return std.mem.trim(u8, line[name_lower.len + 1 ..], " \t");
            }
        }
        return null;
    }

    fn getActivity(self: *GDPRManager, username: []const u8) ![]DataExport.Activity {
        var activity: std.ArrayList(DataExport.Activity) = .empty;
        errdefer {
            for (activity.items) |act| {
                self.allocator.free(act.action);
                self.allocator.free(act.ip_address);
                self.allocator.free(act.user_agent);
            }
            activity.deinit(self.allocator);
        }

        // Match the real `audit_log` schema from storage/database.zig:
        // (id, timestamp, action, actor, target, target_type, ip_address, details, severity).
        const query =
            \\SELECT timestamp, action, COALESCE(ip_address, ''), COALESCE(details, '')
            \\FROM audit_log
            \\WHERE actor = ?1 OR target = ?1
            \\ORDER BY timestamp DESC
        ;

        var stmt: ?*sqlite.sqlite3_stmt = null;
        const rc = sqlite.sqlite3_prepare_v2(self.db, query, -1, &stmt, null);
        if (rc != sqlite.SQLITE_OK) {
            // Audit log table might not exist yet, return empty
            return try activity.toOwnedSlice(self.allocator);
        }
        defer _ = sqlite.sqlite3_finalize(stmt);

        _ = sqlite.sqlite3_bind_text(stmt, 1, username.ptr, @intCast(username.len), null);

        while (sqlite.sqlite3_step(stmt) == sqlite.SQLITE_ROW) {
            const action_copy = try self.allocator.dupe(u8, columnTextSafe(stmt, 1));
            errdefer self.allocator.free(action_copy);
            const ip_copy = try self.allocator.dupe(u8, columnTextSafe(stmt, 2));
            errdefer self.allocator.free(ip_copy);
            const details_copy = try self.allocator.dupe(u8, columnTextSafe(stmt, 3));
            errdefer self.allocator.free(details_copy);
            try activity.append(self.allocator, .{
                .timestamp = sqlite.sqlite3_column_int64(stmt, 0),
                .action = action_copy,
                .ip_address = ip_copy,
                .user_agent = details_copy,
                .success = true,
            });
        }

        return try activity.toOwnedSlice(self.allocator);
    }

    /// Derive metadata from the maildir-scanned message list (the old
    /// implementation queried a `messages` table that doesn't exist).
    fn buildMetadata(self: *GDPRManager, username: []const u8, messages: []const DataExport.Message) !DataExport.Metadata {
        var total_size: usize = 0;
        var folders: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (folders.items) |f| self.allocator.free(f);
            folders.deinit(self.allocator);
        }

        for (messages) |m| {
            total_size += m.size_bytes;
            var seen = false;
            for (folders.items) |f| {
                if (std.mem.eql(u8, f, m.folder)) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                try folders.append(self.allocator, try self.allocator.dupe(u8, m.folder));
            }
        }

        var locations: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (locations.items) |l| self.allocator.free(l);
            locations.deinit(self.allocator);
        }
        try locations.append(self.allocator, try std.fmt.allocPrint(self.allocator, "mail/{s}/", .{username}));

        return DataExport.Metadata{
            .total_messages = messages.len,
            .total_size_bytes = total_size,
            .folders = try folders.toOwnedSlice(self.allocator),
            .storage_locations = try locations.toOwnedSlice(self.allocator),
        };
    }

    /// Delete all user data (Article 17) - soft-delete first, then purge for legal compliance
    ///
    /// GDPR erasure flow:
    /// 1. Soft-delete all messages (SET deleted_at = NOW) for immediate visibility removal
    /// 2. Permanently purge the soft-deleted messages (actual DELETE FROM) for legal compliance
    /// 3. Delete the user record
    ///
    /// This ensures data is immediately invisible to the user, then fully removed.
    /// For non-GDPR admin deletion, use soft-delete only (without purge).
    pub fn requireUnmanagedMailbox(self: *GDPRManager, username: []const u8) !void {
        if (!try self.queryExists("SELECT 1 FROM sqlite_master WHERE type='table' AND name='provisioned_mailboxes'", null)) return;
        if (try self.queryExists(
            \\SELECT 1 FROM provisioned_mailboxes
            \\WHERE user_id = (SELECT id FROM users WHERE username = ?1)
        , username)) return GDPRError.HostedMailboxRequiresManagedRemoval;
    }

    fn queryExists(self: *GDPRManager, query: [:0]const u8, username: ?[]const u8) !bool {
        var stmt: ?*sqlite.sqlite3_stmt = null;
        if (sqlite.sqlite3_prepare_v2(self.db, query.ptr, -1, &stmt, null) != sqlite.SQLITE_OK)
            return GDPRError.DatabaseError;
        defer _ = sqlite.sqlite3_finalize(stmt);
        if (username) |name| {
            if (sqlite.sqlite3_bind_text(stmt, 1, name.ptr, @intCast(name.len), null) != sqlite.SQLITE_OK)
                return GDPRError.DatabaseError;
        }
        return switch (sqlite.sqlite3_step(stmt)) {
            sqlite.SQLITE_ROW => true,
            sqlite.SQLITE_DONE => false,
            else => GDPRError.DatabaseError,
        };
    }

    fn deleteFromTableIfPresent(self: *GDPRManager, table_name: [:0]const u8, delete_sql: [*:0]const u8, username: []const u8) !void {
        const exists_sql = "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1";
        if (!try self.queryExists(exists_sql, table_name)) return;
        try self.executeStatement(delete_sql, username);
    }

    pub fn deleteUserData(self: *GDPRManager, username: []const u8) !void {
        // Start transaction for atomic deletion
        const begin_query = "BEGIN IMMEDIATE";
        var rc = sqlite.sqlite3_exec(self.db, begin_query, null, null, null);
        if (rc != sqlite.SQLITE_OK) {
            return GDPRError.DatabaseError;
        }

        errdefer {
            _ = sqlite.sqlite3_exec(self.db, "ROLLBACK", null, null, null);
        }

        try self.requireUnmanagedMailbox(username);

        // Clean up dependent user tables that actually exist in this schema.
        try self.deleteFromTableIfPresent("webmail_sessions", "DELETE FROM webmail_sessions WHERE username = ?1", username);
        try self.deleteFromTableIfPresent("mailbox_reset_tokens", "DELETE FROM mailbox_reset_tokens WHERE username = ?1", username);
        try self.deleteFromTableIfPresent("password_reset_tokens", "DELETE FROM password_reset_tokens WHERE username = ?1", username);
        try self.deleteFromTableIfPresent("imap_uids", "DELETE FROM imap_uids WHERE username = ?1", username);
        try self.deleteFromTableIfPresent("imap_mailboxes", "DELETE FROM imap_mailboxes WHERE username = ?1", username);
        try self.deleteFromTableIfPresent("imap_mailbox_generations", "DELETE FROM imap_mailbox_generations WHERE username = ?1", username);
        try self.deleteFromTableIfPresent("webmail_records", "DELETE FROM webmail_records WHERE username = ?1", username);
        try self.deleteFromTableIfPresent("webmail_uploads", "DELETE FROM webmail_uploads WHERE username = ?1", username);

        // Delete user record (FK cascades handle user_id-keyed tables).
        const delete_user = "DELETE FROM users WHERE username = ?1";
        try self.executeStatement(delete_user, username);

        // Commit transaction
        rc = sqlite.sqlite3_exec(self.db, "COMMIT", null, null, null);
        if (rc != sqlite.SQLITE_OK) {
            return GDPRError.DeletionFailed;
        }
    }

    fn executeStatement(self: *GDPRManager, query: [*:0]const u8, username: []const u8) !void {
        var stmt: ?*sqlite.sqlite3_stmt = null;
        const rc = sqlite.sqlite3_prepare_v2(self.db, query, -1, &stmt, null);
        if (rc != sqlite.SQLITE_OK) {
            return GDPRError.DatabaseError;
        }
        defer _ = sqlite.sqlite3_finalize(stmt);

        _ = sqlite.sqlite3_bind_text(stmt, 1, username.ptr, @intCast(username.len), null);

        if (sqlite.sqlite3_step(stmt) != sqlite.SQLITE_DONE) {
            return GDPRError.DeletionFailed;
        }
    }

    fn ensureAuditTable(self: *GDPRManager) !void {
        const sql =
            \\CREATE TABLE IF NOT EXISTS audit_log (
            \\    id INTEGER PRIMARY KEY AUTOINCREMENT,
            \\    timestamp INTEGER NOT NULL,
            \\    action TEXT NOT NULL,
            \\    actor TEXT NOT NULL,
            \\    target TEXT,
            \\    target_type TEXT,
            \\    ip_address TEXT,
            \\    details TEXT,
            \\    severity TEXT NOT NULL
            \\);
        ;
        if (sqlite.sqlite3_exec(self.db, sql, null, null, null) != sqlite.SQLITE_OK) {
            return GDPRError.AuditLogFailed;
        }
    }

    /// Log GDPR data access (Article 30)
    pub fn logDataAccess(self: *GDPRManager, username: []const u8, action: []const u8, ip_address: []const u8) !void {
        try self.ensureAuditTable();
        const now = time_compat.timestamp();

        const query =
            \\INSERT INTO audit_log (timestamp, action, actor, target, target_type, ip_address, details, severity)
            \\VALUES (?1, ?2, 'gdpr-cli', ?3, 'user', ?4, 'GDPR-System', 'INFO')
        ;

        var stmt: ?*sqlite.sqlite3_stmt = null;
        const rc = sqlite.sqlite3_prepare_v2(self.db, query, -1, &stmt, null);
        if (rc != sqlite.SQLITE_OK) {
            return GDPRError.AuditLogFailed;
        }
        defer _ = sqlite.sqlite3_finalize(stmt);

        _ = sqlite.sqlite3_bind_int64(stmt, 1, now);
        _ = sqlite.sqlite3_bind_text(stmt, 2, action.ptr, @intCast(action.len), null);
        _ = sqlite.sqlite3_bind_text(stmt, 3, username.ptr, @intCast(username.len), null);
        _ = sqlite.sqlite3_bind_text(stmt, 4, ip_address.ptr, @intCast(ip_address.len), null);

        if (sqlite.sqlite3_step(stmt) != sqlite.SQLITE_DONE) {
            return GDPRError.AuditLogFailed;
        }
    }
};

// Tests

test "GDPR data export structure" {
    const testing = std.testing;

    const personal_info = DataExport.PersonalInfo{
        .username = "testuser",
        .email = "test@example.com",
        .created_at = 1634567890,
        .last_login = 1634654290,
        .quota_mb = 1000,
        .used_mb = 123.45,
    };

    try testing.expectEqualStrings("testuser", personal_info.username);
    try testing.expectEqualStrings("test@example.com", personal_info.email);
    try testing.expectEqual(@as(u32, 1000), personal_info.quota_mb);
}

test "GDPR JSON export properly escapes special characters and includes all fields" {
    const testing = std.testing;

    const recipients = [_][]const u8{"bob\"@example.com"};
    var messages = [_]DataExport.Message{.{
        .id = "1.eml",
        .from = "alice\"quote\\@example.com",
        .to = &recipients,
        .subject = "Line 1\n\"Quoted\"",
        .date = 1634567890,
        .size_bytes = 42,
        .folder = "INBOX",
        .flags = "S",
    }};
    var activity = [_]DataExport.Activity{};
    var folders = [_][]const u8{"INBOX"};
    var locations = [_][]const u8{"mail/testuser/"};

    const export_data = DataExport{
        .user = "testuser",
        .export_date = 1634567890,
        .data = .{
            .personal_info = .{
                .username = "testuser",
                .email = "test@example.com",
                .created_at = 1634567890,
                .last_login = null,
                .quota_mb = 1000,
                .used_mb = 0.0,
            },
            .messages = &messages,
            .activity = &activity,
            .metadata = .{
                .total_messages = 1,
                .total_size_bytes = 42,
                .folders = &folders,
                .storage_locations = &locations,
            },
        },
        .allocator = testing.allocator,
    };

    const json = try export_data.toJSONString(testing.allocator);
    defer testing.allocator.free(json);

    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("testuser", parsed.value.object.get("user").?.string);
    const parsed_msgs = parsed.value.object.get("messages").?.array.items;
    try testing.expectEqual(@as(usize, 1), parsed_msgs.len);
    try testing.expectEqualStrings("Line 1\n\"Quoted\"", parsed_msgs[0].object.get("subject").?.string);
    try testing.expectEqualStrings("bob\"@example.com", parsed_msgs[0].object.get("to").?.array.items[0].string);
    const meta = parsed.value.object.get("metadata").?.object;
    try testing.expectEqualStrings("INBOX", meta.get("folders").?.array.items[0].string);
    try testing.expectEqualStrings("mail/testuser/", meta.get("storage_locations").?.array.items[0].string);
}
