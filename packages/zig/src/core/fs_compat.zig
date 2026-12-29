/// Filesystem compatibility layer for Zig 0.16-dev.
///
/// The 0.16-dev release moved all filesystem operations from `std.fs` to
/// `std.Io.Dir`, which requires an `Io` instance. This module provides the
/// old `std.fs.cwd()` API using libc functions (always available since we
/// link libc for sqlite3).
const std = @import("std");

// readlink, declared directly (CLAUDE.md convention). Used to detect symlinks
// when listing Maildir files so later rename/unlink on those names can't follow
// a planted symlink out of the dir. We use readlink rather than lstat because
// std.c.Stat's fields aren't portable across our cross-compile targets (the
// Linux minimal libc Stat lacks `.mode`); readlink has a stable signature
// everywhere and needs no struct.
extern "c" fn readlink(path: [*:0]const u8, buf: [*]u8, bufsiz: usize) isize;

/// True if `path` is a symlink. readlink succeeds (>= 0) only on symlinks; on a
/// regular file it fails with EINVAL, so a negative return means "not a symlink".
fn isSymlink(path: [*:0]const u8) bool {
    var dummy: [1]u8 = undefined;
    return readlink(path, &dummy, dummy.len) >= 0;
}

pub const Dir = struct {
    /// Open a file relative to cwd.
    pub fn openFile(self: Dir, sub_path: []const u8, flags: OpenFlags) OpenError!File {
        _ = self;
        _ = flags;
        const path_z = toZ(sub_path) orelse return error.SystemResources;
        defer freeZ(path_z, sub_path.len);
        const fd = std.c.open(path_z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(std.c.mode_t, 0));
        if (fd < 0) return error.FileNotFound;
        return .{ .handle = fd };
    }

    /// Create a file relative to cwd.
    pub fn createFile(self: Dir, sub_path: []const u8, flags: CreateFlags) OpenError!File {
        _ = self;
        _ = flags;
        const path_z = toZ(sub_path) orelse return error.SystemResources;
        defer freeZ(path_z, sub_path.len);
        const fd = std.c.open(path_z, .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .TRUNC = true,
            .CLOEXEC = true,
        }, @as(std.c.mode_t, 0o644));
        if (fd < 0) return error.FileNotFound;
        return .{ .handle = fd };
    }

    /// Create a file but fail with error.PathAlreadyExists if it already exists
    /// (O_EXCL). Lets callers avoid silently truncating an existing message when
    /// two writers pick the same Maildir filename.
    pub fn createFileExclusive(self: Dir, sub_path: []const u8) ExclCreateError!File {
        _ = self;
        const path_z = toZ(sub_path) orelse return error.SystemResources;
        defer freeZ(path_z, sub_path.len);
        const fd = std.c.open(path_z, .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .CLOEXEC = true,
        }, @as(std.c.mode_t, 0o644));
        if (fd < 0) {
            const e: std.c.E = @fromBackingInt(@intCast(std.c._errno().*));
            if (e == .EXIST) return error.PathAlreadyExists;
            return error.SystemResources;
        }
        return .{ .handle = fd };
    }

    pub const ExclCreateError = error{ PathAlreadyExists, SystemResources };

    /// Check access to a path.
    pub fn access(self: Dir, sub_path: []const u8, flags: AccessFlags) AccessError!void {
        _ = self;
        _ = flags;
        const path_z = toZ(sub_path) orelse return error.SystemResources;
        defer freeZ(path_z, sub_path.len);
        // F_OK (existence check) is 0 in POSIX; std.c.F.OK is absent on this Zig.
        const result = std.c.access(path_z, 0);
        if (result != 0) return error.FileNotFound;
    }

    /// Stat a file.
    pub fn statFile(self: Dir, sub_path: []const u8) StatError!Stat {
        _ = self;
        const path_z = toZ(sub_path) orelse return error.SystemResources;
        defer freeZ(path_z, sub_path.len);
        var st: std.c.Stat = undefined;
        const result = std.c.stat(path_z, &st);
        if (result != 0) return error.FileNotFound;
        return .{ .size = @intCast(st.size) };
    }

    /// Delete a file.
    pub fn deleteFile(self: Dir, sub_path: []const u8) DeleteError!void {
        _ = self;
        const path_z = toZ(sub_path) orelse return error.SystemResources;
        defer freeZ(path_z, sub_path.len);
        const result = std.c.unlink(path_z);
        if (result != 0) return error.FileNotFound;
    }

    /// Resolve real path.
    pub fn realpath(self: Dir, sub_path: []const u8, buf: []u8) RealPathError![]u8 {
        _ = self;
        const path_z = toZ(sub_path) orelse return error.SystemResources;
        defer freeZ(path_z, sub_path.len);
        var result_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const result = std.c.realpath(path_z, &result_buf);
        if (result == null) return error.FileNotFound;
        const len = std.mem.indexOfScalar(u8, &result_buf, 0) orelse result_buf.len;
        if (len > buf.len) return error.NameTooLong;
        @memcpy(buf[0..len], result_buf[0..len]);
        return buf[0..len];
    }

    /// Allocating realpath.
    pub fn realpathAlloc(self: Dir, allocator: std.mem.Allocator, sub_path: []const u8) ![]u8 {
        var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const result = try self.realpath(sub_path, &buf);
        return try allocator.dupe(u8, result);
    }

    /// Make directory path recursively.
    pub fn makePath(self: Dir, sub_path: []const u8) MakePathError!void {
        _ = self;
        // Use mkdir for each component
        var path_buf: [4097]u8 = undefined;
        var pos: usize = 0;
        for (sub_path, 0..) |c, i| {
            if (pos >= path_buf.len - 1) break;
            path_buf[pos] = c;
            pos += 1;
            if (c == '/' or i == sub_path.len - 1) {
                path_buf[pos] = 0;
                const sentinel_ptr: [*:0]const u8 = @ptrCast(&path_buf);
                _ = std.c.mkdir(sentinel_ptr, 0o755);
                // Ignore errors - directory may already exist
            }
        }
    }

    /// Delete a directory tree recursively (without following symlinks).
    pub fn deleteTree(self: Dir, sub_path: []const u8) DeleteError!void {
        _ = self;
        deleteTreePath(sub_path);
    }

    /// Open a subdirectory.
    pub fn openDir(self: Dir, sub_path: []const u8, flags: OpenDirFlags) OpenError!Dir {
        _ = self;
        _ = flags;
        // Verify the path exists and is a directory
        const path_z = toZ(sub_path) orelse return error.SystemResources;
        defer freeZ(path_z, sub_path.len);
        var st: std.c.Stat = undefined;
        const result = std.c.stat(path_z, &st);
        if (result != 0) return error.FileNotFound;
        return .{};
    }

    /// Copy a file.
    pub fn copyFile(self: Dir, src_path: []const u8, dest_dir: Dir, dest_path: []const u8, flags: CopyFileFlags) CopyError!void {
        _ = self;
        _ = dest_dir;
        _ = flags;
        // Read source, write dest
        const src = toZ(src_path) orelse return error.SystemResources;
        defer freeZ(src, src_path.len);
        const dst = toZ(dest_path) orelse return error.SystemResources;
        defer freeZ(dst, dest_path.len);

        const src_fd = std.c.open(src, .{ .ACCMODE = .RDONLY }, 0);
        if (src_fd < 0) return error.FileNotFound;
        defer _ = std.c.close(src_fd);

        const dst_fd = std.c.open(dst, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        if (dst_fd < 0) return error.FileNotFound;
        defer _ = std.c.close(dst_fd);

        var buf: [8192]u8 = undefined;
        while (true) {
            const n = std.c.read(src_fd, &buf, buf.len);
            if (n < 0) {
                const err: std.posix.E = @fromBackingInt(@intCast(std.c._errno().*));
                if (err == .INTR) continue;
                return error.SystemResources;
            }
            if (n == 0) break;
            const count: usize = @intCast(n);
            var written: usize = 0;
            while (written < count) {
                const w = std.c.write(dst_fd, buf[written..count].ptr, count - written);
                if (w < 0) {
                    const err: std.posix.E = @fromBackingInt(@intCast(std.c._errno().*));
                    if (err == .INTR) continue;
                    return error.SystemResources;
                }
                if (w == 0) return error.SystemResources;
                written += @intCast(w);
            }
        }
    }

    pub const OpenFlags = struct {};
    pub const CreateFlags = struct {};
    pub const AccessFlags = struct {};
    pub const OpenDirFlags = struct {
        iterate: bool = false,
    };
    pub const CopyFileFlags = struct {};

    pub const OpenError = error{ FileNotFound, SystemResources };
    pub const AccessError = error{ FileNotFound, SystemResources };
    pub const StatError = error{ FileNotFound, SystemResources };
    pub const DeleteError = error{ FileNotFound, SystemResources };
    pub const MakePathError = error{SystemResources};
    pub const RealPathError = error{ FileNotFound, NameTooLong, SystemResources };
    pub const CopyError = error{ FileNotFound, SystemResources };
};

pub const File = struct {
    handle: std.c.fd_t,

    pub fn close(self: File) void {
        _ = std.c.close(self.handle);
    }

    pub fn readAll(self: File, buf: []u8) !usize {
        var total: usize = 0;
        while (total < buf.len) {
            const n = std.c.read(self.handle, buf[total..].ptr, buf.len - total);
            if (n < 0) {
                const err: std.posix.E = @fromBackingInt(@intCast(std.c._errno().*));
                if (err == .INTR) continue;
                return error.SystemResources;
            }
            if (n == 0) break;
            total += @intCast(n);
        }
        return total;
    }

    pub fn writeAll(self: File, data: []const u8) !void {
        var total: usize = 0;
        while (total < data.len) {
            const n = std.c.write(self.handle, data[total..].ptr, data.len - total);
            if (n < 0) {
                const err: std.posix.E = @fromBackingInt(@intCast(std.c._errno().*));
                if (err == .INTR) continue;
                return error.BrokenPipe;
            }
            if (n == 0) return error.BrokenPipe;
            total += @intCast(n);
        }
    }

    pub fn reader(self: File) Reader {
        return .{ .file = self };
    }

    pub fn writer(self: File) Writer {
        return .{ .file = self };
    }

    pub const Reader = struct {
        file: File,
        pub fn readAll(self: Reader, buf: []u8) !usize {
            return self.file.readAll(buf);
        }
    };

    pub const Writer = struct {
        file: File,
        pub fn writeAll(self: Writer, data: []const u8) !void {
            return self.file.writeAll(data);
        }
    };

    pub const OpenFlags = struct {};
    pub const CreateFlags = struct {};
};

pub const Stat = struct {
    size: u64,
};

/// Returns a Dir handle representing the current working directory.
pub fn cwd() Dir {
    return .{};
}

/// Create a null-terminated copy of a string using c_allocator.
fn toZ(s: []const u8) ?[*:0]const u8 {
    const buf = std.heap.c_allocator.alloc(u8, s.len + 1) catch return null;
    @memcpy(buf[0..s.len], s);
    buf[s.len] = 0;
    return @ptrCast(buf[0 .. s.len + 1]);
}

fn freeZ(ptr: [*:0]const u8, len: usize) void {
    const slice: []const u8 = @as([*]const u8, @ptrCast(ptr))[0 .. len + 1];
    std.heap.c_allocator.free(slice);
}

/// Entry for sorting .eml files by timestamp then name.
const EmlEntry = struct {
    name: []const u8,
    sort_key: i64, // epoch millis from filename, or 0 for non-timestamp names
};

fn deleteTreePath(path: []const u8) void {
    const path_z = toZ(path) orelse return;
    defer freeZ(path_z, path.len);

    // Never follow symlinks when deleting a tree — unlink the link itself.
    if (isSymlink(path_z)) {
        _ = std.c.unlink(path_z);
        return;
    }

    if (std.c.opendir(path_z)) |dir| {
        defer _ = std.c.closedir(dir);
        var child_buf: [4097]u8 = undefined;
        while (std.c.readdir(dir)) |entry| {
            const name_ptr: [*:0]const u8 = @ptrCast(&entry.name);
            const name = std.mem.sliceTo(name_ptr, 0);
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            const child = std.fmt.bufPrint(&child_buf, "{s}/{s}", .{ path, name }) catch continue;
            deleteTreePath(child);
        }
        _ = std.c.rmdir(path_z);
        return;
    }

    _ = std.c.unlink(path_z);
}

/// Extract epoch millis from a Maildir filename like "1772486685658.eml",
/// "1784428368187.9.eml:2,S", or "1795802134209.abc.1.route.eml" -> millis.
/// Returns 0 for filenames that don't start with a numeric timestamp (e.g. SES IDs).
pub fn parseFilenameTimestamp(filename: []const u8) i64 {
    const basename = if (std.mem.lastIndexOfScalar(u8, filename, '/')) |pos| filename[pos + 1 ..] else filename;
    // Strip Maildir flag suffix (":2,XXX") first, then ".eml" extension
    const no_flags = if (std.mem.indexOf(u8, basename, ":2,")) |pos| basename[0..pos] else basename;
    const name_no_ext = if (std.mem.endsWith(u8, no_flags, ".eml")) no_flags[0 .. no_flags.len - 4] else no_flags;
    // Modern Maildir names carry a counter/id suffix after the millis prefix
    // (e.g. `<millis>.<pid>.imap.<seq>.eml`, `<millis>.<id>.0.route.eml`).
    // Parse the leading numeric prefix so non-INBOX folders sort identically to
    // INBOX and webmail instead of collapsing every modern file to sort_key=0.
    const numeric_prefix = if (std.mem.indexOfScalar(u8, name_no_ext, '.')) |dot| name_no_ext[0..dot] else name_no_ext;
    return std.fmt.parseInt(i64, numeric_prefix, 10) catch return 0;
}

/// Ensure a directory exists, creating it (and parent directories) if needed.
pub fn ensureDir(path: []const u8) !void {
    // Build path component by component, calling mkdir for each prefix
    var path_buf: [4097]u8 = undefined;
    var pos: usize = 0;
    for (path, 0..) |c, i| {
        if (pos >= path_buf.len - 1) break;
        path_buf[pos] = c;
        pos += 1;
        if (c == '/' or i == path.len - 1) {
            path_buf[pos] = 0;
            const sentinel_ptr: [*:0]const u8 = @ptrCast(&path_buf);
            _ = std.c.mkdir(sentinel_ptr, 0o755);
            // Ignore errors - directory may already exist
        }
    }
}

/// List .eml files in a directory, returning filenames sorted by timestamp (oldest first).
pub fn isEmlFilename(name: []const u8) bool {
    return name.len > 4 and (std.mem.endsWith(u8, name, ".eml") or std.mem.indexOf(u8, name, ".eml:") != null);
}

/// Count `.eml` entries in a directory without allocating or sorting.
/// Cheap change-detection probe for IDLE polling: if the count is unchanged
/// since the last poll, the full listEmlFiles + UID sync can be skipped.
/// Returns 0 if the directory can't be opened.
pub fn countEmlFiles(dir_path: []const u8) usize {
    const path_z = toZ(dir_path) orelse return 0;
    defer freeZ(path_z, dir_path.len);

    const dir = std.c.opendir(path_z) orelse return 0;
    defer _ = std.c.closedir(dir);

    var count: usize = 0;
    var path_buf: [4097]u8 = undefined;
    while (std.c.readdir(dir)) |entry| {
        const name_ptr: [*:0]const u8 = @ptrCast(&entry.name);
        const name = std.mem.sliceTo(name_ptr, 0);
        if (isEmlFilename(name)) {
            const full = std.fmt.bufPrintSentinel(&path_buf, "{s}/{s}", .{ dir_path, name }, 0) catch continue;
            if (isSymlink(full)) continue;
            count += 1;
        }
    }
    return count;
}

/// Order-independent signature of `.eml` filenames (including `:2,FLAGS`
/// suffixes) in a directory, without heap allocations or sorting. Changes
/// whenever any file is added, removed, or renamed for a flag change.
pub fn dirEmlSignature(dir_path: []const u8) u64 {
    const path_z = toZ(dir_path) orelse return 0;
    defer freeZ(path_z, dir_path.len);

    const dir = std.c.opendir(path_z) orelse return 0;
    defer _ = std.c.closedir(dir);

    var acc: u64 = 0;
    var count: u64 = 0;
    var path_buf: [4097]u8 = undefined;
    while (std.c.readdir(dir)) |entry| {
        const name_ptr: [*:0]const u8 = @ptrCast(&entry.name);
        const name = std.mem.sliceTo(name_ptr, 0);
        if (isEmlFilename(name)) {
            const full = std.fmt.bufPrintSentinel(&path_buf, "{s}/{s}", .{ dir_path, name }, 0) catch continue;
            if (isSymlink(full)) continue;
            acc ^= std.hash.Wyhash.hash(0, name);
            count += 1;
        }
    }
    return acc ^ (count *% 0x9e3779b97f4a7c15);
}

/// Orders messages by filename timestamp, then by name. The caller owns the
/// returned slice and each filename string.
pub fn listEmlFiles(allocator: std.mem.Allocator, dir_path: []const u8) ![][]const u8 {
    return listEmlFilesInternal(allocator, dir_path, true);
}

/// Collect the filenames without sorting for callers that merge directories
/// and order the combined results themselves. Symlink checks are identical.
pub fn listEmlFilesUnsorted(allocator: std.mem.Allocator, dir_path: []const u8) ![][]const u8 {
    return listEmlFilesInternal(allocator, dir_path, false);
}

fn listEmlFilesInternal(allocator: std.mem.Allocator, dir_path: []const u8, comptime sorted: bool) ![][]const u8 {
    const path_z = toZ(dir_path) orelse return error.SystemResources;
    defer freeZ(path_z, dir_path.len);

    const dir = std.c.opendir(path_z) orelse {
        const code: std.c.E = @fromBackingInt(@intCast(std.c._errno().*));
        return switch (code) {
            .NOENT => error.FileNotFound,
            .NOTDIR => error.NotDir,
            else => error.DirectoryReadFailed,
        };
    };
    defer _ = std.c.closedir(dir);

    var entries: std.ArrayList(EmlEntry) = .empty;
    errdefer {
        for (entries.items) |e| allocator.free(e.name);
        entries.deinit(allocator);
    }

    var path_buf: [4097]u8 = undefined;
    while (true) {
        std.c._errno().* = 0;
        const entry = std.c.readdir(dir) orelse {
            if (std.c._errno().* != 0) return error.DirectoryReadFailed;
            break;
        };
        const name_ptr: [*:0]const u8 = @ptrCast(&entry.name);
        const name = std.mem.sliceTo(name_ptr, 0);
        if (isEmlFilename(name)) {
            // Skip symlinks: these names are later fed to rename/unlink, and a
            // symlink could redirect those operations outside the mailbox.
            const full = std.fmt.bufPrintSentinel(&path_buf, "{s}/{s}", .{ dir_path, name }, 0) catch continue;
            if (isSymlink(full)) continue;
            try entries.ensureUnusedCapacity(allocator, 1);
            entries.appendAssumeCapacity(.{
                .name = try allocator.dupe(u8, name),
                .sort_key = if (sorted) parseFilenameTimestamp(name) else 0,
            });
        }
    }

    // Sort by timestamp (oldest first), then by name as tiebreaker.
    // Non-timestamp files (sort_key=0) sort before all timestamp files.
    // This ensures new files (highest timestamp) always sort to the end,
    // so existing IMAP UIDs (which are 1-based indices) remain stable.
    if (sorted) std.mem.sort(EmlEntry, entries.items, {}, struct {
        fn lessThan(_: void, a: EmlEntry, b: EmlEntry) bool {
            if (a.sort_key != b.sort_key) return a.sort_key < b.sort_key;
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lessThan);

    // Extract just the filenames into the returned slice
    const files = try allocator.alloc([]const u8, entries.items.len);
    for (entries.items, 0..) |e, i| {
        files[i] = e.name;
    }

    // Free the ArrayList's backing storage (the name strings are now owned by files).
    // Do NOT set entries.items = &.{} before deinit — deinit uses items.ptr + capacity
    // to compute the allocated slice, so changing items.ptr would cause a free of a bad pointer.
    entries.deinit(allocator);

    return files;
}

/// Read entire file contents into an allocated buffer.
pub fn getFileSize(path: []const u8) !u64 {
    const path_z = toZ(path) orelse return error.SystemResources;
    defer freeZ(path_z, path.len);
    const fd = std.c.open(path_z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(std.c.mode_t, 0));
    if (fd < 0) return error.FileNotFound;
    defer _ = std.c.close(fd);
    // Seek to end to get file size
    const size = std.c.lseek(fd, 0, std.c.SEEK.END);
    if (size < 0) return error.SystemResources;
    return @intCast(size);
}

pub fn readFileAlloc(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    const path_z = toZ(path) orelse return error.SystemResources;
    defer freeZ(path_z, path.len);

    const fd = std.c.open(path_z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(std.c.mode_t, 0));
    if (fd < 0) return error.FileNotFound;
    defer _ = std.c.close(fd);

    // Read in chunks, growing the buffer as needed
    var buf = try allocator.alloc(u8, 8192);
    errdefer allocator.free(buf);
    var total: usize = 0;

    while (true) {
        if (total >= buf.len) {
            buf = try allocator.realloc(buf, buf.len * 2);
        }
        const n = std.c.read(fd, buf[total..].ptr, buf.len - total);
        if (n < 0) {
            const err: std.posix.E = @fromBackingInt(@intCast(std.c._errno().*));
            if (err == .INTR) continue;
            return error.SystemResources;
        }
        if (n == 0) break;
        total += @intCast(n);
    }

    // Shrink to actual size (never return a sub-slice with mismatched capacity)
    if (total == 0) {
        allocator.free(buf);
        return allocator.dupe(u8, "");
    }

    return try allocator.realloc(buf, total);
}
