const std = @import("std");

pub const Iterator = struct {
    text: []const u8,
    remaining: usize = 64,

    pub fn next(self: *Iterator) ?[]const u8 {
        while (self.remaining > 0) : (self.remaining -= 1) {
            const open = std.mem.indexOfScalar(u8, self.text, '<') orelse return null;
            const close = std.mem.indexOfScalarPos(u8, self.text, open + 1, '>') orelse return null;
            const id = self.text[open .. close + 1];
            self.text = self.text[close + 1 ..];
            if (id.len < 5 or id.len > 320 or std.mem.indexOfScalar(u8, id, '@') == null) continue;
            for (id[1 .. id.len - 1]) |byte| {
                if (byte <= 0x20 or byte >= 0x7f or byte == '<' or byte == '>') break;
            } else {
                self.remaining -= 1;
                return id;
            }
        }
        return null;
    }
};

pub const Headers = struct {
    own: ?[]const u8 = null,
    parents: []const []const u8 = &.{},
    reply_parent: ?[]const u8 = null,
    automatic: bool = false,
    message_id_fields: usize = 0,
    message_ids: usize = 0,
    reply_fields: usize = 0,
    direct_reply_parent: ?[]const u8 = null,

    pub fn keys(self: Headers, a: std.mem.Allocator) ![]const []const u8 {
        const own = self.own orelse return self.parents;
        const all = try a.alloc([]const u8, self.parents.len + 1);
        all[0] = own;
        @memcpy(all[1..], self.parents);
        return all;
    }
};

/// Message identifiers cannot fold internally, so an unfolded header can be
/// read one physical line at a time. Only inspect the top-level MIME headers.
pub fn parse(a: std.mem.Allocator, raw: []const u8) !Headers {
    const Field = enum { ignore, own, reply, reference, automatic };
    var field: Field = .ignore;
    var result: Headers = .{};
    var parents: std.ArrayList([]const u8) = .empty;
    var direct_parent: ?[]const u8 = null;
    var multiple_parents = false;
    var last_reference: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line| {
        if (line.len == 0 or std.mem.eql(u8, line, "\r")) break;
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0) continue;
        var value = trimmed;
        if (line[0] != ' ' and line[0] != '\t') {
            field = .ignore;
            const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse continue;
            const name = std.mem.trimEnd(u8, trimmed[0..colon], " \t");
            value = std.mem.trim(u8, trimmed[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(name, "Message-ID")) {
                field = .own;
                result.message_id_fields += 1;
            }
            if (std.ascii.eqlIgnoreCase(name, "In-Reply-To")) {
                field = .reply;
                result.reply_fields += 1;
            }
            if (std.ascii.eqlIgnoreCase(name, "References")) field = .reference;
            if (std.ascii.eqlIgnoreCase(name, "Auto-Submitted")) field = .automatic;
        }
        var ids: Iterator = .{ .text = value, .remaining = value.len };
        switch (field) {
            .ignore => {},
            .own => while (ids.next()) |id| {
                result.message_ids += 1;
                if (result.own == null) result.own = id;
            },
            .reply, .reference => while (parents.items.len < 64) {
                const id = ids.next() orelse break;
                try parents.append(a, id);
                if (field == .reference) {
                    last_reference = id;
                } else if (direct_parent == null) {
                    direct_parent = id;
                } else if (!std.mem.eql(u8, direct_parent.?, id)) {
                    multiple_parents = true;
                }
            },
            .automatic => if (value.len > 0 and !std.ascii.eqlIgnoreCase(value, "no")) {
                result.automatic = true;
            },
        }
    }
    result.parents = try parents.toOwnedSlice(a);
    result.direct_reply_parent = if (multiple_parents or result.parents.len == 64) null else direct_parent;
    result.reply_parent = if (multiple_parents or result.parents.len == 64) null else direct_parent orelse last_reference;
    return result;
}

/// Check all top-level Message-ID fields, including duplicates on malformed
/// imports that cannot themselves be selected as a reply parent.
pub fn containsOwnId(raw: []const u8, target: []const u8) bool {
    var in_id = false;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line| {
        if (line.len == 0 or std.mem.eql(u8, line, "\r")) break;
        const value = std.mem.trim(u8, line, " \t\r");
        if (value.len == 0) continue;
        var ids: Iterator = .{ .text = value, .remaining = value.len };
        if (line[0] != ' ' and line[0] != '\t') {
            in_id = false;
            const colon = std.mem.indexOfScalar(u8, value, ':') orelse continue;
            in_id = std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, value[0..colon], " \t"), "Message-ID");
            ids.text = value[colon + 1 ..];
        }
        if (in_id) while (ids.next()) |id| {
            if (std.mem.eql(u8, id, target)) return true;
        };
    }
    return false;
}

pub fn fromFields(a: std.mem.Allocator, own: []const u8, parent: []const u8, references: []const u8) !Headers {
    var id: Iterator = .{ .text = own };
    var parents: std.ArrayList([]const u8) = .empty;
    for ([_][]const u8{ parent, references }) |field| {
        var ids: Iterator = .{ .text = field };
        while (parents.items.len < 64) {
            const value = ids.next() orelse break;
            try parents.append(a, value);
        }
    }
    return .{ .own = id.next(), .parents = try parents.toOwnedSlice(a) };
}
