//! Ordered, mailbox-owned rules for newly admitted personal mail.
const std = @import("std");
const ascii = @import("ascii-compat");
const database = @import("../storage/database.zig");
const addresses = @import("submission.zig");

const Allocator = std.mem.Allocator;
pub const max_rules = 32;
pub const max_request_bytes = 64 * 1024;

pub const Destination = enum {
    keep,
    archive,
    newsletters,
    receipts,

    pub fn folder(self: Destination) ?[]const u8 {
        return switch (self) {
            .keep => null,
            .archive => "Archive",
            .newsletters => "Newsletters",
            .receipts => "Receipts",
        };
    }
};

pub const Rule = struct {
    name: []const u8,
    enabled: bool = true,
    sender: []const u8 = "",
    recipient: []const u8 = "",
    subject: []const u8 = "",
    destination: Destination = .keep,
    markRead: bool = false,
    flag: bool = false,

    fn normalize(self: *Rule) !void {
        inline for (.{ "name", "sender", "recipient", "subject" }) |field| {
            @field(self, field) = std.mem.trim(u8, @field(self, field), " \t");
            for (@field(self, field)) |byte| {
                if (byte < 32 or byte == 127) return error.InvalidMailRules;
            }
        }
        if (self.name.len == 0 or self.name.len > 80 or self.subject.len > 256 or
            (self.sender.len != 0 and (self.sender.len > 254 or !addresses.validMailbox(self.sender))) or
            (self.recipient.len != 0 and (self.recipient.len > 254 or !addresses.validMailbox(self.recipient))) or
            (self.sender.len == 0 and self.recipient.len == 0 and self.subject.len == 0) or
            (self.destination == .keep and !self.markRead and !self.flag)) return error.InvalidMailRules;
    }

    pub fn flags(self: Rule) []const u8 {
        if (self.flag) return if (self.markRead) "FS" else "F";
        return if (self.markRead) "S" else "";
    }
};

pub const Rules = struct {
    revision: i64 = 0,
    rules: []Rule = &.{},
};

pub fn load(a: Allocator, db: *database.Database, user: []const u8) !Rules {
    const stmt = try db.prepare(
        "SELECT revision, rules_json FROM mail_delivery_rules WHERE user_id=(SELECT id FROM users WHERE username=?1)",
    );
    defer stmt.finalize();
    try stmt.bind(1, user);
    if (!try stmt.step()) return .{};
    return .{
        .revision = stmt.columnInt64(0),
        .rules = try std.json.parseFromSliceLeaky([]Rule, a, stmt.columnText(1), .{ .allocate = .alloc_always }),
    };
}

pub fn replace(a: Allocator, db: *database.Database, user: []const u8, proposed: Rules) !Rules {
    if (proposed.revision < 0 or proposed.rules.len > max_rules) return error.InvalidMailRules;
    for (proposed.rules) |*rule| try rule.normalize();
    const payload = try std.json.Stringify.valueAlloc(a, proposed.rules, .{});
    var tx = try db.beginTransaction(.write);
    defer tx.deinit();
    const stmt = try tx.prepare(
        \\INSERT INTO mail_delivery_rules(user_id, revision, rules_json)
        \\SELECT id, 1, ?3 FROM users WHERE username=?1 AND (?2=0 OR
        \\  EXISTS (SELECT 1 FROM mail_delivery_rules WHERE user_id=users.id AND revision=?2))
        \\ON CONFLICT(user_id) DO UPDATE SET revision=mail_delivery_rules.revision+1, rules_json=excluded.rules_json
        \\WHERE mail_delivery_rules.revision=?2
        \\RETURNING revision
    );
    defer stmt.finalize();
    try stmt.bind(1, user);
    try stmt.bind(2, proposed.revision);
    try stmt.bind(3, payload);
    if (!try stmt.step()) return error.MailRulesChanged;
    const revision = stmt.columnInt64(0);
    _ = try stmt.step();
    try tx.commit();
    return .{ .revision = revision, .rules = proposed.rules };
}

pub fn firstMatch(rules: []const Rule, verified_sender: []const u8, recipient: []const u8, subject: []const u8) ?Rule {
    for (rules) |rule| {
        if (!rule.enabled) continue;
        if (rule.sender.len != 0 and !std.ascii.eqlIgnoreCase(rule.sender, verified_sender)) continue;
        if (rule.recipient.len != 0 and !std.ascii.eqlIgnoreCase(rule.recipient, recipient)) continue;
        if (rule.subject.len != 0 and ascii.indexOfIgnoreCase(subject, rule.subject) == null) continue;
        return rule;
    }
    return null;
}

test "the first enabled rule requires every condition and honors verified sender identities" {
    const rules = [_]Rule{
        .{ .name = "Paused", .enabled = false, .subject = "receipt", .flag = true },
        .{ .name = "File invoices", .sender = "billing@example.test", .recipient = "invoices@example.test", .subject = "Receipt", .destination = .archive, .markRead = true },
        .{ .name = "Flag other receipts", .subject = "receipt", .flag = true },
    };
    const filed = firstMatch(&rules, "BILLING@example.test", "invoices@example.test", "Your RECEIPT is ready").?;
    try std.testing.expectEqualStrings("Archive", filed.destination.folder().?);
    try std.testing.expectEqualStrings("S", filed.flags());
    try std.testing.expectEqualStrings("F", firstMatch(&rules, "", "invoices@example.test", "Receipt").?.flags());
    try std.testing.expectEqualStrings("F", firstMatch(&rules, "billing@example.test", "owner@example.test", "Receipt").?.flags());
    try std.testing.expect(firstMatch(&rules, "billing@example.test", "invoices@example.test", "Meeting") == null);
}
