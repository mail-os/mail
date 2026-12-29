//! Read the date-time of a message header field (RFC 5322 sections 3.3 and 4.3).
const std = @import("std");

const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

/// Unix seconds, or null when the value is not a date. The time may omit its
/// seconds, and the obsolete two and three digit years and named zones count.
pub fn parse(value: []const u8) ?i64 {
    var words: [8][]const u8 = undefined;
    var count: usize = 0;
    var pos: usize = 0;
    while (pos < value.len and count < words.len) {
        if (value[pos] == '(') {
            pos = commentEnd(value, pos) orelse return null;
            continue;
        }
        if (isSeparator(value[pos])) {
            pos += 1;
            continue;
        }
        const start = pos;
        while (pos < value.len and !isSeparator(value[pos]) and value[pos] != '(') pos += 1;
        words[count] = value[start..pos];
        count += 1;
    }
    // The day of the week is optional and carries nothing the date does not.
    var fields: []const []const u8 = words[0..count];
    if (fields.len > 0 and !std.ascii.isDigit(fields[0][0])) fields = fields[1..];
    if (fields.len < 6) return null;

    const day = number(fields[0], 2) orelse return null;
    const month: i64 = for (months, 1..) |name, index| {
        if (std.ascii.eqlIgnoreCase(name, fields[1])) break @intCast(index);
    } else return null;
    var year = number(fields[2], 4) orelse return null;
    switch (fields[2].len) {
        2 => year += if (year < 50) 2000 else 1900,
        3 => year += 1900,
        else => {},
    }
    const hour = number(fields[3], 2) orelse return null;
    const minute = number(fields[4], 2) orelse return null;
    const has_seconds = std.ascii.isDigit(fields[5][0]);
    if (has_seconds and fields.len < 7) return null;
    const second = if (has_seconds) number(fields[5], 2) orelse return null else 0;
    const offset = zoneOffset(fields[if (has_seconds) 6 else 5]) orelse return null;
    if (year < 1601 or day < 1 or hour > 23 or minute > 59 or second > 60) return null;
    const leap = @mod(year, 4) == 0 and (@mod(year, 100) != 0 or @mod(year, 400) == 0);
    const month_days = [_]i64{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (day > month_days[@intCast(month - 1)]) return null;

    // Days from civil (Howard Hinnant's algorithm).
    const y = if (month <= 2) year - 1 else year;
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const m = if (month > 2) month - 3 else month + 9;
    const days = era * 146097 + yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + @divFloor(153 * m + 2, 5) + day - 1 - 719468;
    return days * 86400 + hour * 3600 + minute * 60 + second - offset;
}

fn isSeparator(byte: u8) bool {
    return std.mem.indexOfScalar(u8, " ,:\t\r\n", byte) != null;
}

/// Position after a comment, which may nest and quote characters.
fn commentEnd(value: []const u8, start: usize) ?usize {
    var depth: usize = 0;
    var pos = start;
    while (pos < value.len) : (pos += 1) switch (value[pos]) {
        '\\' => pos += 1,
        '(' => depth += 1,
        ')' => {
            depth -= 1;
            if (depth == 0) return pos + 1;
        },
        else => {},
    };
    return null;
}

fn number(text: []const u8, max_digits: usize) ?i64 {
    if (text.len == 0 or text.len > max_digits) return null;
    var result: i64 = 0;
    for (text) |byte| {
        if (!std.ascii.isDigit(byte)) return null;
        result = result * 10 + (byte - '0');
    }
    return result;
}

/// Seconds east of UTC. Section 4.3 treats a named zone it does not define,
/// and the military letters, as UTC, since their meaning cannot be relied on.
fn zoneOffset(zone: []const u8) ?i64 {
    if (zone[0] == '+' or zone[0] == '-') {
        if (zone.len != 5) return null;
        const hours = number(zone[1..3], 2) orelse return null;
        const minutes = number(zone[3..5], 2) orelse return null;
        if (hours > 23 or minutes > 59) return null;
        const seconds = (hours * 60 + minutes) * 60;
        return if (zone[0] == '-') -seconds else seconds;
    }
    for (zone) |byte| if (!std.ascii.isAlphabetic(byte)) return null;
    const named = [_]struct { []const u8, i64 }{
        .{ "EDT", -4 }, .{ "EST", -5 }, .{ "CDT", -5 }, .{ "CST", -6 },
        .{ "MDT", -6 }, .{ "MST", -7 }, .{ "PDT", -7 }, .{ "PST", -8 },
    };
    for (named) |entry| if (std.ascii.eqlIgnoreCase(zone, entry[0])) return entry[1] * 3600;
    return 0;
}

test "malformed dates are refused" {
    for ([_][]const u8{
        "",
        "not a date",
        "Mon, 24 Oct 2025",
        "24 Oct 2025 10:00:00",
        "31 Feb 2025 10:00:00 +0000",
        "29 Feb 2025 10:00:00 +0000",
        "24 Foo 2025 10:00:00 +0000",
        "24 Oct 2025 24:00:00 +0000",
        "24 Oct 2025 10:60:00 +0000",
        "24 Oct 2025 10:00:00 +00",
        "24 Oct 2025 10:00:00 +0060",
        "24 Oct 2025 +1:00:00 +0000",
        "24 Oct 2025 10:00:00 (unclosed +0000",
        "24 Oct 2025 10:00:00 \\",
    }) |value| try std.testing.expectEqual(@as(?i64, null), parse(value));
}
