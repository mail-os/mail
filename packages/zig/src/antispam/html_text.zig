const std = @import("std");
const ascii_compat = @import("ascii-compat");

const EntityResult = struct {
    /// Decoded UTF-8 bytes (len 0 means invisible/zero-width character to drop).
    bytes: [4]u8 = .{ 0, 0, 0, 0 },
    byte_len: u3 = 0,
    consumed: usize,
};

fn isInvisibleCodepoint(cp: u21) bool {
    return switch (cp) {
        0x00AD, // SOFT HYPHEN
        0x034F, // COMBINING GRAPHEME JOINER
        0x200B, // ZERO WIDTH SPACE
        0x200C, // ZERO WIDTH NON-JOINER
        0x200D, // ZERO WIDTH JOINER
        0x200E, // LEFT-TO-RIGHT MARK
        0x200F, // RIGHT-TO-LEFT MARK
        0x2060, // WORD JOINER
        0xFEFF, // ZERO WIDTH NO-BREAK SPACE (BOM)
        => true,
        else => false,
    };
}

/// Strip invisible / zero-width / soft-hyphen UTF-8 codepoints from `in` into
/// `out`. Safe to run on decoded Subject, From display-name, or body text.
pub fn stripInvisible(in: []const u8, out: []u8) []const u8 {
    var i: usize = 0;
    var o: usize = 0;
    while (i < in.len and o < out.len) {
        if (invisibleUtf8Len(in[i..])) |skip| {
            i += skip;
            continue;
        }
        out[o] = in[i];
        o += 1;
        i += 1;
    }
    return out[0..o];
}

fn invisibleUtf8Len(s: []const u8) ?usize {
    if (s.len >= 2) {
        // U+00AD = C2 AD, U+034F = CD 8F
        if ((s[0] == 0xC2 and s[1] == 0xAD) or (s[0] == 0xCD and s[1] == 0x8F)) return 2;
    }
    if (s.len >= 3) {
        // U+200B..U+200F = E2 80 8B..8F
        if (s[0] == 0xE2 and s[1] == 0x80 and s[2] >= 0x8B and s[2] <= 0x8F) return 3;
        // U+2060 = E2 81 A0
        if (s[0] == 0xE2 and s[1] == 0x81 and s[2] == 0xA0) return 3;
        // U+FEFF = EF BB BF
        if (s[0] == 0xEF and s[1] == 0xBB and s[2] == 0xBF) return 3;
    }
    return null;
}

/// Decode a leading HTML entity (`&name;`, `&#dec;`, `&#xhex;`). Returns null
/// when `s` does not start with a recognized entity.
fn matchEntity(s: []const u8) ?EntityResult {
    if (s.len < 4 or s[0] != '&') return null;
    if (s[1] == '#') {
        const semi = std.mem.indexOfScalarPos(u8, s[0..@min(s.len, 12)], 2, ';') orelse return null;
        var cp: u32 = 0;
        if (s[2] == 'x' or s[2] == 'X') {
            if (semi <= 3) return null;
            for (s[3..semi]) |c| {
                const d: u32 = switch (c) {
                    '0'...'9' => c - '0',
                    'a'...'f' => c - 'a' + 10,
                    'A'...'F' => c - 'A' + 10,
                    else => return null,
                };
                cp = cp * 16 + d;
                if (cp > 0x10FFFF) return null;
            }
        } else {
            if (semi <= 2) return null;
            for (s[2..semi]) |c| {
                if (c < '0' or c > '9') return null;
                cp = cp * 10 + (c - '0');
                if (cp > 0x10FFFF) return null;
            }
        }
        if (cp == 0 or (cp >= 0xD800 and cp <= 0xDFFF)) return null;
        const codepoint: u21 = @intCast(cp);
        if (isInvisibleCodepoint(codepoint)) return .{ .byte_len = 0, .consumed = semi + 1 };
        if (codepoint == 0x00A0) return .{ .bytes = .{ ' ', 0, 0, 0 }, .byte_len = 1, .consumed = semi + 1 };
        var res = EntityResult{ .consumed = semi + 1 };
        const n = std.unicode.utf8Encode(codepoint, &res.bytes) catch return null;
        res.byte_len = @intCast(n);
        return res;
    }

    const named = [_]struct { name: []const u8, out: []const u8 }{
        .{ .name = "&nbsp;", .out = " " },
        .{ .name = "&amp;", .out = "&" },
        .{ .name = "&lt;", .out = "<" },
        .{ .name = "&gt;", .out = ">" },
        .{ .name = "&quot;", .out = "\"" },
        .{ .name = "&apos;", .out = "'" },
        .{ .name = "&copy;", .out = "\xC2\xA9" },
        .{ .name = "&middot;", .out = " " },
        .{ .name = "&ndash;", .out = "-" },
        .{ .name = "&mdash;", .out = "-" },
        .{ .name = "&rsquo;", .out = "'" },
        .{ .name = "&lsquo;", .out = "'" },
        .{ .name = "&rdquo;", .out = "\"" },
        .{ .name = "&ldquo;", .out = "\"" },
        .{ .name = "&shy;", .out = "" },
        .{ .name = "&zwnj;", .out = "" },
        .{ .name = "&zwj;", .out = "" },
        .{ .name = "&lrm;", .out = "" },
        .{ .name = "&rlm;", .out = "" },
    };
    for (named) |e| {
        if (std.ascii.startsWithIgnoreCase(s, e.name)) {
            var res = EntityResult{ .consumed = e.name.len, .byte_len = @intCast(e.out.len) };
            @memcpy(res.bytes[0..e.out.len], e.out);
            return res;
        }
    }
    return null;
}

/// Inline formatting tags do not introduce word boundaries when rendered in a
/// mail client (`Po<b>rk</b>bun` renders as "Porkbun", not "Po rk bun").
fn isInlineTag(tag_inner: []const u8) bool {
    const trimmed = std.mem.trimStart(u8, tag_inner, "/ \t\r\n");
    var end: usize = 0;
    while (end < trimmed.len and std.ascii.isAlphanumeric(trimmed[end])) : (end += 1) {}
    const name = trimmed[0..end];
    const inline_tags = [_][]const u8{
        "b",   "i",      "u",     "s",    "em",   "strong", "span", "font",
        "sub", "sup",    "small", "mark", "code", "abbr",   "cite", "del",
        "ins", "strike", "big",   "tt",   "bdi",  "bdo",    "wbr",
    };
    for (inline_tags) |t| {
        if (std.ascii.eqlIgnoreCase(name, t)) return true;
    }
    return false;
}

/// Reduce HTML to the text a mail client would render: drop <style>/<script>
/// blocks wholesale, drop tags (without inserting spaces for inline tags or
/// comments so `Po<b>rk</b>bun` stays intact), decode named & numeric entities,
/// strip zero-width/invisible characters, and collapse whitespace runs to
/// single spaces. Plain text passes through safely even with stray `<`.
pub fn extract(in: []const u8, out: []u8) []const u8 {
    var i: usize = 0;
    var o: usize = 0;
    var pending_space = false;
    while (i < in.len and o < out.len) {
        if (invisibleUtf8Len(in[i..])) |skip| {
            i += skip;
            continue;
        }
        const c = in[i];
        if (c == '<') {
            if (std.mem.startsWith(u8, in[i..], "<!--")) {
                if (std.mem.indexOfPos(u8, in, i + 4, "-->")) |end_c| {
                    i = end_c + 3;
                    continue;
                }
            } else if (std.ascii.startsWithIgnoreCase(in[i..], "<style") and
                (i + 6 == in.len or !std.ascii.isAlphanumeric(in[i + 6])))
            {
                if (ascii_compat.indexOfIgnoreCase(in[i..], "</style")) |rel| {
                    const close = i + rel;
                    i = if (std.mem.indexOfScalarPos(u8, in, close, '>')) |gt| gt + 1 else in.len;
                } else i = in.len;
                pending_space = o > 0;
                continue;
            } else if (std.ascii.startsWithIgnoreCase(in[i..], "<script") and
                (i + 7 == in.len or !std.ascii.isAlphanumeric(in[i + 7])))
            {
                if (ascii_compat.indexOfIgnoreCase(in[i..], "</script")) |rel| {
                    const close = i + rel;
                    i = if (std.mem.indexOfScalarPos(u8, in, close, '>')) |gt| gt + 1 else in.len;
                } else i = in.len;
                pending_space = o > 0;
                continue;
            } else if (i + 1 < in.len and (std.ascii.isAlphabetic(in[i + 1]) or in[i + 1] == '/' or in[i + 1] == '!' or in[i + 1] == '?')) {
                if (std.mem.indexOfScalarPos(u8, in, i + 1, '>')) |gt| {
                    const inline_tag = isInlineTag(in[i + 1 .. gt]);
                    i = gt + 1;
                    if (!inline_tag and o > 0) pending_space = true;
                    continue;
                }
            }
            // Stray '<' in plain text (no matching '>' or not a tag): emit literally.
        }
        if (c == '&') {
            if (matchEntity(in[i..])) |e| {
                i += e.consumed;
                if (e.byte_len == 0) continue;
                if (e.byte_len == 1 and (e.bytes[0] == ' ' or e.bytes[0] == '\t' or e.bytes[0] == '\r' or e.bytes[0] == '\n')) {
                    if (o > 0) pending_space = true;
                    continue;
                }
                if (pending_space) {
                    out[o] = ' ';
                    o += 1;
                    pending_space = false;
                    if (o >= out.len) break;
                }
                const n = @min(@as(usize, e.byte_len), out.len - o);
                @memcpy(out[o..][0..n], e.bytes[0..n]);
                o += n;
                continue;
            }
        }
        i += 1;
        if (c == ' ' or c == '\t' or c == '\r' or c == '\n') {
            if (o > 0) pending_space = true;
            continue;
        }
        if (pending_space) {
            out[o] = ' ';
            o += 1;
            pending_space = false;
            if (o >= out.len) break;
        }
        out[o] = c;
        o += 1;
    }
    return out[0..o];
}

test "inline tags and comments do not split words" {
    var buf: [256]u8 = undefined;
    const out = extract("<p>Po<b>rk</b>bun ex<span>pir</span>ed vi<!--x-->agra</p>", &buf);
    try std.testing.expectEqualStrings("Porkbun expired viagra", out);
}

test "stray less-than in plain text does not truncate body" {
    var buf: [256]u8 = undefined;
    const out = extract("Price < 10 dollars and your domain expires in 2 days", &buf);
    try std.testing.expectEqualStrings("Price < 10 dollars and your domain expires in 2 days", out);
}

test "numeric entities and zero-width characters are decoded or stripped" {
    var buf: [256]u8 = undefined;
    const out = extract("&#112;&#x6f;rk\xE2\x80\x8B\xC2\xAD&#x200B;&#173;bun &copy; 2026", &buf);
    try std.testing.expectEqualStrings("porkbun \xC2\xA9 2026", out);
}
