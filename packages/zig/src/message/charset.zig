//! Message text to UTF-8, whatever character set it was written in.
//!
//! zig-mime decodes headers. Bodies arrive as the sender's bytes, and showing
//! or searching those as UTF-8 loses every letter outside ASCII.

const std = @import("std");
const builtin = @import("builtin");
const ascii_compat = @import("ascii-compat");

const Allocator = std.mem.Allocator;

/// `text` in UTF-8. Unlabelled text, and text labelled ASCII, is often
/// Windows-1252 in old mail, so it is read as that when it is not UTF-8.
/// Text in a set this server cannot read is returned as it came.
pub fn toUtf8(a: Allocator, text: []const u8, declared: ?[]const u8) ![]const u8 {
    const label = std.mem.trim(u8, declared orelse "", " \t\r\n\"'");
    // Seven-bit text says the same in all of these but the ones that switch
    // alphabets with escape sequences.
    const multibyte = converterName(label);
    if (multibyte == null and isAscii(text)) return text;
    if (multibyte) |name| return convert(a, text, name);
    for (&tables) |*entry| {
        for (entry.names) |name| if (std.ascii.eqlIgnoreCase(name, label)) return single(a, text, &entry.high);
    }
    const unlabelled = label.len == 0 or std.ascii.eqlIgnoreCase(label, "us-ascii") or std.ascii.eqlIgnoreCase(label, "ascii");
    if (unlabelled and !std.unicode.utf8ValidateSlice(text)) return toUtf8(a, text, "windows-1252");
    return text;
}

/// The character set an HTML page names for itself, for mail that has it
/// only there. Browsers look in the first kilobyte too.
pub fn htmlCharset(html: []const u8) ?[]const u8 {
    const head = html[0..@min(html.len, 1024)];
    const at = ascii_compat.indexOfIgnoreCase(head, "charset=") orelse return null;
    const value = std.mem.trimStart(u8, head[at + "charset=".len ..], " \"'");
    const end = std.mem.indexOfAny(u8, value, " \"';/>\r\n") orelse return null;
    return if (end == 0) null else value[0..end];
}

fn isAscii(text: []const u8) bool {
    for (text) |byte| if (byte >= 0x80) return false;
    return true;
}

fn single(a: Allocator, text: []const u8, high: *const [128]u16) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacity(a, text.len + text.len / 2);
    for (text) |byte| {
        if (byte < 0x80) {
            try out.append(a, byte);
            continue;
        }
        var buf: [4]u8 = undefined;
        // The tables hold no surrogates.
        const len = std.unicode.utf8Encode(high[byte - 0x80], &buf) catch unreachable;
        try out.appendSlice(a, buf[0..len]);
    }
    return out.items;
}

/// Sets with thousands of characters come from the C library. Only these
/// names reach it: a message must not pick which converter gets loaded.
const converters = [_]struct { label: []const u8, name: [:0]const u8 }{
    .{ .label = "iso-2022-jp", .name = "ISO-2022-JP" },
    .{ .label = "shift_jis", .name = "CP932" },
    .{ .label = "shift-jis", .name = "CP932" },
    .{ .label = "sjis", .name = "CP932" },
    .{ .label = "windows-31j", .name = "CP932" },
    .{ .label = "cp932", .name = "CP932" },
    .{ .label = "euc-jp", .name = "EUC-JP" },
    .{ .label = "gb2312", .name = "GB18030" },
    .{ .label = "gbk", .name = "GB18030" },
    .{ .label = "gb18030", .name = "GB18030" },
    .{ .label = "big5", .name = "BIG5" },
    .{ .label = "big5-hkscs", .name = "BIG5-HKSCS" },
    .{ .label = "euc-kr", .name = "CP949" },
    .{ .label = "ks_c_5601-1987", .name = "CP949" },
    .{ .label = "cp949", .name = "CP949" },
};

/// Elsewhere the converter is a separate library the server does not link.
const has_converter = builtin.os.tag == .linux;

extern "c" fn iconv_open(to: [*:0]const u8, from: [*:0]const u8) usize;
extern "c" fn iconv(handle: usize, in: ?*?[*]const u8, in_left: ?*usize, out: ?*[*]u8, out_left: ?*usize) usize;
extern "c" fn iconv_close(handle: usize) c_int;

fn converterName(label: []const u8) ?[:0]const u8 {
    if (!has_converter) return null;
    for (converters) |converter| if (std.ascii.eqlIgnoreCase(converter.label, label)) return converter.name;
    return null;
}

fn convert(a: Allocator, text: []const u8, name: [:0]const u8) ![]const u8 {
    if (!has_converter) return text;
    const failed = std.math.maxInt(usize);
    const handle = iconv_open("UTF-8", name.ptr);
    if (handle == failed) return text;
    defer _ = iconv_close(handle);

    var out: std.ArrayList(u8) = .empty;
    var in: ?[*]const u8 = text.ptr;
    var left = text.len;
    while (left > 0) {
        var chunk: [4096]u8 = undefined;
        var to: [*]u8 = &chunk;
        var room: usize = chunk.len;
        const before = left;
        const result = iconv(handle, &in, &left, &to, &room);
        const written = chunk.len - room;
        try out.appendSlice(a, chunk[0..written]);
        // Stopped without using or writing anything: this byte means nothing
        // here. Mark it and go on, as a reader would.
        if (result == failed and written == 0 and left == before) {
            try out.appendSlice(a, "\u{fffd}");
            in.? += 1;
            left -= 1;
        }
    }
    return out.items;
}

const Table = struct { names: []const []const u8, high: [128]u16 };

fn table(names: []const []const u8, comptime characters: []const u8) Table {
    @setEvalBranchQuota(200_000);
    const wide = std.unicode.utf8ToUtf16LeStringLiteral(characters);
    return .{ .names = names, .high = wide[0..128].* };
}

/// What bytes 0x80 to 0xFF stand for, in order.
const tables = [_]Table{
    table(&.{ "windows-1250", "cp1250" }, "€�‚�„…†‡�‰Š‹ŚŤŽŹ�‘’“”•–—�™š›śťžź\u{a0}\u{2c7}˘Ł¤Ą¦§¨©Ş«¬\u{ad}®Ż°±˛ł´µ¶·¸ąş»Ľ˝ľżŔÁÂĂÄĹĆÇČÉĘËĚÍÎĎĐŃŇÓÔŐÖ×ŘŮÚŰÜÝŢßŕáâăäĺćçčéęëěíîďđńňóôőö÷řůúűüýţ˙"),
    table(&.{ "windows-1251", "cp1251" }, "ЂЃ‚ѓ„…†‡€‰Љ‹ЊЌЋЏђ‘’“”•–—�™љ›њќћџ\u{a0}ЎўЈ¤Ґ¦§Ё©Є«¬\u{ad}®Ї°±Ііґµ¶·ё№є»јЅѕїАБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюя"),
    table(&.{ "windows-1252", "cp1252", "iso-8859-1", "iso8859-1", "iso_8859-1", "latin1", "l1" }, "€\u{81}‚ƒ„…†‡\u{2c6}‰Š‹Œ\u{8d}Ž\u{8f}\u{90}‘’“”•–—˜™š›œ\u{9d}žŸ\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ"),
    table(&.{ "windows-1253", "cp1253" }, "€�‚ƒ„…†‡�‰�‹�����‘’“”•–—�™�›����\u{a0}΅Ά£¤¥¦§¨©�«¬\u{ad}®―°±²³΄µ¶·ΈΉΊ»Ό½ΎΏΐΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡ�ΣΤΥΦΧΨΩΪΫάέήίΰαβγδεζηθικλμνξοπρςστυφχψωϊϋόύώ�"),
    table(&.{ "windows-1254", "cp1254", "iso-8859-9", "iso8859-9", "latin5" }, "€\u{81}‚ƒ„…†‡\u{2c6}‰Š‹Œ\u{8d}\u{8e}\u{8f}\u{90}‘’“”•–—˜™š›œ\u{9d}\u{9e}Ÿ\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏĞÑÒÓÔÕÖ×ØÙÚÛÜİŞßàáâãäåæçèéêëìíîïğñòóôõö÷øùúûüışÿ"),
    table(&.{ "windows-1255", "cp1255" }, "€�‚ƒ„…†‡\u{2c6}‰�‹�����‘’“”•–—˜™�›����\u{a0}¡¢£₪¥¦§¨©×«¬\u{ad}®¯°±²³´µ¶·¸¹÷»¼½¾¿\u{5b0}\u{5b1}\u{5b2}\u{5b3}\u{5b4}\u{5b5}\u{5b6}\u{5b7}\u{5b8}\u{5b9}�\u{5bb}\u{5bc}\u{5bd}\u{5be}\u{5bf}\u{5c0}\u{5c1}\u{5c2}\u{5c3}\u{5f0}\u{5f1}\u{5f2}\u{5f3}\u{5f4}�������\u{5d0}\u{5d1}\u{5d2}\u{5d3}\u{5d4}\u{5d5}\u{5d6}\u{5d7}\u{5d8}\u{5d9}\u{5da}\u{5db}\u{5dc}\u{5dd}\u{5de}\u{5df}\u{5e0}\u{5e1}\u{5e2}\u{5e3}\u{5e4}\u{5e5}\u{5e6}\u{5e7}\u{5e8}\u{5e9}\u{5ea}��\u{200e}\u{200f}�"),
    table(&.{ "windows-1256", "cp1256" }, "€\u{67e}‚ƒ„…†‡\u{2c6}‰\u{679}‹Œ\u{686}\u{698}\u{688}\u{6af}‘’“”•–—\u{6a9}™\u{691}›œ\u{200c}\u{200d}\u{6ba}\u{a0}،¢£¤¥¦§¨©\u{6be}«¬\u{ad}®¯°±²³´µ¶·¸¹\u{61b}»¼½¾\u{61f}\u{6c1}\u{621}\u{622}\u{623}\u{624}\u{625}\u{626}\u{627}\u{628}\u{629}\u{62a}\u{62b}\u{62c}\u{62d}\u{62e}\u{62f}\u{630}\u{631}\u{632}\u{633}\u{634}\u{635}\u{636}×\u{637}\u{638}\u{639}\u{63a}\u{640}\u{641}\u{642}\u{643}à\u{644}â\u{645}\u{646}\u{647}\u{648}çèéêë\u{649}\u{64a}îï\u{64b}\u{64c}\u{64d}\u{64e}ô\u{64f}\u{650}÷\u{651}ù\u{652}ûü\u{200e}\u{200f}\u{6d2}"),
    table(&.{ "windows-1257", "cp1257" }, "€�‚�„…†‡�‰�‹�¨\u{2c7}¸�‘’“”•–—�™�›�¯˛�\u{a0}�¢£¤�¦§Ø©Ŗ«¬\u{ad}®Æ°±²³´µ¶·ø¹ŗ»¼½¾æĄĮĀĆÄÅĘĒČÉŹĖĢĶĪĻŠŃŅÓŌÕÖ×ŲŁŚŪÜŻŽßąįāćäåęēčéźėģķīļšńņóōõö÷ųłśūüżž˙"),
    table(&.{ "windows-1258", "cp1258" }, "€�‚ƒ„…†‡\u{2c6}‰�‹Œ����‘’“”•–—˜™�›œ��Ÿ\u{a0}¡¢£¤¥¦§¨©ª«¬\u{ad}®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂĂÄÅÆÇÈÉÊË\u{300}ÍÎÏĐÑ\u{309}ÓÔƠÖ×ØÙÚÛÜƯ\u{303}ßàáâăäåæçèéêë\u{301}íîïđñ\u{323}óôơö÷øùúûüư₫ÿ"),
    table(&.{ "windows-874", "cp874", "tis-620", "iso-8859-11" }, "€����…�����������‘’“”•–—��������\u{a0}กขฃคฅฆงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรฤลฦวศษสหฬอฮฯะ\u{e31}าำ\u{e34}\u{e35}\u{e36}\u{e37}\u{e38}\u{e39}\u{e3a}����฿เแโใไๅ\u{e46}\u{e47}\u{e48}\u{e49}\u{e4a}\u{e4b}\u{e4c}\u{e4d}\u{e4e}๏๐๑๒๓๔๕๖๗๘๙๚๛����"),
    table(&.{ "iso-8859-2", "iso8859-2", "latin2" }, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}Ą˘Ł¤ĽŚ§¨ŠŞŤŹ\u{ad}ŽŻ°ą˛ł´ľś\u{2c7}¸šşťź˝žżŔÁÂĂÄĹĆÇČÉĘËĚÍÎĎĐŃŇÓÔŐÖ×ŘŮÚŰÜÝŢßŕáâăäĺćçčéęëěíîďđńňóôőö÷řůúűüýţ˙"),
    table(&.{"iso-8859-3"}, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}Ħ˘£¤�Ĥ§¨İŞĞĴ\u{ad}�Ż°ħ²³´µĥ·¸ışğĵ½�żÀÁÂ�ÄĊĈÇÈÉÊËÌÍÎÏ�ÑÒÓÔĠÖ×ĜÙÚÛÜŬŜßàáâ�äċĉçèéêëìíîï�ñòóôġö÷ĝùúûüŭŝ˙"),
    table(&.{ "iso-8859-4", "iso8859-4" }, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}ĄĸŖ¤ĨĻ§¨ŠĒĢŦ\u{ad}Ž¯°ą˛ŗ´ĩļ\u{2c7}¸šēģŧŊžŋĀÁÂÃÄÅÆĮČÉĘËĖÍÎĪĐŅŌĶÔÕÖ×ØŲÚÛÜŨŪßāáâãäåæįčéęëėíîīđņōķôõö÷øųúûüũū˙"),
    table(&.{ "iso-8859-5", "iso8859-5" }, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}ЁЂЃЄЅІЇЈЉЊЋЌ\u{ad}ЎЏАБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюя№ёђѓєѕіїјљњћќ§ўџ"),
    table(&.{"iso-8859-6"}, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}���¤�������،\u{ad}�������������\u{61b}���\u{61f}�\u{621}\u{622}\u{623}\u{624}\u{625}\u{626}\u{627}\u{628}\u{629}\u{62a}\u{62b}\u{62c}\u{62d}\u{62e}\u{62f}\u{630}\u{631}\u{632}\u{633}\u{634}\u{635}\u{636}\u{637}\u{638}\u{639}\u{63a}�����\u{640}\u{641}\u{642}\u{643}\u{644}\u{645}\u{646}\u{647}\u{648}\u{649}\u{64a}\u{64b}\u{64c}\u{64d}\u{64e}\u{64f}\u{650}\u{651}\u{652}�������������"),
    table(&.{ "iso-8859-7", "iso8859-7" }, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}‘’£€₯¦§¨©\u{37a}«¬\u{ad}�―°±²³΄΅Ά·ΈΉΊ»Ό½ΎΏΐΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡ�ΣΤΥΦΧΨΩΪΫάέήίΰαβγδεζηθικλμνξοπρςστυφχψωϊϋόύώ�"),
    table(&.{ "iso-8859-8", "iso-8859-8-i" }, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}�¢£¤¥¦§¨©×«¬\u{ad}®¯°±²³´µ¶·¸¹÷»¼½¾��������������������������������‗\u{5d0}\u{5d1}\u{5d2}\u{5d3}\u{5d4}\u{5d5}\u{5d6}\u{5d7}\u{5d8}\u{5d9}\u{5da}\u{5db}\u{5dc}\u{5dd}\u{5de}\u{5df}\u{5e0}\u{5e1}\u{5e2}\u{5e3}\u{5e4}\u{5e5}\u{5e6}\u{5e7}\u{5e8}\u{5e9}\u{5ea}��\u{200e}\u{200f}�"),
    table(&.{"iso-8859-10"}, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}ĄĒĢĪĨĶ§ĻĐŠŦŽ\u{ad}ŪŊ°ąēģīĩķ·ļđšŧž―ūŋĀÁÂÃÄÅÆĮČÉĘËĖÍÎÏÐŅŌÓÔÕÖŨØŲÚÛÜÝÞßāáâãäåæįčéęëėíîïðņōóôõöũøųúûüýþĸ"),
    table(&.{"iso-8859-13"}, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}”¢£¤„¦§Ø©Ŗ«¬\u{ad}®Æ°±²³“µ¶·ø¹ŗ»¼½¾æĄĮĀĆÄÅĘĒČÉŹĖĢĶĪĻŠŃŅÓŌÕÖ×ŲŁŚŪÜŻŽßąįāćäåęēčéźėģķīļšńņóōõö÷ųłśūüżž’"),
    table(&.{"iso-8859-14"}, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}Ḃḃ£ĊċḊ§Ẁ©ẂḋỲ\u{ad}®ŸḞḟĠġṀṁ¶ṖẁṗẃṠỳẄẅṡÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏŴÑÒÓÔÕÖṪØÙÚÛÜÝŶßàáâãäåæçèéêëìíîïŵñòóôõöṫøùúûüýŷÿ"),
    table(&.{ "iso-8859-15", "iso8859-15", "latin9", "latin-9" }, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}¡¢£€¥Š§š©ª«¬\u{ad}®¯°±²³Žµ¶·ž¹º»ŒœŸ¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ"),
    table(&.{"iso-8859-16"}, "\u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8a}\u{8b}\u{8c}\u{8d}\u{8e}\u{8f}\u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9a}\u{9b}\u{9c}\u{9d}\u{9e}\u{9f}\u{a0}ĄąŁ€„Š§š©Ș«Ź\u{ad}źŻ°±ČłŽ”¶·žčș»ŒœŸżÀÁÂĂÄĆÆÇÈÉÊËÌÍÎÏĐŃÒÓÔŐÖŚŰÙÚÛÜĘȚßàáâăäćæçèéêëìíîïđńòóôőöśűùúûüęțÿ"),
    table(&.{"koi8-r"}, "─│┌┐└┘├┤┬┴┼▀▄█▌▐░▒▓⌠■∙√≈≤≥\u{a0}⌡°²·÷═║╒ё╓╔╕╖╗╘╙╚╛╜╝╞╟╠╡Ё╢╣╤╥╦╧╨╩╪╫╬©юабцдефгхийклмнопярстужвьызшэщчъЮАБЦДЕФГХИЙКЛМНОПЯРСТУЖВЬЫЗШЭЩЧЪ"),
    table(&.{"koi8-u"}, "─│┌┐└┘├┤┬┴┼▀▄█▌▐░▒▓⌠■∙√≈≤≥\u{a0}⌡°²·÷═║╒ёє╔ії╗╘╙╚╛ґ╝╞╟╠╡ЁЄ╣ІЇ╦╧╨╩╪Ґ╬©юабцдефгхийклмнопярстужвьызшэщчъЮАБЦДЕФГХИЙКЛМНОПЯРСТУЖВЬЫЗШЭЩЧЪ"),
    table(&.{ "ibm866", "cp866" }, "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмноп░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀рстуфхцчшщъыьэюяЁёЄєЇїЎў°∙·√№¤■\u{a0}"),
    table(&.{ "macintosh", "x-mac-roman" }, "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»…\u{a0}ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{f8ff}ÒÚÛÙı\u{2c6}˜¯˘˙˚¸˝˛\u{2c7}"),
};

test "text reads the same whichever character set it was sent in" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cases = [_]struct { ?[]const u8, []const u8, []const u8 }{
        .{ "iso-8859-1", "caf\xe9", "café" },
        // Mail labelled Latin-1 is in practice Windows-1252.
        .{ "ISO-8859-1", "\x93hi\x94 \x80", "“hi” €" },
        .{ "\"windows-1252\"", "na\xefve", "naïve" },
        .{ "iso-8859-15", "10 \xa4", "10 €" },
        .{ "iso-8859-2", "\xa3\xf3d\xbc", "Łódź" },
        .{ "windows-1251", "\xcf\xf0\xe8\xe2\xe5\xf2", "Привет" },
        .{ "koi8-r", "\xf0\xd2\xc9\xd7\xc5\xd4", "Привет" },
        .{ "windows-1254", "\xdeubat", "Şubat" },
        // Unlabelled, or labelled ASCII by a sender that did not look.
        .{ null, "caf\xe9", "café" },
        .{ "us-ascii", "caf\xe9", "café" },
        .{ null, "café", "café" },
        .{ "utf-8", "café", "café" },
        .{ "utf-8", "half \xc3", "half \xc3" },
        .{ "x-unknown", "caf\xe9", "caf\xe9" },
        .{ "iso-8859-1", "plain", "plain" },
        .{ "iso-8859-1", "", "" },
    };
    for (cases) |case| try std.testing.expectEqualStrings(case[2], try toUtf8(arena.allocator(), case[1], case[0]));
}

test "Chinese, Japanese and Korean text is converted" {
    if (!has_converter) return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cases = [_][3][]const u8{
        .{ "ISO-2022-JP", "\x1b$B$3$s\x1b(B ok", "こん ok" },
        .{ "Shift_JIS", "\x82\xb1\x82\xf1", "こん" },
        .{ "euc-jp", "\xa4\xb3\xa4\xf3", "こん" },
        .{ "gb2312", "\xc4\xe3\xba\xc3", "你好" },
        .{ "big5", "\xa7A\xa6n", "你好" },
        .{ "ks_c_5601-1987", "\xbe\xc8\xb3\xe7", "안녕" },
        // One bad byte costs one character, not the rest of the message.
        .{ "gb2312", "\xff\xc4\xe3", "\u{fffd}你" },
    };
    for (cases) |case| try std.testing.expectEqualStrings(case[2], try toUtf8(arena.allocator(), case[1], case[0]));
    // Longer than one conversion step.
    var bytes: [10_000]u8 = undefined;
    for (0..5000) |i| bytes[i * 2 ..][0..2].* = "\xc4\xe3".*;
    const long = try toUtf8(arena.allocator(), &bytes, "gbk");
    try std.testing.expectEqual(@as(usize, 5000), std.mem.count(u8, long, "你"));
    try std.testing.expectEqual(5000 * "你".len, long.len);
}

test "an HTML page can name its own character set" {
    try std.testing.expectEqualStrings("iso-8859-2", htmlCharset("<html><meta charset=\"iso-8859-2\">").?);
    try std.testing.expectEqualStrings("koi8-r", htmlCharset("<meta http-equiv=Content-Type content='text/html; charset=koi8-r'>").?);
    try std.testing.expect(htmlCharset("<p>no charset here</p>") == null);
    try std.testing.expect(htmlCharset("charset=") == null);
}
