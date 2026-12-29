const std = @import("std");

/// Exchange Autodiscover v2 (the JSON variant modern macOS/Outlook use).
///
/// macOS issues:
///   GET /autodiscover/autodiscover.json/v1.0/{email}?Protocol=EWS
/// and expects, unauthenticated:
///   {"Protocol":"EWS","Url":"https://host/EWS/Exchange.asmx"}
///
/// This module is intentionally dependency-free (only std) so it can move into
/// a standalone `zig-ews` package unchanged.
/// Extract the `Protocol` query parameter from a request path/query.
pub fn protocolParam(path: []const u8) []const u8 {
    const q = std.mem.indexOfScalar(u8, path, '?') orelse return "EWS";
    var it = std.mem.splitScalar(u8, path[q + 1 ..], '&');
    while (it.next()) |pair| {
        if (std.mem.startsWith(u8, pair, "Protocol=")) return pair["Protocol=".len..];
    }
    return "EWS";
}

/// Build the Autodiscover v2 JSON body. `url` is the absolute endpoint URL for
/// the requested protocol (the EWS .asmx for Protocol=EWS).
pub fn buildJson(allocator: std.mem.Allocator, protocol: []const u8, url: []const u8) ![]u8 {
    return std.json.Stringify.valueAlloc(allocator, .{
        .Protocol = protocol,
        .Url = url,
    }, .{});
}

/// Map a requested Autodiscover protocol to its endpoint URL on `host`.
/// EWS -> /EWS/Exchange.asmx. ActiveSync -> /Microsoft-Server-ActiveSync.
pub fn urlForProtocol(allocator: std.mem.Allocator, host: []const u8, protocol: []const u8) ![]u8 {
    if (std.ascii.eqlIgnoreCase(protocol, "ActiveSync")) {
        return std.fmt.allocPrint(allocator, "https://{s}/Microsoft-Server-ActiveSync", .{host});
    }
    // Default to EWS (covers Protocol=EWS and unknown).
    return std.fmt.allocPrint(allocator, "https://{s}/EWS/Exchange.asmx", .{host});
}

fn xmlEscape(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    for (s) |c| {
        switch (c) {
            '&' => try buf.appendSlice(allocator, "&amp;"),
            '<' => try buf.appendSlice(allocator, "&lt;"),
            '>' => try buf.appendSlice(allocator, "&gt;"),
            '"' => try buf.appendSlice(allocator, "&quot;"),
            '\'' => try buf.appendSlice(allocator, "&apos;"),
            0...8, 11, 12, 14...31 => {},
            else => try buf.append(allocator, c),
        }
    }
    return buf.toOwnedSlice(allocator);
}

/// Build the Autodiscover **v1 XML** response in the Outlook (EXCH) schema —
/// what macOS's desktop "Microsoft Exchange" setup expects. It carries the
/// EwsUrl, which the MobileSync (ActiveSync) schema lacks. Both EXCH and EXPR
/// protocol blocks point at the same EWS endpoint.
pub fn buildOutlookExchXml(allocator: std.mem.Allocator, email: []const u8, host: []const u8) ![]u8 {
    const safe_email = try xmlEscape(allocator, email);
    defer allocator.free(safe_email);
    const safe_host = try xmlEscape(allocator, host);
    defer allocator.free(safe_host);

    return std.fmt.allocPrint(allocator,
        \\<?xml version="1.0" encoding="utf-8"?>
        \\<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
        \\  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
        \\    <User><DisplayName>{s}</DisplayName><AutoDiscoverSMTPAddress>{s}</AutoDiscoverSMTPAddress></User>
        \\    <Account>
        \\      <AccountType>email</AccountType>
        \\      <Action>settings</Action>
        \\      <Protocol>
        \\        <Type>EXCH</Type>
        \\        <Server>{s}</Server>
        \\        <EwsUrl>https://{s}/EWS/Exchange.asmx</EwsUrl>
        \\        <OOFUrl>https://{s}/EWS/Exchange.asmx</OOFUrl>
        \\      </Protocol>
        \\      <Protocol>
        \\        <Type>EXPR</Type>
        \\        <Server>{s}</Server>
        \\        <EwsUrl>https://{s}/EWS/Exchange.asmx</EwsUrl>
        \\        <OOFUrl>https://{s}/EWS/Exchange.asmx</OOFUrl>
        \\      </Protocol>
        \\    </Account>
        \\  </Response>
        \\</Autodiscover>
    , .{ safe_email, safe_email, safe_host, safe_host, safe_host, safe_host, safe_host, safe_host });
}

/// Build the Autodiscover v1 XML response in the MobileSync (ActiveSync) schema
/// — what iOS's "Microsoft Exchange" setup expects. Points at the EAS endpoint.
pub fn buildMobileSyncXml(allocator: std.mem.Allocator, email: []const u8, host: []const u8) ![]u8 {
    const safe_email = try xmlEscape(allocator, email);
    defer allocator.free(safe_email);
    const safe_host = try xmlEscape(allocator, host);
    defer allocator.free(safe_host);

    return std.fmt.allocPrint(allocator,
        \\<?xml version="1.0" encoding="utf-8"?>
        \\<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
        \\  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006">
        \\    <Culture>en:us</Culture>
        \\    <User><DisplayName>{s}</DisplayName><EMailAddress>{s}</EMailAddress></User>
        \\    <Action><Settings><Server>
        \\      <Type>MobileSync</Type>
        \\      <Url>https://{s}/Microsoft-Server-ActiveSync</Url>
        \\      <Name>https://{s}/Microsoft-Server-ActiveSync</Name>
        \\    </Server></Settings></Action>
        \\  </Response>
        \\</Autodiscover>
    , .{ safe_email, safe_email, safe_host, safe_host });
}

test "protocol param + json" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings("EWS", protocolParam("/autodiscover/autodiscover.json/v1.0/x@y.com?Protocol=EWS"));
    const url = try urlForProtocol(a, "mail.example.com", "EWS");
    try std.testing.expectEqualStrings("https://mail.example.com/EWS/Exchange.asmx", url);
    const json = try buildJson(a, "EWS", url);
    try std.testing.expectEqualStrings("{\"Protocol\":\"EWS\",\"Url\":\"https://mail.example.com/EWS/Exchange.asmx\"}", json);
}
