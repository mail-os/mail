const std = @import("std");
const time_compat = @import("../core/time_compat.zig");
const io_compat = @import("../core/io_compat.zig");
const spf = @import("spf.zig");
const dkim = @import("dkim.zig");

/// DMARC policy
pub const DMARCPolicy = enum {
    none,
    quarantine,
    reject,

    pub fn toString(self: DMARCPolicy) []const u8 {
        return switch (self) {
            .none => "none",
            .quarantine => "quarantine",
            .reject => "reject",
        };
    }

    pub fn fromString(s: []const u8) DMARCPolicy {
        return parseStrict(s) orelse .none;
    }

    pub fn parseStrict(s: []const u8) ?DMARCPolicy {
        if (std.ascii.eqlIgnoreCase(s, "none")) return .none;
        if (std.ascii.eqlIgnoreCase(s, "reject")) return .reject;
        if (std.ascii.eqlIgnoreCase(s, "quarantine")) return .quarantine;
        return null;
    }
};

/// DMARC alignment mode
pub const AlignmentMode = enum {
    relaxed,
    strict,

    pub fn fromString(s: []const u8) AlignmentMode {
        return parseStrict(s) orelse .relaxed;
    }

    pub fn parseStrict(s: []const u8) ?AlignmentMode {
        if (std.ascii.eqlIgnoreCase(s, "s")) return .strict;
        if (std.ascii.eqlIgnoreCase(s, "r")) return .relaxed;
        return null;
    }
};

/// DMARC record
pub const DMARCRecord = struct {
    version: []const u8,
    policy: DMARCPolicy,
    subdomain_policy: ?DMARCPolicy,
    percentage: u8, // 0-100
    dkim_alignment: AlignmentMode,
    spf_alignment: AlignmentMode,
    report_format: []const u8,
    report_interval: u32,
    aggregate_report_uri: ?[]const u8,
    forensic_report_uri: ?[]const u8,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *DMARCRecord) void {
        if (self.version.len > 0) self.allocator.free(self.version);
        if (self.report_format.len > 0) self.allocator.free(self.report_format);
        if (self.aggregate_report_uri) |uri| self.allocator.free(uri);
        if (self.forensic_report_uri) |uri| self.allocator.free(uri);
    }

    fn replaceSlice(allocator: std.mem.Allocator, slot: *[]const u8, value: []const u8) !void {
        const dup = try allocator.dupe(u8, value);
        if (slot.*.len > 0) allocator.free(slot.*);
        slot.* = dup;
    }

    fn replaceOptSlice(allocator: std.mem.Allocator, slot: *?[]const u8, value: []const u8) !void {
        const dup = try allocator.dupe(u8, value);
        if (slot.*) |old| allocator.free(old);
        slot.* = dup;
    }

    /// Parse DMARC record from DNS TXT
    /// Format: "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
    pub fn parse(allocator: std.mem.Allocator, record: []const u8) !DMARCRecord {
        var dmarc = DMARCRecord{
            .version = "",
            .policy = .none,
            .subdomain_policy = null,
            .percentage = 100,
            .dkim_alignment = .relaxed,
            .spf_alignment = .relaxed,
            .report_format = "",
            .report_interval = 86400, // 24 hours
            .aggregate_report_uri = null,
            .forensic_report_uri = null,
            .allocator = allocator,
        };
        errdefer dmarc.deinit();

        dmarc.report_format = try allocator.dupe(u8, "afrf");

        // Parse tag=value pairs (RFC 7489 §6.3: v=DMARC1 must be first, p= required)
        var tags = std.mem.splitScalar(u8, record, ';');
        var saw_first = false;
        var saw_policy = false;
        while (tags.next()) |tag| {
            const trimmed = std.mem.trim(u8, tag, " \t\r\n");
            if (trimmed.len == 0) continue;

            const eq_pos = std.mem.indexOf(u8, trimmed, "=") orelse return error.InvalidDMARCRecord;
            const tag_name = std.mem.trim(u8, trimmed[0..eq_pos], " \t");
            const tag_value = std.mem.trim(u8, trimmed[eq_pos + 1 ..], " \t");

            if (!saw_first) {
                saw_first = true;
                if (!std.mem.eql(u8, tag_name, "v") or !std.mem.eql(u8, tag_value, "DMARC1")) {
                    return error.InvalidDMARCRecord;
                }
                try replaceSlice(allocator, &dmarc.version, tag_value);
                continue;
            }

            if (std.mem.eql(u8, tag_name, "v")) {
                try replaceSlice(allocator, &dmarc.version, tag_value);
            } else if (std.mem.eql(u8, tag_name, "p")) {
                dmarc.policy = DMARCPolicy.parseStrict(tag_value) orelse return error.InvalidDMARCRecord;
                saw_policy = true;
            } else if (std.mem.eql(u8, tag_name, "sp")) {
                dmarc.subdomain_policy = DMARCPolicy.parseStrict(tag_value) orelse return error.InvalidDMARCRecord;
            } else if (std.mem.eql(u8, tag_name, "pct")) {
                const pct = std.fmt.parseInt(u8, tag_value, 10) catch return error.InvalidDMARCRecord;
                if (pct > 100) return error.InvalidDMARCRecord;
                dmarc.percentage = pct;
            } else if (std.mem.eql(u8, tag_name, "adkim")) {
                dmarc.dkim_alignment = AlignmentMode.parseStrict(tag_value) orelse return error.InvalidDMARCRecord;
            } else if (std.mem.eql(u8, tag_name, "aspf")) {
                dmarc.spf_alignment = AlignmentMode.parseStrict(tag_value) orelse return error.InvalidDMARCRecord;
            } else if (std.mem.eql(u8, tag_name, "rua")) {
                try replaceOptSlice(allocator, &dmarc.aggregate_report_uri, tag_value);
            } else if (std.mem.eql(u8, tag_name, "ruf")) {
                try replaceOptSlice(allocator, &dmarc.forensic_report_uri, tag_value);
            } else if (std.mem.eql(u8, tag_name, "rf")) {
                try replaceSlice(allocator, &dmarc.report_format, tag_value);
            } else if (std.mem.eql(u8, tag_name, "ri")) {
                dmarc.report_interval = std.fmt.parseInt(u32, tag_value, 10) catch 86400;
            }
        }

        // Validate required fields
        if (dmarc.version.len == 0 or !std.mem.eql(u8, dmarc.version, "DMARC1") or !saw_policy) {
            return error.InvalidDMARCRecord;
        }

        return dmarc;
    }
};

/// DMARC validation result
pub const DMARCResult = enum {
    pass,
    fail,
    none,
    temperror,
    permerror,

    pub fn toString(self: DMARCResult) []const u8 {
        return switch (self) {
            .pass => "pass",
            .fail => "fail",
            .none => "none",
            .temperror => "temperror",
            .permerror => "permerror",
        };
    }

    pub fn shouldAccept(self: DMARCResult, policy: DMARCPolicy) bool {
        return switch (self) {
            .pass, .none => true,
            .fail => policy == .none,
            .temperror, .permerror => true, // Don't reject on errors
        };
    }
};

/// DMARC validator (RFC 7489)
pub const DMARCValidator = struct {
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) DMARCValidator {
        return .{ .allocator = allocator };
    }

    /// Validate DMARC policy
    pub const DMARCEval = struct {
        result: DMARCResult,
        /// The domain owner's published policy (p=). Enforcement should only
        /// reject when this is .reject (or .quarantine) — a domain publishing
        /// p=none is explicitly asking receivers NOT to act on its behalf, so
        /// rejecting its mail on a fail would be a false positive.
        policy: DMARCPolicy = .none,
    };

    pub fn validate(
        self: *DMARCValidator,
        from_domain: []const u8,
        spf_result: spf.SPFResult,
        spf_domain: []const u8,
        dkim_result: dkim.DKIMResult,
        dkim_domain: []const u8,
    ) !DMARCResult {
        const eval = try self.validateWithPolicy(from_domain, spf_result, spf_domain, dkim_result, dkim_domain);
        return eval.result;
    }

    /// validate() plus the published policy, for policy-aware enforcement.
    pub fn validateWithPolicy(
        self: *DMARCValidator,
        from_domain: []const u8,
        spf_result: spf.SPFResult,
        spf_domain: []const u8,
        dkim_result: dkim.DKIMResult,
        dkim_domain: []const u8,
    ) !DMARCEval {
        const single = [_][]const u8{dkim_domain};
        return self.validateWithPolicyDomains(
            from_domain,
            spf_result,
            spf_domain,
            dkim_result,
            if (dkim_domain.len > 0) &single else &.{},
            &.{},
        );
    }

    /// Policy-aware DMARC validation checking alignment against EVERY passing
    /// DKIM signing domain (RFC 7489 §3.1.1 / §6.6.2). Dual-signed mail
    /// (e.g., ESP signature + aligned customer signature) passes DMARC when
    /// any verified DKIM signature aligns with Header-From.
    pub fn validateWithPolicyDomains(
        self: *DMARCValidator,
        from_domain: []const u8,
        spf_result: spf.SPFResult,
        spf_domain: []const u8,
        dkim_result: dkim.DKIMResult,
        dkim_domains: []const []const u8,
        /// Signing domains whose key lookup failed for now.
        dkim_undecided: []const []const u8,
    ) !DMARCEval {
        // Query DMARC record for the From domain; if none, fall back to the
        // organizational domain (RFC 7489 §6.6.3).
        var maybe_record = self.queryDMARCRecord(from_domain) catch |err| switch (err) {
            error.DNSTemporaryFailure => return .{ .result = .temperror },
            else => return .{ .result = .none }, // OutOfMemory and any other transient issue
        };
        var used_org_policy = false;
        if (maybe_record == null) {
            const org = self.getOrganizationalDomain(from_domain);
            if (!std.ascii.eqlIgnoreCase(org, std.mem.trimEnd(u8, from_domain, "."))) {
                maybe_record = self.queryDMARCRecord(org) catch |err| switch (err) {
                    error.DNSTemporaryFailure => return .{ .result = .temperror },
                    else => null,
                };
                used_org_policy = true;
            }
        }

        defer if (maybe_record) |*record| {
            var rec = record.*;
            rec.deinit();
        };

        if (maybe_record == null) {
            return .{ .result = .none };
        }

        const record = maybe_record.?;
        // For a subdomain falling back to the org record, explicit sp= (even
        // sp=none) governs; only when sp= is omitted does p= apply (RFC 7489 §6.3).
        const policy = if (used_org_policy)
            (record.subdomain_policy orelse record.policy)
        else
            record.policy;

        var roll: [2]u8 = undefined;
        io_compat.randomBytes(&roll);
        return self.evaluate(&record, policy, from_domain, spf_result, spf_domain, dkim_result, dkim_domains, dkim_undecided, @intCast(std.mem.readInt(u16, &roll, .little) % 100));
    }

    /// The verdict once every lookup is done. `roll` (0-99) picks which
    /// failing messages the domain's `pct=` applies to.
    fn evaluate(
        self: *DMARCValidator,
        record: *const DMARCRecord,
        policy: DMARCPolicy,
        from_domain: []const u8,
        spf_result: spf.SPFResult,
        spf_domain: []const u8,
        dkim_result: dkim.DKIMResult,
        dkim_domains: []const []const u8,
        dkim_undecided: []const []const u8,
        roll: u8,
    ) DMARCEval {
        // Check identifier alignment
        const spf_aligned = self.checkAlignment(from_domain, spf_domain, record.spf_alignment);
        var dkim_aligned = false;
        for (dkim_domains) |dom| {
            if (self.checkAlignment(from_domain, dom, record.dkim_alignment)) {
                dkim_aligned = true;
                break;
            }
        }

        // DMARC passes if either SPF or DKIM passes AND is aligned
        const spf_pass = spf_result == .pass and spf_aligned;
        const dkim_pass = dkim_result == .pass and dkim_aligned;

        if (spf_pass or dkim_pass) {
            return .{ .result = .pass, .policy = policy };
        }

        // A lookup that failed for now might have shown an aligned pass. Only
        // aligned ones count, or a forger could add one to avoid the verdict.
        var undecided = spf_result == .temperror and spf_aligned;
        for (dkim_undecided) |dom| undecided = undecided or self.checkAlignment(from_domain, dom, record.dkim_alignment);
        if (undecided) return .{ .result = .temperror, .policy = policy };

        // Outside the published share, the next milder policy applies
        // (RFC 7489 §6.6.4).
        return .{ .result = .fail, .policy = if (roll < record.percentage) policy else switch (policy) {
            .reject => .quarantine,
            .quarantine, .none => .none,
        } };
    }

    fn queryDMARCRecord(self: *DMARCValidator, domain: []const u8) !?DMARCRecord {
        // RFC 7489 §6.1: the DMARC record lives at `_dmarc.<domain>` as a TXT
        // record beginning with "v=DMARC1" followed by ";" or WSP.
        const qname = try std.fmt.allocPrint(self.allocator, "_dmarc.{s}", .{domain});
        defer self.allocator.free(qname);

        const txt = spf.dnsQueryTxt(self.allocator, qname, "v=DMARC1") catch |err| switch (err) {
            error.DNSTimeout, error.DNSTemporaryFailure => return error.DNSTemporaryFailure,
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        if (txt == null) return null;
        defer self.allocator.free(txt.?);
        const val = txt.?;
        if (val.len > "v=DMARC1".len) {
            const next = val["v=DMARC1".len];
            if (next != ';' and next != ' ' and next != '\t') return null;
        }

        // Parse; a malformed record is treated as "no record" (none).
        return DMARCRecord.parse(self.allocator, val) catch null;
    }

    fn checkAlignment(self: *DMARCValidator, from_domain: []const u8, auth_domain: []const u8, mode: AlignmentMode) bool {
        const clean_from = std.mem.trimEnd(u8, from_domain, ".");
        const clean_auth = std.mem.trimEnd(u8, auth_domain, ".");
        if (clean_from.len == 0 or clean_auth.len == 0) return false;
        // The author's own domain, even one others can register names under:
        // wordpress.com both hosts blogs and sends mail.
        if (std.ascii.eqlIgnoreCase(clean_from, clean_auth)) return true;
        switch (mode) {
            // Strict: domains must match exactly
            .strict => return false,
            .relaxed => {
                // Relaxed: organizational domains must match (using public
                // suffix boundaries so e.g. bank.co.uk and evil.co.uk never
                // collapse to co.uk).
                if (isMultiLabelPublicSuffix(clean_from) or isMultiLabelPublicSuffix(clean_auth)) return false;
                const from_org = self.getOrganizationalDomain(clean_from);
                const auth_org = self.getOrganizationalDomain(clean_auth);
                return std.ascii.eqlIgnoreCase(from_org, auth_org);
            },
        }
    }

    pub fn isMultiLabelPublicSuffix(suffix: []const u8) bool {
        const suffixes = [_][]const u8{
            // Common ccTLD second-level public suffixes
            "co.uk",        "org.uk",        "gov.uk",      "ac.uk",          "me.uk",         "net.uk",            "ltd.uk",       "plc.uk",
            "nhs.uk",       "sch.uk",        "com.au",      "net.au",         "org.au",        "edu.au",            "gov.au",       "asn.au",
            "id.au",        "co.jp",         "ne.jp",       "or.jp",          "go.jp",         "ac.jp",             "ed.jp",        "gr.jp",
            "ad.jp",        "lg.jp",         "com.br",      "net.br",         "org.br",        "gov.br",            "edu.br",       "co.nz",
            "net.nz",       "org.nz",        "govt.nz",     "ac.nz",          "co.in",         "net.in",            "org.in",       "gov.in",
            "ac.in",        "nic.in",        "co.za",       "org.za",         "gov.za",        "ac.za",             "net.za",       "co.kr",
            "or.kr",        "go.kr",         "ac.kr",       "ne.kr",          "com.cn",        "net.cn",            "org.cn",       "gov.cn",
            "edu.cn",       "com.hk",        "org.hk",      "gov.hk",         "edu.hk",        "net.hk",            "com.tw",       "org.tw",
            "gov.tw",       "edu.tw",        "net.tw",      "com.sg",         "org.sg",        "gov.sg",            "edu.sg",       "net.sg",
            "com.mx",       "org.mx",        "gob.mx",      "edu.mx",         "net.mx",        "com.ar",            "org.ar",       "gov.ar",
            "edu.ar",       "com.tr",        "org.tr",      "gov.tr",         "edu.tr",        "com.pl",            "net.pl",       "org.pl",
            "gov.pl",       "com.ua",        "org.ua",      "gov.ua",         "co.il",         "org.il",            "gov.il",       "ac.il",
            "co.id",        "or.id",         "go.id",       "ac.id",          "com.my",        "org.my",            "gov.my",       "edu.my",
            "com.ph",       "org.ph",        "gov.ph",      "com.vn",         "org.vn",        "gov.vn",            "com.co",       "org.co",
            "gov.co",       "com.pe",        "com.ve",      "com.ec",         "com.uy",        "com.pk",            "com.bd",       "com.ng",
            "co.ke",        "com.eg",        "com.sa",      "eu.org",
            // Major shared hosting / cloud public suffixes
                    "github.io",     "pages.dev",         "workers.dev",  "vercel.app",
            "netlify.app",  "herokuapp.com", "appspot.com", "cloudfront.net", "amazonaws.com", "azurewebsites.net", "web.app",      "firebaseapp.com",
            "blogspot.com", "wordpress.com", "fly.dev",     "duckdns.org",    "ddns.net",      "s3.amazonaws.com",  "onrender.com", "railway.app",
        };
        for (suffixes) |ps| {
            if (std.ascii.eqlIgnoreCase(suffix, ps)) return true;
        }
        // Country domains share a few names for their registries' second
        // level (co.th, or.ke, com.gr). Treating a private name like these as
        // a suffix only makes alignment stricter; missing a real one lets
        // every company under it pass as any other.
        const dot = std.mem.indexOfScalar(u8, suffix, '.') orelse return false;
        if (suffix.len - dot - 1 != 2) return false;
        const registries = [_][]const u8{ "co", "com", "or", "org", "go", "gov", "gob", "gouv", "gv", "ac", "edu", "net", "ne", "mil", "sch", "ltd", "plc", "nom", "web", "info" };
        for (registries) |name| {
            if (std.ascii.eqlIgnoreCase(suffix[0..dot], name)) return true;
        }
        return false;
    }

    pub fn getOrganizationalDomain(self: *DMARCValidator, domain: []const u8) []const u8 {
        _ = self;
        const clean = std.mem.trimEnd(u8, domain, ".");
        var parts = std.mem.splitBackwardsScalar(u8, clean, '.');
        const tld = parts.next() orelse return clean;
        const sld = parts.next() orelse return clean;

        const two_label_start = clean.len - tld.len - sld.len - 1;
        const two_label = clean[two_label_start..];
        if (isMultiLabelPublicSuffix(two_label)) {
            if (parts.next()) |third| {
                return clean[two_label_start - third.len - 1 ..];
            }
        }
        return two_label;
    }
};

/// DMARC aggregate report generator
pub const DMARCAggregateReport = struct {
    allocator: std.mem.Allocator,
    report_id: []const u8,
    org_name: []const u8,
    email: []const u8,
    begin_timestamp: i64,
    end_timestamp: i64,
    records: std.ArrayList(ReportRecord),

    pub const ReportRecord = struct {
        source_ip: []const u8,
        count: u32,
        disposition: DMARCPolicy,
        dkim_result: dkim.DKIMResult,
        spf_result: spf.SPFResult,
        header_from: []const u8,
    };

    pub fn init(allocator: std.mem.Allocator, org_name: []const u8, email: []const u8) !DMARCAggregateReport {
        const report_id = try std.fmt.allocPrint(allocator, "{d}", .{time_compat.timestamp()});
        errdefer allocator.free(report_id);
        const org_dup = try allocator.dupe(u8, org_name);
        errdefer allocator.free(org_dup);
        const email_dup = try allocator.dupe(u8, email);
        return .{
            .allocator = allocator,
            .report_id = report_id,
            .org_name = org_dup,
            .email = email_dup,
            .begin_timestamp = time_compat.timestamp(),
            .end_timestamp = time_compat.timestamp() + 86400,
            .records = .empty,
        };
    }

    pub fn deinit(self: *DMARCAggregateReport) void {
        self.allocator.free(self.report_id);
        self.allocator.free(self.org_name);
        self.allocator.free(self.email);
        self.records.deinit(self.allocator);
    }

    pub fn toXML(self: *DMARCAggregateReport) ![]const u8 {
        var xml: std.ArrayList(u8) = .empty;
        defer xml.deinit(self.allocator);

        try xml.print(
            self.allocator,
            \\<?xml version="1.0"?>
            \\<feedback>
            \\  <report_metadata>
            \\    <org_name>{s}</org_name>
            \\    <email>{s}</email>
            \\    <report_id>{s}</report_id>
            \\    <date_range>
            \\      <begin>{d}</begin>
            \\      <end>{d}</end>
            \\    </date_range>
            \\  </report_metadata>
            \\  <policy_published>
            \\    <domain>example.com</domain>
            \\    <p>reject</p>
            \\  </policy_published>
            \\</feedback>
            \\
        ,
            .{ self.org_name, self.email, self.report_id, self.begin_timestamp, self.end_timestamp },
        );

        return try xml.toOwnedSlice(self.allocator);
    }
};

test "DMARC record parsing" {
    const testing = std.testing;

    const record = "v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100";
    var dmarc = try DMARCRecord.parse(testing.allocator, record);
    defer dmarc.deinit();

    try testing.expectEqualStrings("DMARC1", dmarc.version);
    try testing.expect(dmarc.policy == .reject);
    try testing.expectEqual(@as(u8, 100), dmarc.percentage);
}

test "a lookup that failed for now is not a DMARC failure" {
    const t = std.testing;
    var validator = DMARCValidator.init(t.allocator);
    var record = try DMARCRecord.parse(t.allocator, "v=DMARC1; p=reject; pct=25");
    defer record.deinit();
    const none: []const []const u8 = &.{};
    const own: []const []const u8 = &.{"mail.shop.test"};
    const other: []const []const u8 = &.{"evil.test"};
    const Case = struct { spf.SPFResult, []const u8, []const []const u8, DMARCResult };
    for ([_]Case{
        .{ .temperror, "shop.test", none, .temperror },
        .{ .fail, "shop.test", own, .temperror },
        // Someone else's failing lookup says nothing about this author.
        .{ .temperror, "evil.test", other, .fail },
        .{ .pass, "shop.test", other, .pass },
    }) |case| {
        const got = validator.evaluate(&record, .reject, "shop.test", case[0], case[1], .temperror, none, case[2], 0);
        try t.expectEqual(case[3], got.result);
    }
    try t.expectEqual(DMARCPolicy.reject, validator.evaluate(&record, .reject, "shop.test", .fail, "", .fail, none, none, 24).policy);
    try t.expectEqual(DMARCPolicy.quarantine, validator.evaluate(&record, .reject, "shop.test", .fail, "", .fail, none, none, 25).policy);
}

test "DMARC alignment checking" {
    const testing = std.testing;
    var validator = DMARCValidator.init(testing.allocator);

    // Strict alignment
    try testing.expect(validator.checkAlignment("example.com", "example.com", .strict));
    try testing.expect(!validator.checkAlignment("mail.example.com", "example.com", .strict));

    // Relaxed alignment
    try testing.expect(validator.checkAlignment("mail.example.com", "example.com", .relaxed));
    try testing.expect(validator.checkAlignment("example.com", "mail.example.com", .relaxed));
    // Trailing dot FQDN must not collapse to TLD
    try testing.expectEqualStrings("example.com", validator.getOrganizationalDomain("mail.example.com."));
    try testing.expect(!validator.checkAlignment("a.example.com.", "b.other.com.", .relaxed));
}

test "DMARC record distinguishes omitted sp= from explicit sp=none and handles duplicates" {
    const testing = std.testing;

    var omitted = try DMARCRecord.parse(testing.allocator, "v=DMARC1; p=reject; rua=mailto:a@ex.com; rua=mailto:b@ex.com");
    defer omitted.deinit();
    try testing.expectEqual(@as(?DMARCPolicy, null), omitted.subdomain_policy);
    try testing.expectEqualStrings("mailto:b@ex.com", omitted.aggregate_report_uri.?);

    var explicit_none = try DMARCRecord.parse(testing.allocator, "v=DMARC1; p=reject; sp=none; rf=afrf; rf=iodef");
    defer explicit_none.deinit();
    try testing.expectEqual(@as(?DMARCPolicy, .none), explicit_none.subdomain_policy);
    try testing.expectEqualStrings("iodef", explicit_none.report_format);
}

test "DMARC relaxed alignment respects multi-label public suffixes and rejects invalid records" {
    const testing = std.testing;
    var validator = DMARCValidator.init(testing.allocator);

    // Multi-label public suffix must NOT collapse bank.co.uk and evil.co.uk to co.uk.
    try testing.expectEqualStrings("bank.co.uk", validator.getOrganizationalDomain("mail.bank.co.uk"));
    try testing.expectEqualStrings("bank.co.uk", validator.getOrganizationalDomain("bank.co.uk"));
    try testing.expect(!validator.checkAlignment("bank.co.uk", "evil.co.uk", .relaxed));
    try testing.expect(validator.checkAlignment("bank.co.uk", "mail.bank.co.uk", .relaxed));
    // A registry the list does not name, and a host that also sends mail.
    try testing.expect(!validator.checkAlignment("bank.co.th", "evil.co.th", .relaxed));
    try testing.expect(!validator.checkAlignment("kra.go.ke", "evil.go.ke", .relaxed));
    try testing.expect(validator.checkAlignment("mail.bank.co.th", "bank.co.th", .relaxed));
    try testing.expect(validator.checkAlignment("wordpress.com", "wordpress.com", .relaxed));
    try testing.expect(!validator.checkAlignment("one.wordpress.com", "two.wordpress.com", .relaxed));
    try testing.expect(validator.checkAlignment("news.shop.de", "shop.de", .relaxed));

    // Missing p=, invalid policy, pct > 100, and non-leading v= must be rejected.
    try testing.expectError(error.InvalidDMARCRecord, DMARCRecord.parse(testing.allocator, "v=DMARC1; rua=mailto:a@ex.com"));
    try testing.expectError(error.InvalidDMARCRecord, DMARCRecord.parse(testing.allocator, "v=DMARC1; p=bogus"));
    try testing.expectError(error.InvalidDMARCRecord, DMARCRecord.parse(testing.allocator, "v=DMARC1; p=reject; pct=150"));
    try testing.expectError(error.InvalidDMARCRecord, DMARCRecord.parse(testing.allocator, "p=reject; v=DMARC1"));
}
