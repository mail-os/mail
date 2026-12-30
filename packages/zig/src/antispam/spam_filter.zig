//! Lightweight, allocation-free spam scorer.
//!
//! This module is intentionally PURE: every network lookup (DNSBL, reverse
//! DNS) is performed by the SMTP receiver and the results are passed in as
//! `Signals`. That keeps the scoring logic deterministic and unit-testable
//! (`zig build test`) without any DNS dependency.
//!
//! The scorer combines three families of evidence into a single SpamAssassin-
//! style score:
//!   1. Authentication results  — SPF / DKIM / DMARC verdicts.
//!   2. Connection reputation   — DNSBL listings, missing/forged rDNS, HELO.
//!   3. Message structure        — missing headers, shouty/obfuscated subjects,
//!                                 spam phrases, link farms, hidden HTML text,
//!                                 dangerous attachments.
//!
//! The caller turns the resulting score into a disposition:
//!   score >= reject_threshold -> reject at SMTP time (5xx)
//!   score >= junk_threshold   -> deliver into the Junk mailbox
//!   otherwise                  -> deliver to the inbox
//!
//! Authenticated submissions (our own users) are NEVER scored — the receiver
//! only calls this for unauthenticated inbound mail.

const std = @import("std");
const html_text = @import("html_text.zig");
const stripHtmlText = html_text.extract;
const ascii_compat = @import("ascii-compat");
const mime = @import("zig-mime");

/// Generic authentication verdict. Map the protocol-specific SPF/DKIM/DMARC
/// result enums onto this before calling `evaluate`.
pub const Verdict = enum { pass, fail, softfail, neutral, none, temperror, permerror };

pub const DmarcPolicy = enum { none, quarantine, reject };

/// Evidence gathered by the SMTP receiver. Defaults are the "clean" values so a
/// caller only needs to set the signals it actually computed.
pub const Signals = struct {
    spf: Verdict = .none,
    dkim: Verdict = .none,
    dmarc: Verdict = .none,
    /// Published DMARC policy (`p=` / `sp=`) when evaluated.
    dmarc_policy: DmarcPolicy = .none,
    /// Envelope MAIL FROM domain, if present.
    mail_from_domain: ?[]const u8 = null,
    /// Primary local recipient domain (e.g. `stacksjs.com`), used to detect
    /// "your domain <recipient_domain> expires in 2 days" registrar scams.
    recipient_domain: ?[]const u8 = null,
    /// Number of `From:` headers seen in the message (0 = count internally).
    from_header_count: u8 = 0,
    /// Number of DNS blocklists that listed the connecting IP (0 = clean).
    dnsbl_hits: u8 = 0,
    /// Connecting IP has no PTR (reverse DNS) record at all.
    no_ptr: bool = false,
    /// PTR exists but does not forward-confirm (FCrDNS mismatch).
    ptr_not_confirmed: bool = false,
    /// HELO/EHLO argument was an IP literal or otherwise not a FQDN.
    helo_not_fqdn: bool = false,
    /// HELO/EHLO claimed to be *our own* hostname — a classic forgery.
    helo_forges_us: bool = false,
};

pub const Disposition = enum { accept, junk, reject };

pub const Thresholds = struct {
    junk: f32 = 5.0,
    reject: f32 = 12.0,
};

/// Result of scoring. `tests()` returns a comma-separated list of the rule
/// names that fired, suitable for an `X-Spam-Status` header and logging.
pub const Report = struct {
    score: f32 = 0,
    disposition: Disposition = .accept,
    tests_buf: [512]u8 = undefined,
    tests_len: usize = 0,

    pub fn tests(self: *const Report) []const u8 {
        return self.tests_buf[0..self.tests_len];
    }
};

/// Accumulates the firing rule names into a fixed buffer (no allocation).
const TestList = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    fn add(self: *TestList, name: []const u8) void {
        // +1 for the trailing comma separator.
        if (self.len + name.len + 1 > self.buf.len) return;
        @memcpy(self.buf[self.len..][0..name.len], name);
        self.len += name.len;
        self.buf[self.len] = ',';
        self.len += 1;
    }

    fn finalize(self: *TestList) []const u8 {
        if (self.len > 0 and self.buf[self.len - 1] == ',') self.len -= 1;
        return self.buf[0..self.len];
    }
};

/// High-confidence spam phrases. Weights are deliberately LOW (and capped)
/// because keyword matching is the most false-positive-prone signal — the
/// robust signals (DNSBL, SPF/DKIM/DMARC, rDNS, header sanity) carry the
/// decision. Matched case-insensitively against subject + start of body.
const spam_phrases = [_][]const u8{
    "viagra",            "cialis",          "sildenafil",      "pharmacy",
    "online casino",     "casino",          "forex",           "bitcoin",
    "crypto investment", "you have won",    "you've won",      "congratulations you",
    "claim your prize",  "lottery",         "unclaimed funds", "inheritance",
    "wire transfer",     "western union",   "hot singles",     "weight loss",
    "work from home",    "make money fast", "earn extra cash", "million dollars",
    "risk free",         "100% free",       "act now",         "limited time offer",
    "this is not spam",  "cheap meds",      "loan approved",   "refinance",
};

/// URL shorteners frequently used to hide payload links.
const url_shorteners = [_][]const u8{
    "bit.ly/",      "tinyurl.com/", "t.co/",       "goo.gl/",    "ow.ly/",
    "is.gd/",       "buff.ly/",     "rebrand.ly/", "cutt.ly/",   "rb.gy/",
    "shorturl.at/", "t.ly/",        "tiny.cc/",    "linktr.ee/", "s.id/",
};

/// Attachment name suffixes that are almost always malicious in email.
const dangerous_exts = [_][]const u8{
    ".exe", ".scr", ".pif", ".bat", ".cmd", ".com", ".vbs",
    ".js",  ".jar", ".cpl", ".lnk", ".iso", ".hta", ".msi",
    ".reg", ".ps1", ".wsf", ".chm", ".img",
};

fn hasDangerousSuffix(value: []const u8) bool {
    for (dangerous_exts) |ext| {
        if (value.len >= ext.len and
            std.ascii.eqlIgnoreCase(value[value.len - ext.len ..], ext)) return true;

        // RFC 2231 filenames commonly percent-encode the dot, e.g.
        // filename*=UTF-8''invoice%2Eexe.
        if (value.len >= ext.len + 2 and value[value.len - ext.len - 2] == '%') {
            const hi = hexVal(value[value.len - ext.len - 1]) orelse continue;
            const lo = hexVal(value[value.len - ext.len]) orelse continue;
            if ((hi << 4) | lo == '.' and
                std.ascii.eqlIgnoreCase(value[value.len - ext.len + 1 ..], ext[1..])) return true;
        }
    }
    return false;
}

/// True if a MIME `name=` / `filename=` parameter declares a file whose
/// extension is in `dangerous_exts`. Only the parameter *value* is examined,
/// so link URLs in the body (e.g. `href="https://example.com"`) cannot
/// false-match a bare extension like ".com". Matching `name=` also covers
/// `filename=` since that string ends in `name=`.
fn hasDangerousAttachment(scan: []const u8) bool {
    const markers = [_][]const u8{ "name=", "name*=" };
    for (markers) |marker| {
        var pos: usize = 0;
        while (ascii_compat.indexOfIgnoreCasePos(scan, pos, marker)) |at| {
            var v = at + marker.len;
            pos = v;
            var quote: u8 = 0;
            if (v < scan.len and (scan[v] == '"' or scan[v] == '\'')) {
                quote = scan[v];
                v += 1;
            }
            var end = v;
            while (end < scan.len) : (end += 1) {
                const c = scan[end];
                if (quote != 0) {
                    if (c == quote or c == '\r' or c == '\n') break;
                } else {
                    if (c == '"' or c == ';' or c == '\r' or c == '\n' or c == ' ') break;
                }
            }
            if (hasDangerousSuffix(std.mem.trimEnd(u8, scan[v..end], " \t"))) return true;
        }
    }
    return false;
}

/// Unsolicited SEO / web-design outreach — by volume the dominant spam class
/// hitting a published contact address. These are solicitation-specific
/// bigrams (deliberately NOT bare "web"/"seo") so a passing mention in real
/// mail doesn't score; a genuine pitch stacks several. Individually low-weight
/// and capped, like `spam_phrases`.
const seo_phrases = [_][]const u8{
    "search engine optimization",  "seo service",            "seo services",                 "seo package",
    "seo expert",                  "seo company",            "seo agency",                   "1st page of google",
    "first page of google",        "top of google",          "page of google",               "google ranking",
    "search ranking",              "increase your ranking",  "improve your ranking",         "rank higher",
    "higher ranking",              "website traffic",        "organic traffic",              "increase traffic",
    "website visibility",          "visibility on google",   "optimized for search engines", "improving rankings",
    "website ranking",             "errors at your website", "website errors",               "fix errors",
    "screenshots of these errors", "website design",         "web design service",           "website development",
    "web development",             "web developer",          "website redesign",             "redesign of your",
    "redesign your website",       "revamp your website",    "existing website",             "build your website",
    "backlink",                    "link building",          "guest post",                   "domain authority",
    "digital marketing",           "lead generation",        "se0",
    // App-development pitches, the sibling of the SEO pitch ("interested in
    // building a mobile app?"). Same bigram discipline: no bare "app".
                             "mobile app",
    "app development",             "app developer",          "application development",      "build an app",
    "building an app",             "develop an app",         "ios and android",              "android and ios",
    "app idea",
};

/// Cold-outreach scaffolding: the opener/closer boilerplate every unsolicited
/// pitch is built from, independent of what is being sold. Each phrase is weak
/// alone (a real correspondent can say "are you interested") so the weight is
/// low and capped — but a pitch stacks four or more, and combined with
/// FREEMAIL_OUTREACH and a solicitation topic it clears the Junk line.
const outreach_phrases = [_][]const u8{
    "just checking",       "are you interested",   "i can send you",                "estimated cost",
    "share the details",   "business development", "looking forward to your reply", "get back to me",
    "quick call",          "schedule a call",      "free consultation",             "no obligation",
    "our services",        "we provide",           "we offer",                      "we specialize",
    "our company",         "dear sir",             "dear madam",                    "greetings of the day",
    "dedicated developer", "hire a developer",     "our portfolio",                 "our team of",
    "years of experience", "cost-effective",       "affordable price",              "best price",
    "special offer",       "reach out to me",
};

/// Contact-harvesting closers: an unsolicited pitch angling to move the
/// conversation to phone/WhatsApp or asking for a "cost/price list". Strong,
/// low-false-positive marker of cold outreach.
const harvest_phrases = [_][]const u8{
    "whatsapp",            "your mobile number", "share your contact",  "share your number",
    "send me your number", "send your contact",  "your contact number", "cost list",
    "price list",          "your whatsapp",
};

/// Free / consumer mail providers. A cold B2B SEO pitch almost always ships
/// from one of these; only ever used as a MULTIPLIER on solicitation content,
/// never on its own (plenty of real people mail from gmail).
const free_providers = [_][]const u8{
    "gmail.com", "googlemail.com", "hotmail.com", "outlook.com", "live.com",
    "yahoo.com", "ymail.com",      "aol.com",     "msn.com",     "gmx.com",
};

/// A brand that phishing impersonates, plus every domain that legitimately
/// speaks for it. `check_links` marks tokens distinctive enough to be searched
/// for as a *substring* of a link hostname (see `hasBrandLinkMismatch`);
/// short or compound-prone names ("apple" in `pineapple.com`, "ups" in
/// `groups.google.com`, "amazon" in `amazonia.example`) stay out of that scan
/// and are only ever word-matched.
const Brand = struct {
    name: []const u8,
    domains: []const []const u8,
    check_links: bool = true,
};

/// Brands commonly impersonated in the From display-name or Subject. Consumer
/// services, plus the registrar / hosting / DNS brands that "your domain has
/// expired" phishing wears — those lures address the one recipient class that
/// definitely owns a domain, so they are over-represented on a technical inbox.
const impersonated_brands = [_]Brand{
    .{ .name = "netflix", .domains = &.{"netflix.com"} },
    .{ .name = "paypal", .domains = &.{"paypal.com"} },
    .{ .name = "amazon", .domains = &.{ "amazon.com", "amazonses.com", "amazonaws.com" }, .check_links = false },
    .{ .name = "apple", .domains = &.{ "apple.com", "icloud.com" }, .check_links = false },
    .{ .name = "microsoft", .domains = &.{ "microsoft.com", "microsoftonline.com", "office.com" } },
    .{ .name = "google", .domains = &.{ "google.com", "googlemail.com", "accounts.google.com" }, .check_links = false },
    .{ .name = "stripe", .domains = &.{"stripe.com"} },
    .{ .name = "github", .domains = &.{"github.com"} },
    .{ .name = "coinbase", .domains = &.{"coinbase.com"} },
    .{ .name = "binance", .domains = &.{"binance.com"} },
    .{ .name = "metamask", .domains = &.{"metamask.io"} },
    .{ .name = "fedex", .domains = &.{"fedex.com"} },
    .{ .name = "norton", .domains = &.{"norton.com"} },
    .{ .name = "mcafee", .domains = &.{"mcafee.com"} },
    .{ .name = "docusign", .domains = &.{ "docusign.com", "docusign.net" } },
    .{ .name = "dropbox", .domains = &.{"dropbox.com"} },
    .{ .name = "wetransfer", .domains = &.{"wetransfer.com"} },
    .{ .name = "linkedin", .domains = &.{ "linkedin.com", "licdn.com" } },
    .{ .name = "instagram", .domains = &.{"instagram.com"} },
    .{ .name = "quickbooks", .domains = &.{ "quickbooks.com", "intuit.com" } },
    .{ .name = "shopify", .domains = &.{"shopify.com"} },
    .{ .name = "adobe", .domains = &.{"adobe.com"} },
    .{ .name = "fastmail", .domains = &.{"fastmail.com"} },
    .{ .name = "protonmail", .domains = &.{ "proton.me", "protonmail.com" } },
    // Registrars / hosts / DNS — the "domain expired" lure family.
    .{ .name = "porkbun", .domains = &.{"porkbun.com"} },
    .{ .name = "namecheap", .domains = &.{"namecheap.com"} },
    .{ .name = "godaddy", .domains = &.{"godaddy.com"} },
    .{ .name = "cloudflare", .domains = &.{ "cloudflare.com", "notify.cloudflare.com" } },
    .{ .name = "hostgator", .domains = &.{"hostgator.com"} },
    .{ .name = "bluehost", .domains = &.{"bluehost.com"} },
    .{ .name = "dynadot", .domains = &.{"dynadot.com"} },
    .{ .name = "gandi", .domains = &.{ "gandi.net", "gandi.link" }, .check_links = false },
    .{ .name = "squarespace", .domains = &.{"squarespace.com"} },
    .{ .name = "hover", .domains = &.{"hover.com"}, .check_links = false },
    .{ .name = "hetzner", .domains = &.{ "hetzner.com", "hetzner.de" } },
    .{ .name = "digitalocean", .domains = &.{"digitalocean.com"} },
    .{ .name = "vercel", .domains = &.{"vercel.com"} },
    .{ .name = "hostinger", .domains = &.{"hostinger.com"} },
    .{ .name = "ionos", .domains = &.{ "ionos.com", "ionos.de" }, .check_links = false },
    .{ .name = "dreamhost", .domains = &.{"dreamhost.com"} },
    .{ .name = "siteground", .domains = &.{"siteground.com"} },
    .{ .name = "icann", .domains = &.{"icann.org"} },
};

/// Authenticated domain registrars and DNS/hosting providers that legitimately
/// send domain renewal, expiration, and DNS notices.
const known_registrars = [_][]const u8{
    "porkbun.com",   "cloudflare.com",   "namecheap.com",         "godaddy.com",
    "gandi.net",     "gandi.link",       "dynadot.com",           "squarespace.com",
    "hover.com",     "amazon.com",       "amazonaws.com",         "amazonses.com",
    "google.com",    "vercel.com",       "hetzner.com",           "hetzner.de",
    "ovh.com",       "ovhcloud.com",     "ionos.com",             "ionos.de",
    "hostinger.com", "dreamhost.com",    "siteground.com",        "bluehost.com",
    "hostgator.com", "digitalocean.com", "registrar-servers.com", "markmonitor.com",
    "cscglobal.com", "enom.com",         "tucows.com",            "networksolutions.com",
    "register.com",  "name.com",         "namesilo.com",          "sav.com",
    "spaceship.com", "icann.org",        "dnsimple.com",          "linode.com",
    "akamai.com",    "netlify.com",      "fastly.com",            "shopify.com",
    "wix.com",       "webflow.com",      "fly.io",                "render.com",
};

/// Expiry / suspension / billing-failure lures: the message claims a domain,
/// service, or payment method is about to fail or stop working.
const expiry_phrases = [_][]const u8{
    "has expired",               "have expired",                          "is expiring",
    "will expire",               "expires on",                            "expired on",
    "expires in",                "expiration date",                       "expiry date",
    "about to expire",           "due for renewal",                       "domain renewal",
    "renewal notice",            "domain expiration",                     "expiring soon",
    "registration expires",      "has been suspended",                    "will be suspended",
    "domain service suspension", "will be deactivated",                   "will be terminated",
    "will be deleted",           "has been locked",                       "no longer active",
    "scheduled for removal",     "payment method could not be processed", "payment method issue",
    "unable to be processed",    "most recent billing attempt",           "remains unpaid",
    "is now overdue",            "payment needed to restore",             "card on file has reached its expiration",
};

/// The call to action every expiry / billing phishing lure carries.
const restore_cta_phrases = [_][]const u8{
    "renew",                      "reactivate",                     "restore your",
    "back online",                "update your billing",            "update your payment",
    "update billing",             "update payment",                 "payment method update",
    "verify your account",        "confirm your account",           "avoid suspension",
    "avoid interruption",         "avoid deactivation",             "reclaim",
    "settle payment",             "settle the outstanding balance", "reinstatement",
    "keep your domains active",   "keep your domain",               "keep your website and email",
    "keep your services running",
};

/// Explicit domain-lifecycle markers used for `DOMAIN_RENEWAL_PHISH` when an
/// unauthenticated or unrelated third-party domain claims the recipient's
/// domain is expiring or suspended.
const domain_lure_phrases = [_][]const u8{
    "domain renewal",           "renewal notice",            "your domain has expired",
    "your domain is expiring",  "your domain expires",       "renew domain",
    "renew your domain",        "domain service suspension", "restore your domain",
    "keep your domains active", "domain expiration",         "domain name:",
    "domain registration",
};

/// Abused open redirectors commonly wrapped around phishing URLs to pass link
/// filters. Only flagged when `from_domain` does not belong to the provider
/// AND the message carries a phishing/billing/domain lure.
const abused_redirectors = [_]struct { needle: []const u8, provider_domains: []const []const u8 }{
    .{ .needle = "notifications.googleapis.com/email/redirect", .provider_domains = &.{ "google.com", "googlemail.com" } },
    .{ .needle = "google.com/url?", .provider_domains = &.{ "google.com", "googlemail.com" } },
    .{ .needle = "l.facebook.com/l.php", .provider_domains = &.{ "facebook.com", "facebookmail.com", "meta.com" } },
    .{ .needle = "comms-sl-events.squarespace.com/", .provider_domains = &.{"squarespace.com"} },
};

/// A From display-name is an identity, not a claim. Real senders put their
/// name or brand there and the alarm in the Subject; phishing puts the alarm
/// in the display-name itself ("Your domain has expired" <info@unrelated.cz>)
/// because that is the line every mail client renders largest.
const display_lure_phrases = [_][]const u8{
    "expired",        "expiring",         "suspended",      "suspension",
    "deactivated",    "action required",  "payment failed", "payment declined",
    "security alert", "unusual activity", "account locked", "final notice",
    "past due",       "overdue",          "verify your",    "confirm your",
};

/// Reserved / non-routable TLDs (RFC 2606, RFC 6762, RFC 8375). Mail arriving
/// from the internet can never legitimately carry a From address in one of
/// these — the domain is unresolvable outside a private network, so the
/// address is unreplyable by construction. `.example` is deliberately absent:
/// it is the documentation TLD used by this project's own test fixtures.
const bogus_tlds = [_][]const u8{
    ".local",     ".localdomain", ".localhost", ".lan",  ".home",
    ".home.arpa", ".internal",    ".intranet",  ".corp", ".private",
    ".invalid",   ".test",
};

/// Parcel-fee phishing impersonates a carrier while sending from an unrelated,
/// but often perfectly SPF/DKIM/DMARC-authenticated, compromised domain.  It is
/// important that these are conjunctions: ordinary shipment notices mention a
/// carrier, and ordinary invoices mention payment, but the scam stacks several
/// urgent fee/payment prompts while claiming a carrier identity.
const carriers = [_]struct { brand: []const u8, domain: []const u8 }{
    .{ .brand = "dhl", .domain = "dhl.com" },
    .{ .brand = "fedex", .domain = "fedex.com" },
    .{ .brand = "ups", .domain = "ups.com" },
    .{ .brand = "usps", .domain = "usps.com" },
};
const parcel_phrases = [_][]const u8{
    "shipment held", "shipment release", "customs documentation",
    "customs fee",   "final delivery",   "local facility",
};
const payment_phrases = [_][]const u8{
    "fee required",         "fee must be paid", "amount due",
    "awaiting payment",     "make payment",     "payment information",
    "complete the process", "release fee",
};

fn hexVal(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

/// Decode quoted-printable into `out`. `=XX` becomes the byte, `=\n`/`=\r\n`
/// soft line breaks vanish (rejoining phrases QP split across lines), and
/// anything unrecognized passes through verbatim — so non-QP text is
/// unchanged and it is safe to run unconditionally on the scan window.
fn decodeQuotedPrintable(in: []const u8, out: []u8) []const u8 {
    var i: usize = 0;
    var o: usize = 0;
    while (i < in.len and o < out.len) {
        const c = in[i];
        if (c == '=' and i + 1 < in.len) {
            if (in[i + 1] == '\n') {
                i += 2;
                continue;
            }
            if (in[i + 1] == '\r' and i + 2 < in.len and in[i + 2] == '\n') {
                i += 3;
                continue;
            }
            if (i + 2 < in.len) {
                if (hexVal(in[i + 1])) |hi| {
                    if (hexVal(in[i + 2])) |lo| {
                        out[o] = (hi << 4) | lo;
                        o += 1;
                        i += 3;
                        continue;
                    }
                }
            }
        }
        out[o] = c;
        o += 1;
        i += 1;
    }
    return out[0..o];
}

const decoded_mime_limit = 24576;
const body_scan_limit = 65536;

const HtmlForensics = struct {
    brand_link_mismatch: bool = false,
    compromised_cms_url: bool = false,
    visible_url_mismatch: bool = false,
    ip_literal_url: bool = false,
    punycode_url: bool = false,
    url_shortener: bool = false,
    data_uri_logo: bool = false,
    hidden_hits: usize = 0,
    /// Index into `abused_redirectors` if an open redirector link was found.
    redirector_idx: ?usize = null,
    /// Index into `impersonated_brands` if an HTML `<title>` / copyright /
    /// `mailto:support@<brand>` identity claim was found in the body.
    body_brand_idx: ?usize = null,
    /// First non-empty `mailto:support@<domain>` (or billing/help/security)
    /// domain found in the body, for mismatch checks against `from_domain`.
    support_domain_buf: [128]u8 = undefined,
    support_domain_len: usize = 0,

    fn supportDomain(self: *const HtmlForensics) ?[]const u8 {
        return if (self.support_domain_len > 0) self.support_domain_buf[0..self.support_domain_len] else null;
    }

    fn mergeFromHtml(self: *HtmlForensics, raw_html: []const u8) void {
        if (!self.brand_link_mismatch and hasBrandLinkMismatch(raw_html)) self.brand_link_mismatch = true;
        if (!self.compromised_cms_url and hasCompromisedCmsUrl(raw_html)) self.compromised_cms_url = true;
        if (!self.visible_url_mismatch and hasVisibleUrlMismatch(raw_html)) self.visible_url_mismatch = true;
        if (!self.ip_literal_url and hasIpLiteralUrl(raw_html)) self.ip_literal_url = true;
        if (!self.punycode_url and hasPunycodeUrl(raw_html)) self.punycode_url = true;
        if (!self.url_shortener and hasUrlShortener(raw_html)) self.url_shortener = true;
        if (!self.data_uri_logo and hasDataUriImage(raw_html)) self.data_uri_logo = true;
        self.hidden_hits += countHiddenHtmlMarkers(raw_html);
        if (self.redirector_idx == null) self.redirector_idx = findAbusedRedirector(raw_html);
        if (self.body_brand_idx == null) self.body_brand_idx = findBodyIdentityBrand(raw_html);
        if (self.support_domain_len == 0) {
            if (findSupportMailtoDomain(raw_html)) |dom| {
                const n = @min(dom.len, self.support_domain_buf.len);
                @memcpy(self.support_domain_buf[0..n], dom[0..n]);
                self.support_domain_len = n;
            }
        }
    }
};

const MimeScan = struct {
    base64_text: []const u8,
    qp_len: usize,
    base64_urls: usize,
    brand_link_mismatch: bool,
    dangerous_attachment: bool,
    forensics: HtmlForensics = .{},
};

/// Scan decoded text leaves within the same body window as the raw rules.
/// Each part is normalized on its own so HTML in one part cannot affect
/// phrase matching in a later sibling, and large inline `data:image` base64
/// logos are stripped before visible-text budgeting so they cannot blind
/// subsequent body text or links.
fn scanMimeText(headers: []const u8, body: []const u8, base64_text: []u8, qp_text: []u8) MimeScan {
    const TextView = struct {
        text: []u8,
        len: usize = 0,
        needs_separator: bool = false,

        fn append(self: *@This(), decoded: []const u8) void {
            if (self.len >= self.text.len) return;
            if (self.needs_separator and self.len < self.text.len) {
                self.text[self.len] = 0;
                self.len += 1;
            }
            self.len += stripHtmlText(decoded, self.text[self.len..]).len;
            self.needs_separator = self.len > 0;
        }
    };
    const Collector = struct {
        base64: TextView,
        qp: TextView,
        part: [body_scan_limit]u8 = undefined,
        part_len: usize = 0,
        base64_urls: usize = 0,
        dangerous_attachment: bool = false,
        forensics: HtmlForensics = .{},

        pub fn onEvent(self: *@This(), event: mime.Event) mime.Sink.Error!void {
            switch (event) {
                .part_begin => |part| {
                    if (part.filename) |f| {
                        if (hasDangerousSuffix(std.mem.trim(u8, f, " \t"))) self.dangerous_attachment = true;
                    }
                    if (part.name) |n| {
                        if (hasDangerousSuffix(std.mem.trim(u8, n, " \t"))) self.dangerous_attachment = true;
                    }
                    if (part.filename_alt) |f| {
                        if (hasDangerousSuffix(std.mem.trim(u8, f, " \t"))) self.dangerous_attachment = true;
                    }
                },
                .body => |chunk| {
                    if (chunk.raw or chunk.region != .content or chunk.part.encoding.isIdentity() or
                        !std.ascii.eqlIgnoreCase(chunk.part.content_type.media_type, "text")) return;
                    const avail = self.part.len - self.part_len;
                    if (avail == 0) return;
                    const n = @min(avail, chunk.bytes.len);
                    @memcpy(self.part[self.part_len..][0..n], chunk.bytes[0..n]);
                    self.part_len += n;
                },
                .part_end => |end| {
                    if (self.part_len == 0) return;
                    const decoded = self.part[0..self.part_len];
                    // The raw scan already applies QP decoding, so only
                    // base64 URLs are additional for the link-count rule.
                    if (end.part.encoding == .base64) self.base64_urls += countUrls(decoded);
                    self.forensics.mergeFromHtml(decoded);
                    const view = if (end.part.encoding == .base64) &self.base64 else &self.qp;
                    view.append(decoded);
                    self.part_len = 0;
                },
                else => {},
            }
        }
    };

    var collector: Collector = .{
        .base64 = .{ .text = base64_text },
        .qp = .{ .text = qp_text, .needs_separator = true },
    };
    // The root header allowance plus the entire body window, with room
    // for the walker's decoded header parameters.
    var scratch: [160 * 1024]u8 = undefined;
    var walker = mime.Walker.init(&scratch, mime.Sink.init(&collector), .{});
    walker.feed(headers) catch unreachable;
    walker.feed(if (headers.len == 0 or headers[headers.len - 1] == '\n') "\n" else "\n\n") catch unreachable;
    walker.feed(body) catch unreachable;
    walker.finish() catch unreachable;
    return .{
        .base64_text = base64_text[0..collector.base64.len],
        .qp_len = collector.qp.len,
        .base64_urls = collector.base64_urls,
        .brand_link_mismatch = collector.forensics.brand_link_mismatch,
        .dangerous_attachment = collector.dangerous_attachment,
        .forensics = collector.forensics,
    };
}

fn countUrls(text: []const u8) usize {
    return countOccurrencesIgnoreCase(text, "http://") + countOccurrencesIgnoreCase(text, "https://");
}

/// Decode RFC 2047 encoded-words ("=?utf-8?B?...?=" / "=?utf-8?Q?...?=") so
/// subject and display-name heuristics see the text the recipient sees.
/// Per RFC 2047 §6.2, linear whitespace between adjacent encoded-words is
/// discarded so `=?UTF-8?B?UG9yaw==?= =?UTF-8?B?YnVu?=` decodes to `"Porkbun"`.
fn decodeEncodedWords(s: []const u8, out: []u8) []const u8 {
    if (std.mem.indexOf(u8, s, "=?") == null) return s;
    var i: usize = 0;
    var o: usize = 0;
    while (i < s.len and o < out.len) {
        if (s[i] == '=' and i + 1 < s.len and s[i + 1] == '?') decoded: {
            const q1 = std.mem.indexOfScalarPos(u8, s, i + 2, '?') orelse break :decoded;
            if (q1 + 2 >= s.len or s[q1 + 2] != '?') break :decoded;
            const enc = s[q1 + 1];
            const dend = std.mem.indexOfPos(u8, s, q1 + 3, "?=") orelse break :decoded;
            const data = s[q1 + 3 .. dend];
            if (enc == 'B' or enc == 'b') {
                const dec_len = std.base64.standard.Decoder.calcSizeForSlice(data) catch break :decoded;
                if (o + dec_len > out.len) break :decoded;
                std.base64.standard.Decoder.decode(out[o .. o + dec_len], data) catch break :decoded;
                o += dec_len;
            } else if (enc == 'Q' or enc == 'q') {
                var j: usize = 0;
                while (j < data.len and o < out.len) {
                    if (data[j] == '_') {
                        out[o] = ' ';
                        o += 1;
                        j += 1;
                    } else if (data[j] == '=' and j + 2 < data.len) {
                        const hi = hexVal(data[j + 1]) orelse {
                            out[o] = data[j];
                            o += 1;
                            j += 1;
                            continue;
                        };
                        const lo = hexVal(data[j + 2]) orelse {
                            out[o] = data[j];
                            o += 1;
                            j += 1;
                            continue;
                        };
                        out[o] = (hi << 4) | lo;
                        o += 1;
                        j += 3;
                    } else {
                        out[o] = data[j];
                        o += 1;
                        j += 1;
                    }
                }
            } else break :decoded;
            i = dend + 2;
            // RFC 2047 §6.2: ignore linear whitespace separating adjacent encoded-words.
            var ws = i;
            while (ws < s.len and (s[ws] == ' ' or s[ws] == '\t' or s[ws] == '\r' or s[ws] == '\n')) : (ws += 1) {}
            if (ws + 1 < s.len and s[ws] == '=' and s[ws + 1] == '?') {
                i = ws;
            }
            continue;
        }
        out[o] = s[i];
        o += 1;
        i += 1;
    }
    return out[0..o];
}

/// Score a message. `headers` is the header block (LF-separated lines, no
/// trailing body), `body` is everything after the header/body boundary.
pub fn evaluate(signals: Signals, headers: []const u8, body: []const u8, thresholds: Thresholds) Report {
    var score: f32 = 0;
    var tl: TestList = .{};

    // === 1. Authentication ===
    switch (signals.spf) {
        .fail => {
            score += 3.0;
            tl.add("SPF_FAIL");
        },
        .softfail => {
            score += 1.5;
            tl.add("SPF_SOFTFAIL");
        },
        .permerror => {
            score += 0.8;
            tl.add("SPF_PERMERROR");
        },
        else => {},
    }
    // A failing DKIM signature is only a spam signal when DMARC did not
    // otherwise pass. Large senders (Stripe, Google, SES relays) attach
    // multiple DKIM signatures; it is normal for one (e.g. an ESP's) to fail
    // verification while the aligned signature passes and yields dmarc=pass.
    // Scoring DKIM_FAIL on a dmarc=pass message double-counts against fully
    // authenticated, legitimate mail — the exact false positive that folds
    // Stripe/Google/Hetzner notifications into Junk.
    if (signals.dkim == .fail and signals.dmarc != .pass) {
        score += 2.5;
        tl.add("DKIM_FAIL");
    }
    if (signals.dmarc == .fail) {
        switch (signals.dmarc_policy) {
            .reject => {
                score += 8.0;
                tl.add("DMARC_FAIL_REJECT");
            },
            .quarantine => {
                score += 6.0;
                tl.add("DMARC_FAIL_QUARANTINE");
            },
            .none => {
                score += 3.5;
                tl.add("DMARC_FAIL");
            },
        }
    }
    // Neither SPF nor DKIM asserted a pass: weak on its own, common for bots.
    if (signals.spf != .pass and signals.dkim != .pass) {
        score += 1.0;
        tl.add("NO_AUTH");
    }

    // Multiple From: headers are a classic DMARC/display-name smuggling trick
    // (RFC 7489 §6.6.1).
    const from_count = if (signals.from_header_count > 0) signals.from_header_count else countHeader(headers, "From");
    if (from_count > 1) {
        score += 6.0;
        tl.add("MULTI_FROM_HEADER");
    }

    // === 2. Connection reputation ===
    if (signals.dnsbl_hits > 0) {
        // A single listing already pushes a message into Junk; multiple
        // listings (or one listing plus other evidence) reach the reject line.
        const pts = @min(@as(f32, @floatFromInt(signals.dnsbl_hits)) * 6.0, 14.0);
        score += pts;
        tl.add("DNSBL_LISTED");
    }
    if (signals.no_ptr) {
        score += 2.0;
        tl.add("NO_PTR");
    } else if (signals.ptr_not_confirmed) {
        score += 1.0;
        tl.add("PTR_NOT_FCRDNS");
    }
    if (signals.helo_forges_us) {
        score += 3.0;
        tl.add("HELO_FORGES_US");
    } else if (signals.helo_not_fqdn) {
        score += 1.0;
        tl.add("HELO_NOT_FQDN");
    }

    // === 3. Message structure ===
    // Subject & From heuristics run on the RFC 2047-decoded, zero-width-stripped
    // forms so encoded or invisible-char obfuscated subjects cannot evade rules.
    var subj_raw_buf: [1024]u8 = undefined;
    var subj_dec_buf: [1024]u8 = undefined;
    var subj_clean_buf: [1024]u8 = undefined;
    const subject_raw = headerValueUnfolded(headers, "Subject", &subj_raw_buf);
    const subject: ?[]const u8 = if (subject_raw) |s|
        html_text.stripInvisible(decodeEncodedWords(s, &subj_dec_buf), &subj_clean_buf)
    else
        null;
    var from_raw_buf: [1024]u8 = undefined;
    var from_dec_buf: [1024]u8 = undefined;
    var from_clean_buf: [1024]u8 = undefined;
    const from_raw = headerValueUnfolded(headers, "From", &from_raw_buf);
    const from_decoded: ?[]const u8 = if (from_raw) |s|
        html_text.stripInvisible(decodeEncodedWords(s, &from_dec_buf), &from_clean_buf)
    else
        null;
    const from_domain = if (from_raw) |s| domainOfHeaderValue(s) else null;
    // A sender domain can only exempt a brand/registrar rule when it is not
    // actively failing DMARC and at least one auth mechanism passed. Otherwise
    // a spoofed `From: Porkbun <support@porkbun.com>` with `dmarc=fail` would
    // falsely exempt itself from every brand rule!
    const from_domain_trusted = signals.dmarc != .fail and
        (signals.dmarc == .pass or signals.spf == .pass or signals.dkim == .pass);
    if (subject == null or std.mem.trim(u8, subject.?, " \t").len == 0) {
        score += 0.8;
        tl.add("NO_SUBJECT");
    }
    if (!headerPresent(headers, "Message-ID")) {
        score += 1.0;
        tl.add("NO_MSGID");
    }
    if (!headerPresent(headers, "Date")) {
        score += 0.8;
        tl.add("NO_DATE");
    }

    if (subject) |s| {
        if (isMostlyUppercase(s)) {
            score += 1.5;
            tl.add("SUBJ_ALL_CAPS");
        }
        if (highNonAsciiRatio(s)) {
            score += 1.0;
            tl.add("SUBJ_OBFUSCATED");
        }
        // Repeated exclamation marks ("Building a new app !!"). Real subjects
        // use at most one.
        if (std.mem.indexOf(u8, s, "!!") != null) {
            score += 0.8;
            tl.add("SUBJ_EXCLAIM");
        }
        // Fabricated reply/forward prefix: cold outreach fakes a threaded
        // subject ("Re: Hi,", "Rw: …", "Fwd: …") to look like an ongoing
        // conversation, but a genuine reply always carries In-Reply-To /
        // References. (Encoded-word subjects are decoded above, so encoded
        // fakes are caught too.)
        const st = std.mem.trim(u8, s, " \t");
        if ((startsWithCI(st, "re:") or startsWithCI(st, "rw:") or
            startsWithCI(st, "fwd:") or startsWithCI(st, "fw:")) and
            !headerPresent(headers, "In-Reply-To") and
            !headerPresent(headers, "References"))
        {
            score += 3.0;
            tl.add("FAKE_REPLY");
        }
    }

    // Bulk-blast addressing: the recipient list was hidden.
    if (headerValue(headers, "To")) |to_v| {
        if (ascii_compat.indexOfIgnoreCase(to_v, "undisclosed") != null) {
            score += 1.5;
            tl.add("UNDISCLOSED_RCPTS");
        }
    }

    // Brand spoofing in the From display-name (phishing): the visible name
    // claims a consumer brand the sending domain has nothing to do with
    // (e.g. `"Netflix.com" <l1xwv4u9@aqg.io>`). Independent of DMARC — the
    // display name is never authenticated even when the domain's DMARC passes.
    const display_name: ?[]const u8 = if (from_decoded) |from_hdr| blk: {
        const disp_end = std.mem.indexOfScalar(u8, from_hdr, '<') orelse from_hdr.len;
        break :blk std.mem.trim(u8, from_hdr[0..disp_end], " \t\"'");
    } else null;
    var brand_spoofed = false;
    if (display_name) |display| {
        for (impersonated_brands) |brand| {
            // Word-matched: a substring test flags "Pineapple Farms" as Apple.
            if (!containsWordIgnoreCase(display, brand.name)) continue;
            const dom_is_brand = from_domain_trusted and if (from_domain) |fd|
                domainMatchesAny(fd, brand.domains)
            else
                false;
            if (!dom_is_brand) {
                score += 5.5;
                tl.add("BRAND_SPOOF");
                brand_spoofed = true;
            }
            break;
        }
        // The display-name is a warning rather than an identity.
        if (containsAnyIgnoreCase(display, &display_lure_phrases)) {
            score += 3.0;
            tl.add("DISPLAY_NAME_LURE");
        }
    }

    // Lookalike sender domain: `from_domain` embeds a distinctive brand name
    // outside its official domains (e.g. `porkbun-renew.com`, `paypal-auth.net`).
    if (from_domain) |fd| {
        if (isBogusTld(fd)) {
            score += 4.0;
            tl.add("SENDER_BOGUS_TLD");
        }
        for (impersonated_brands) |brand| {
            if (!brand.check_links) continue;
            if (ascii_compat.indexOfIgnoreCase(fd, brand.name) == null) continue;
            if (!domainMatchesAny(fd, brand.domains)) {
                score += 5.5;
                tl.add("SENDER_LOOKALIKE_DOMAIN");
                break;
            }
        }
    }

    // From / Reply-To domain mismatch. Even when DMARC passes (compromised
    // corporate/SMB host), a non-freemail From with a freemail Reply-To is a
    // classic BEC/phishing redirect.
    {
        var reply_raw_buf: [1024]u8 = undefined;
        const reply_raw = headerValueUnfolded(headers, "Reply-To", &reply_raw_buf);
        const reply_domain = if (reply_raw) |s| domainOfHeaderValue(s) else null;
        if (from_domain != null and reply_domain != null and
            !std.ascii.eqlIgnoreCase(from_domain.?, reply_domain.?))
        {
            if (!isFreeProvider(from_domain.?) and isFreeProvider(reply_domain.?)) {
                score += 3.5;
                tl.add("REPLYTO_FREEMAIL_MISMATCH");
            } else if (signals.dmarc != .pass) {
                score += 0.7;
                tl.add("REPLYTO_MISMATCH");
            }
        }
    }

    // Keep the raw body window for undeclared QP and for rules that need
    // the markup itself. Decode declared MIME text into dedicated buffers so
    // an inline data:image logo or long first part cannot starve later parts.
    const scan_body = body[0..@min(body.len, body_scan_limit)];
    var qp_buf: [body_scan_limit]u8 = undefined;
    var text_buf: [decoded_mime_limit]u8 = undefined;
    var mime_qp_buf: [decoded_mime_limit]u8 = undefined;
    var mime_b64_buf: [decoded_mime_limit]u8 = undefined;
    const scan_qp = decodeQuotedPrintable(scan_body, &qp_buf);
    const raw_text = stripHtmlText(scan_qp, &text_buf);
    const mime_scan = scanMimeText(headers, scan_body, &mime_b64_buf, &mime_qp_buf);

    var forensics = mime_scan.forensics;
    forensics.mergeFromHtml(scan_qp);

    const Scan = struct {
        subject: ?[]const u8,
        text: []const u8,
        mime_qp: []const u8,
        decoded: []const u8,
        fn hit(self: @This(), phrase: []const u8) bool {
            if (self.subject) |s| {
                if (ascii_compat.indexOfIgnoreCase(s, phrase) != null) return true;
            }
            if (ascii_compat.indexOfIgnoreCase(self.text, phrase) != null) return true;
            if (ascii_compat.indexOfIgnoreCase(self.mime_qp, phrase) != null) return true;
            return ascii_compat.indexOfIgnoreCase(self.decoded, phrase) != null;
        }
    };
    const scan = Scan{
        .subject = subject,
        .text = raw_text,
        .mime_qp = mime_qp_buf[0..mime_scan.qp_len],
        .decoded = mime_scan.base64_text,
    };

    // Authenticated-domain parcel phishing. DMARC proves only that the sender
    // controls (or compromised) its own domain; it does not make a claim to be
    // DHL/FedEx/UPS/USPS legitimate. Require a carrier/domain mismatch plus a
    // parcel phrase and at least two payment prompts to keep real tracking and
    // invoice messages out of Junk.
    var claimed_carrier: ?@TypeOf(carriers[0]) = null;
    for (carriers) |carrier| {
        if (scanHitWord(scan, carrier.brand)) {
            claimed_carrier = carrier;
            break;
        }
    }
    var parcel_hits: usize = 0;
    for (parcel_phrases) |phrase| {
        if (scan.hit(phrase)) parcel_hits += 1;
    }
    var payment_hits: usize = 0;
    for (payment_phrases) |phrase| {
        if (scan.hit(phrase)) payment_hits += 1;
    }
    if (claimed_carrier) |carrier| {
        const from_matches = from_domain_trusted and if (from_domain) |fd|
            domainIsOrSubdomain(fd, carrier.domain)
        else
            false;
        if (!from_matches and parcel_hits > 0 and payment_hits >= 2) {
            score += 6.0;
            tl.add("CARRIER_PAYMENT_PHISH");
        }
    }

    // Brand impersonation also checks payload links before HTML is stripped.
    if (forensics.brand_link_mismatch) {
        score += 5.0;
        tl.add("BRAND_LINK_MISMATCH");
    }

    // Expiry / billing / domain-renewal lure flags shared across brand & URL rules.
    var expiry_hit = false;
    for (expiry_phrases) |p| {
        if (scan.hit(p)) {
            expiry_hit = true;
            break;
        }
    }
    var cta_hit = false;
    for (restore_cta_phrases) |p| {
        if (scan.hit(p)) {
            cta_hit = true;
            break;
        }
    }
    var domain_lure_hit = false;
    for (domain_lure_phrases) |p| {
        if (scan.hit(p)) {
            domain_lure_hit = true;
            break;
        }
    }
    if (!domain_lure_hit) {
        if (signals.recipient_domain) |rcpt_dom| {
            if (rcpt_dom.len >= 4 and scan.hit(rcpt_dom) and (expiry_hit or cta_hit)) {
                domain_lure_hit = true;
            }
        }
    }
    const any_phish_lure = expiry_hit or domain_lure_hit or cta_hit;

    // Identify whether the message claims a high-value brand in an IDENTITY
    // position: Subject, From display-name, or HTML identity positions
    // (<title>, copyright/team footer, or mailto:support@<brand>).
    var claimed_brand: ?Brand = null;
    var body_identity_brand: ?Brand = null;
    for (impersonated_brands) |b| {
        const in_subject = if (subject) |s| containsWordIgnoreCase(s, b.name) else false;
        const in_display = if (display_name) |d| containsWordIgnoreCase(d, b.name) else false;
        if (in_subject or in_display) {
            claimed_brand = b;
            break;
        }
    }
    if (forensics.body_brand_idx) |idx| {
        body_identity_brand = impersonated_brands[idx];
    } else if (findTextIdentityBrand(scan)) |idx| {
        body_identity_brand = impersonated_brands[idx];
    }
    if (claimed_brand == null) claimed_brand = body_identity_brand;

    var brand_mismatched = brand_spoofed;
    if (claimed_brand) |b| {
        const from_is_brand = from_domain_trusted and if (from_domain) |fd| domainMatchesAny(fd, b.domains) else false;
        if (!from_is_brand) {
            brand_mismatched = true;
            if (subject) |s| {
                if (subjectClaimsBrand(s, b.name)) {
                    score += 4.0;
                    tl.add("BRAND_SUBJECT_SPOOF");
                }
            }
            if (body_identity_brand != null) {
                score += 5.5;
                tl.add("BODY_BRAND_IDENTITY_SPOOF");
            }
            if (expiry_hit and cta_hit) {
                score += 6.0;
                tl.add("EXPIRY_BRAND_PHISH");
            }
        }
    }

    // `mailto:support@<other-brand-domain>` or `mailto:billing@<other-domain>`
    // in the body while sending from an unrelated domain (e.g. compromised SMB
    // host claiming `Support: support@porkbun.com`).
    if (forensics.supportDomain()) |sup_dom| {
        const matches_from = from_domain_trusted and if (from_domain) |fd|
            sameOrgDomain(fd, sup_dom)
        else
            false;
        if (!matches_from) {
            var is_brand_support = false;
            for (impersonated_brands) |b| {
                if (domainMatchesAny(sup_dom, b.domains)) {
                    is_brand_support = true;
                    break;
                }
            }
            if (is_brand_support or (any_phish_lure and !isFreeProvider(sup_dom))) {
                score += 5.5;
                tl.add("SUPPORT_MAILTO_MISMATCH");
            }
        }
    }

    // Domain renewal / domain suspension phishing from a non-registrar domain
    // (catches "Domain renewal notice for stacksjs.com" and "Payment Needed to
    // Restore Your Domain localtunnel.dev" even when no brand name appears).
    if (domain_lure_hit and (expiry_hit or cta_hit)) {
        const from_is_registrar = from_domain_trusted and if (from_domain) |fd|
            domainMatchesAny(fd, &known_registrars)
        else
            false;
        const from_is_rcpt = from_domain_trusted and from_domain != null and signals.recipient_domain != null and
            sameOrgDomain(from_domain.?, signals.recipient_domain.?);
        if (!from_is_registrar and !from_is_rcpt) {
            score += 6.0;
            tl.add("DOMAIN_RENEWAL_PHISH");
        }
    }

    // Link & HTML phishing forensics.
    if (forensics.visible_url_mismatch) {
        score += 5.0;
        tl.add("VISIBLE_URL_MISMATCH");
    }
    if (forensics.compromised_cms_url and (any_phish_lure or brand_mismatched)) {
        score += 5.0;
        tl.add("PHISH_URL_COMPROMISED");
    }
    if (forensics.redirector_idx) |ridx| {
        const redir = abused_redirectors[ridx];
        const from_is_provider = from_domain_trusted and if (from_domain) |fd|
            domainMatchesAny(fd, redir.provider_domains)
        else
            false;
        if (!from_is_provider and (any_phish_lure or brand_mismatched)) {
            score += 4.5;
            tl.add("PHISH_OPEN_REDIRECTOR");
        }
    }
    if (forensics.ip_literal_url and (any_phish_lure or brand_mismatched or signals.dmarc != .pass)) {
        score += 3.0;
        tl.add("IP_LITERAL_URL");
    }
    if (forensics.punycode_url) {
        score += 3.0;
        tl.add("PUNYCODE_URL");
    }
    if (forensics.data_uri_logo and (domain_lure_hit or brand_mismatched or (expiry_hit and cta_hit))) {
        score += 2.0;
        tl.add("DATA_URI_LOGO_LURE");
    }

    var phrase_hits: f32 = 0;
    for (spam_phrases) |phrase| {
        if (scan.hit(phrase)) phrase_hits += 0.6;
    }
    if (phrase_hits > 0) {
        score += @min(phrase_hits, 3.0);
        tl.add("SPAM_PHRASES");
    }

    // Unsolicited SEO / web-design / app-development solicitation.
    var seo_hits: f32 = 0;
    for (seo_phrases) |phrase| {
        if (scan.hit(phrase)) seo_hits += 1.2;
    }
    if (seo_hits > 0) {
        // Capped so a legitimate inquiry that happens to use a couple of these
        // bigrams (a real risk on a web-dev company's inbox) stays under the
        // Junk line; only a dense pitch (4+ distinct terms) reaches it alone.
        score += @min(seo_hits, 5.2);
        tl.add("SEO_SOLICITATION");
    }

    // Cold-outreach scaffolding ("just checking", "i can send you",
    // "estimated cost", role signatures, …). Individually meaningless, so the
    // per-phrase weight is low and the total capped — but a pitch stacks them.
    var outreach_count: usize = 0;
    for (outreach_phrases) |phrase| {
        if (scan.hit(phrase)) outreach_count += 1;
    }
    if (outreach_count > 0) {
        score += @min(@as(f32, @floatFromInt(outreach_count)) * 0.8, 4.0);
        tl.add("OUTREACH_PITCH");
    }

    // Contact-harvesting closer (WhatsApp / "cost list" / "your mobile number").
    // Near-unambiguous cold-outreach marker — legitimate correspondence rarely
    // asks an unknown recipient for their WhatsApp or a "cost list".
    var harvest_hit = false;
    for (harvest_phrases) |phrase| {
        if (scan.hit(phrase)) {
            harvest_hit = true;
            break;
        }
    }
    if (harvest_hit) {
        score += 3.0;
        tl.add("CONTACT_HARVEST");
    }

    // A free / consumer-provider sender attached to ANY solicitation content is
    // the textbook cold-outreach shape. A multiplier only — never scored on its
    // own, so a normal person mailing from gmail is unaffected. Outreach
    // scaffolding alone needs 2+ distinct phrases before it counts as
    // solicitation content here.
    if (seo_hits > 0 or harvest_hit or outreach_count >= 2) {
        if (from_domain) |fd| {
            for (free_providers) |fp| {
                if (std.ascii.eqlIgnoreCase(fd, fp)) {
                    score += 2.0;
                    tl.add("FREEMAIL_OUTREACH");
                    break;
                }
            }
        }
    }

    // Link farm: a wall of URLs is a strong bulk-mail signal. Scanned across
    // both QP-decoded and base64-decoded MIME leaves.
    const url_count = countUrls(scan_qp) + mime_scan.base64_urls;
    if (url_count >= 20) {
        score += 1.5;
        tl.add("MANY_URLS");
    }
    if (forensics.url_shortener) {
        score += 1.0;
        tl.add("URL_SHORTENER");
    }

    // Hidden HTML text is a cloaking / image-spam signal, but a *single* hidden
    // declaration is ubiquitous in legitimate mail — the inbox-preview
    // "preheader" span, Outlook's `display:none` margin resets, and responsive
    // show/hide blocks. Two guards keep it from nickel-and-diming real
    // newsletters (Stripe, SingleStore, …) into Junk: DMARC-authenticated mail
    // is exempt (an accountable sender), and unauthenticated mail must hide in
    // bulk (cloaking stacks many declarations; a lone preheader does not).
    if (signals.dmarc != .pass and forensics.hidden_hits >= 2) {
        score += 1.5;
        tl.add("HTML_HIDDEN_TEXT");
    }

    // Dangerous executable attachment. Inspect only declared MIME filenames
    // (`name=` / `filename=` parameters), never the raw body: a body-wide
    // substring scan matches ordinary links such as href="https://hetzner.com"
    // against ".com", which false-flagged nearly every HTML newsletter.
    const scan_attach = body[0..@min(body.len, 65536)];
    if (mime_scan.dangerous_attachment or hasDangerousAttachment(scan_attach)) {
        score += 2.5;
        tl.add("DANGEROUS_ATTACHMENT");
    }

    var report = Report{ .score = score };
    if (score >= thresholds.reject) {
        report.disposition = .reject;
    } else if (score >= thresholds.junk) {
        report.disposition = .junk;
    }
    const t = tl.finalize();
    @memcpy(report.tests_buf[0..t.len], t);
    report.tests_len = t.len;
    return report;
}

// --- Header helpers (operate on an LF-separated header block) ---

/// Return the (untrimmed-of-value-but-line-trimmed) value of the first header
/// whose name matches `name` case-insensitively. Does not unfold continuations
/// — sufficient for the heuristics here.
pub fn headerValue(headers: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, headers, '\n');
    while (it.next()) |line| {
        if (line.len < name.len + 1) continue;
        if (!std.ascii.eqlIgnoreCase(line[0..name.len], name)) continue;
        if (line[name.len] != ':') continue;
        return std.mem.trim(u8, line[name.len + 1 ..], " \t\r");
    }
    return null;
}

/// Return a header value with RFC 5322 continuation lines unfolded into a
/// caller-owned buffer. This closes a common evasion where a spam phrase is
/// split immediately after `Subject:` onto a whitespace-prefixed line.
fn headerValueUnfolded(headers: []const u8, name: []const u8, out: []u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, headers, '\n');
    var found = false;
    var len: usize = 0;
    while (it.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        if (!found) {
            if (line.len < name.len + 1 or
                !std.ascii.eqlIgnoreCase(line[0..name.len], name) or
                line[name.len] != ':') continue;
            const value = std.mem.trim(u8, line[name.len + 1 ..], " \t");
            const n = @min(value.len, out.len);
            @memcpy(out[0..n], value[0..n]);
            len = n;
            found = true;
            continue;
        }
        if (line.len == 0 or (line[0] != ' ' and line[0] != '\t')) break;
        const continuation = std.mem.trim(u8, line, " \t");
        if (continuation.len == 0 or len >= out.len) continue;
        if (len > 0) {
            out[len] = ' ';
            len += 1;
        }
        const n = @min(continuation.len, out.len - len);
        @memcpy(out[len .. len + n], continuation[0..n]);
        len += n;
    }
    return if (found) out[0..len] else null;
}

pub fn headerPresent(headers: []const u8, name: []const u8) bool {
    return headerValue(headers, name) != null;
}

pub fn countHeader(headers: []const u8, name: []const u8) u8 {
    var count: u8 = 0;
    var it = std.mem.splitScalar(u8, headers, '\n');
    while (it.next()) |line| {
        if (line.len < name.len + 1) continue;
        if (!std.ascii.eqlIgnoreCase(line[0..name.len], name)) continue;
        // "From :" is a From header to most mail readers, so it counts.
        if (!std.mem.startsWith(u8, std.mem.trimStart(u8, line[name.len..], " \t"), ":")) continue;
        count +|= 1;
    }
    return count;
}

/// Domain portion of an address-bearing header (e.g. From, Reply-To).
fn headerDomain(headers: []const u8, name: []const u8) ?[]const u8 {
    const v = headerValue(headers, name) orelse return null;
    return domainOfHeaderValue(v);
}

/// Extract the domain of the addr-spec in an RFC 5322 address header while
/// ignoring trailing/embedded `(...)` comments and quoted display-names.
/// Defeats `From: "Porkbun" <scam@evil.com> (support@porkbun.com)`.
pub fn domainOfHeaderValue(v: []const u8) ?[]const u8 {
    // 1. Prefer an angle-addr `<local@domain>` outside quotes and comments.
    var in_quote = false;
    var comment_depth: usize = 0;
    var angle_start: ?usize = null;
    var i: usize = 0;
    while (i < v.len) : (i += 1) {
        const c = v[i];
        if (c == '\\' and (in_quote or comment_depth > 0) and i + 1 < v.len) {
            i += 1;
            continue;
        }
        if (comment_depth == 0 and c == '"') {
            in_quote = !in_quote;
            continue;
        }
        if (!in_quote) {
            if (c == '(') {
                comment_depth += 1;
                continue;
            }
            if (c == ')' and comment_depth > 0) {
                comment_depth -= 1;
                continue;
            }
        }
        if (in_quote or comment_depth > 0) continue;
        if (c == '<') {
            angle_start = i + 1;
        } else if (c == '>' and angle_start != null) {
            const inner = v[angle_start.?..i];
            if (extractDomainToken(inner)) |dom| return dom;
            angle_start = null;
        }
    }

    // 2. Bare addr-spec outside quotes and comments.
    var buf: [512]u8 = undefined;
    var len: usize = 0;
    in_quote = false;
    comment_depth = 0;
    i = 0;
    while (i < v.len and len < buf.len) : (i += 1) {
        const c = v[i];
        if (c == '\\' and (in_quote or comment_depth > 0) and i + 1 < v.len) {
            i += 1;
            continue;
        }
        if (comment_depth == 0 and c == '"') {
            in_quote = !in_quote;
            continue;
        }
        if (!in_quote) {
            if (c == '(') {
                comment_depth += 1;
                continue;
            }
            if (c == ')' and comment_depth > 0) {
                comment_depth -= 1;
                continue;
            }
        }
        if (in_quote or comment_depth > 0) continue;
        buf[len] = c;
        len += 1;
    }
    const stripped = buf[0..len];
    const at = std.mem.lastIndexOfScalar(u8, stripped, '@') orelse return null;
    // Map back to the matching slice inside `v` so we return a slice of `v`.
    const d_trimmed = trimDomainSlice(stripped[at + 1 ..]);
    if (d_trimmed.len == 0) return null;
    if (ascii_compat.indexOfIgnoreCase(v, d_trimmed)) |pos| {
        return v[pos .. pos + d_trimmed.len];
    }
    return null;
}

fn trimDomainSlice(s: []const u8) []const u8 {
    var end: usize = 0;
    while (end < s.len and s[end] != '>' and s[end] != ' ' and s[end] != '\t' and
        s[end] != '\r' and s[end] != '\n' and s[end] != ';' and s[end] != ',' and s[end] != ')')
    {
        end += 1;
    }
    return std.mem.trimEnd(u8, s[0..end], ".");
}

fn extractDomainToken(inner: []const u8) ?[]const u8 {
    const at = std.mem.lastIndexOfScalar(u8, inner, '@') orelse return null;
    const d = trimDomainSlice(inner[at + 1 ..]);
    return if (d.len == 0) null else d;
}

fn isFreeProvider(domain: []const u8) bool {
    for (free_providers) |fp| {
        if (domainIsOrSubdomain(domain, fp)) return true;
    }
    return false;
}

/// Compare two domains at the organizational-domain level (last 2 labels, or
/// last 3 for common 2-label ccTLD suffixes like `.com.au` / `.co.uk`).
fn orgDomain(domain: []const u8) []const u8 {
    const trimmed = std.mem.trimEnd(u8, domain, ".");
    const last_dot = std.mem.lastIndexOfScalar(u8, trimmed, '.') orelse return trimmed;
    const prev_dot = std.mem.lastIndexOfScalar(u8, trimmed[0..last_dot], '.') orelse return trimmed;
    const tld = trimmed[last_dot + 1 ..];
    const sld = trimmed[prev_dot + 1 .. last_dot];
    const two_part_cc = tld.len == 2 and (std.ascii.eqlIgnoreCase(sld, "co") or
        std.ascii.eqlIgnoreCase(sld, "com") or std.ascii.eqlIgnoreCase(sld, "org") or
        std.ascii.eqlIgnoreCase(sld, "net") or std.ascii.eqlIgnoreCase(sld, "gov") or
        std.ascii.eqlIgnoreCase(sld, "edu"));
    if (two_part_cc) {
        const third_dot = std.mem.lastIndexOfScalar(u8, trimmed[0..prev_dot], '.') orelse return trimmed;
        return trimmed[third_dot + 1 ..];
    }
    return trimmed[prev_dot + 1 ..];
}

fn sameOrgDomain(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(orgDomain(a), orgDomain(b));
}

fn hasUrlShortener(text: []const u8) bool {
    for (url_shorteners) |sh| {
        if (ascii_compat.indexOfIgnoreCase(text, sh) != null) return true;
    }
    return false;
}

fn countHiddenHtmlMarkers(text: []const u8) usize {
    const hidden_markers = [_][]const u8{
        "display:none",      "display: none",
        "visibility:hidden", "visibility: hidden",
        "font-size:0",       "font-size: 0",
    };
    var hidden_hits: usize = 0;
    for (hidden_markers) |m| hidden_hits += countOccurrencesIgnoreCase(text, m);
    return hidden_hits;
}

fn hasDataUriImage(text: []const u8) bool {
    return ascii_compat.indexOfIgnoreCase(text, "data:image/") != null and
        ascii_compat.indexOfIgnoreCase(text, ";base64,") != null;
}

fn hasCompromisedCmsUrl(text: []const u8) bool {
    const cms_paths = [_][]const u8{ "/wp-content/", "/wp-includes/", "/wp-admin/" };
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, text, i, "://")) |at| {
        i = at + 3;
        if (urlHostAt(text, at) == null) continue;
        var end = at + 3;
        while (end < text.len) : (end += 1) {
            switch (text[end]) {
                '"', '\'', '<', '>', ' ', '\t', '\r', '\n', ')' => break,
                else => {},
            }
        }
        const url = text[at + 3 .. end];
        for (cms_paths) |p| {
            if (ascii_compat.indexOfIgnoreCase(url, p) != null) return true;
        }
    }
    return false;
}

fn findAbusedRedirector(text: []const u8) ?usize {
    for (abused_redirectors, 0..) |redir, idx| {
        if (ascii_compat.indexOfIgnoreCase(text, redir.needle) != null) return idx;
    }
    return null;
}

fn isIpv4Host(host: []const u8) bool {
    var dots: usize = 0;
    var digits: usize = 0;
    for (host) |c| {
        if (c == '.') {
            if (digits == 0) return false;
            dots += 1;
            digits = 0;
        } else if (std.ascii.isDigit(c)) {
            digits += 1;
        } else return false;
    }
    return dots == 3 and digits > 0;
}

fn hasIpLiteralUrl(text: []const u8) bool {
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, text, i, "://")) |at| {
        i = at + 3;
        const host = urlHostAt(text, at) orelse continue;
        if (isIpv4Host(host)) return true;
    }
    return false;
}

fn hasPunycodeUrl(text: []const u8) bool {
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, text, i, "://")) |at| {
        i = at + 3;
        const host = urlHostAt(text, at) orelse continue;
        if (startsWithCI(host, "xn--") or ascii_compat.indexOfIgnoreCase(host, ".xn--") != null) return true;
    }
    return false;
}

/// Detect `<a href="https://evil.com/...">https://porkbun.com/...</a>` where
/// the visible anchor text displays a URL belonging to a different domain than
/// the real `href` target.
fn hasVisibleUrlMismatch(html: []const u8) bool {
    var pos: usize = 0;
    while (ascii_compat.indexOfIgnoreCasePos(html, pos, "<a ")) |a_start| {
        pos = a_start + 3;
        const tag_end = std.mem.indexOfScalarPos(u8, html, pos, '>') orelse break;
        const close_a = ascii_compat.indexOfIgnoreCasePos(html, tag_end + 1, "</a>") orelse break;
        const tag = html[a_start..tag_end];
        const href_pos = ascii_compat.indexOfIgnoreCase(tag, "href=") orelse {
            pos = close_a + 4;
            continue;
        };
        const after_eq = std.mem.trimStart(u8, tag[href_pos + 5 ..], " \t\"'");
        const href_scheme = std.mem.indexOf(u8, after_eq, "://") orelse {
            pos = close_a + 4;
            continue;
        };
        const href_host = urlHostAt(after_eq, href_scheme) orelse {
            pos = close_a + 4;
            continue;
        };
        var visible_buf: [256]u8 = undefined;
        const visible = std.mem.trim(u8, stripHtmlText(html[tag_end + 1 .. close_a], &visible_buf), " \t\r\n");
        if (std.mem.indexOf(u8, visible, "://")) |vis_scheme| {
            if (urlHostAt(visible, vis_scheme)) |vis_host| {
                if (!sameOrgDomain(href_host, vis_host)) return true;
            }
        }
        pos = close_a + 4;
    }
    return false;
}

/// Extract the domain of a `mailto:support@<dom>` (or `billing@`, `help@`,
/// `security@`, `noreply@`) link or visible `Support: support@<dom>` line.
fn findSupportMailtoDomain(text: []const u8) ?[]const u8 {
    const prefixes = [_][]const u8{
        "mailto:support@",   "mailto:billing@", "mailto:help@",
        "mailto:security@",  "mailto:noreply@", "support: support@",
        "support: billing@",
    };
    for (prefixes) |pref| {
        if (ascii_compat.indexOfIgnoreCase(text, pref)) |at| {
            const rest = text[at + pref.len ..];
            var end: usize = 0;
            while (end < rest.len) : (end += 1) {
                const c = rest[end];
                if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '-') break;
            }
            const dom = std.mem.trimEnd(u8, rest[0..end], ".");
            if (dom.len >= 4 and std.mem.indexOfScalar(u8, dom, '.') != null) return dom;
        }
    }
    return null;
}

/// Check identity-claiming HTML positions (`<title>`, copyright notices, and
/// `mailto:support@<brand>`). Deliberately ignores arbitrary body prose so a
/// newsletter mentioning Cloudflare or Porkbun never false-matches.
fn findBodyIdentityBrand(html: []const u8) ?usize {
    // 1. HTML <title>...</title>
    if (ascii_compat.indexOfIgnoreCase(html, "<title")) |t_open| {
        if (std.mem.indexOfScalarPos(u8, html, t_open, '>')) |gt| {
            if (ascii_compat.indexOfIgnoreCasePos(html, gt + 1, "</title>")) |t_close| {
                var title_buf: [256]u8 = undefined;
                const title = stripHtmlText(html[gt + 1 .. t_close], &title_buf);
                for (impersonated_brands, 0..) |b, idx| {
                    if (subjectClaimsBrand(title, b.name)) return idx;
                    if (containsWordIgnoreCase(title, b.name) and
                        (containsAnyIgnoreCase(title, &expiry_phrases) or
                            containsAnyIgnoreCase(title, &display_lure_phrases) or
                            containsAnyIgnoreCase(title, &restore_cta_phrases)))
                    {
                        return idx;
                    }
                }
            }
        }
    }
    // 2. `mailto:support@<brand>` / `mailto:billing@<brand>`
    if (findSupportMailtoDomain(html)) |sup_dom| {
        for (impersonated_brands, 0..) |b, idx| {
            if (domainMatchesAny(sup_dom, b.domains)) return idx;
        }
    }
    return null;
}

/// Check plain/stripped text for explicit brand ownership signatures:
/// `© 2026 Porkbun`, `Copyright 2026 Porkbun`, `The Porkbun Team`, `Porkbun LLC`.
fn findTextIdentityBrand(scan: anytype) ?usize {
    const texts = [_][]const u8{ scan.text, scan.mime_qp, scan.decoded };
    for (texts) |txt| {
        if (txt.len == 0) continue;
        // Look for copyright / team / LLC identity signatures around a brand name.
        const markers = [_][]const u8{ "\xC2\xA9", "copyright", "the ", " team", " llc", ", llc" };
        for (impersonated_brands, 0..) |b, idx| {
            var pos: usize = 0;
            while (ascii_compat.indexOfIgnoreCasePos(txt, pos, b.name)) |at| {
                pos = at + b.name.len;
                const before_ok = at == 0 or !isWordByte(txt[at - 1]);
                const after_ok = pos == txt.len or !isWordByte(txt[pos]);
                if (!before_ok or !after_ok) continue;
                const win_start = if (at > 20) at - 20 else 0;
                const win_end = @min(txt.len, pos + 16);
                const before_win = txt[win_start..at];
                const after_win = txt[pos..win_end];
                if (ascii_compat.indexOfIgnoreCase(before_win, markers[0]) != null or
                    ascii_compat.indexOfIgnoreCase(before_win, markers[1]) != null)
                {
                    return idx;
                }
                if (ascii_compat.indexOfIgnoreCase(before_win, markers[2]) != null and
                    ascii_compat.indexOfIgnoreCase(after_win, markers[3]) != null)
                {
                    return idx;
                }
                if (startsWithCI(after_win, markers[4]) or startsWithCI(after_win, markers[5])) {
                    return idx;
                }
            }
        }
    }
    return null;
}

fn domainIsOrSubdomain(domain: []const u8, expected: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(domain, expected)) return true;
    return domain.len > expected.len and
        domain[domain.len - expected.len - 1] == '.' and
        std.ascii.eqlIgnoreCase(domain[domain.len - expected.len ..], expected);
}

/// True when `domain` is one of `list`, or a subdomain of one of them.
fn domainMatchesAny(domain: []const u8, list: []const []const u8) bool {
    for (list) |d| {
        if (domainIsOrSubdomain(domain, d)) return true;
    }
    return false;
}

fn isBogusTld(domain: []const u8) bool {
    for (bogus_tlds) |tld| {
        if (domain.len > tld.len and
            std.ascii.eqlIgnoreCase(domain[domain.len - tld.len ..], tld)) return true;
    }
    return false;
}

/// Extract the host of the http(s) URL whose `://` sits at `at`, or null when
/// the scheme is not http/https. Userinfo and port are stripped.
fn urlHostAt(text: []const u8, at: usize) ?[]const u8 {
    const https = at >= 5 and std.ascii.eqlIgnoreCase(text[at - 5 .. at], "https");
    const http = at >= 4 and std.ascii.eqlIgnoreCase(text[at - 4 .. at], "http");
    if (!https and !http) return null;
    var end = at + 3;
    while (end < text.len) : (end += 1) {
        switch (text[end]) {
            '/', '?', '#', '"', '\'', '<', '>', ' ', '\t', '\r', '\n', ')', ',', ';' => break,
            else => {},
        }
    }
    var host = text[at + 3 .. end];
    if (std.mem.lastIndexOfScalar(u8, host, '@')) |a| host = host[a + 1 ..];
    if (std.mem.indexOfScalar(u8, host, ':')) |c| host = host[0..c];
    return if (host.len == 0) null else host;
}

/// A link whose *hostname* embeds a brand token while its registrable domain
/// belongs to somebody else — `https://sslporkbunvalid.ros-ohrana.ru/` on a
/// message wearing Porkbun's logo. This is the single most reliable phishing
/// tell available without a URL reputation feed, and it is orthogonal to
/// authentication: the sending domain can be perfectly SPF/DKIM/DMARC-aligned
/// (it usually is, being compromised) and the payload link still gives it away.
/// Only the host is inspected, never the path, so `twitter.com/Porkbun` and
/// other legitimate profile links do not match.
fn hasBrandLinkMismatch(text: []const u8) bool {
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, text, i, "://")) |at| {
        i = at + 3;
        const host = urlHostAt(text, at) orelse continue;
        for (impersonated_brands) |b| {
            if (!b.check_links) continue;
            if (ascii_compat.indexOfIgnoreCase(host, b.name) == null) continue;
            if (!domainMatchesAny(host, b.domains)) return true;
        }
    }
    return false;
}

/// True when `subject` presents `brand` as the sender's identity: the brand is
/// the entire subject, or leads it and is followed by a separator. A brand
/// appearing anywhere else in the subject is ordinary correspondence about
/// that brand and deliberately does not match.
fn subjectClaimsBrand(subject: []const u8, brand: []const u8) bool {
    const s = std.mem.trim(u8, subject, " \t");
    if (s.len < brand.len) return false;
    if (!std.ascii.eqlIgnoreCase(s[0..brand.len], brand)) return false;
    const rest = std.mem.trimStart(u8, s[brand.len..], " \t");
    if (rest.len == 0) return true;
    return switch (rest[0]) {
        ':', '-', '|', '\xE2' => true, // ':' '-' '|' and the UTF-8 lead byte of an em/en dash
        else => false,
    };
}

fn isWordByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

fn containsWordIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    var pos: usize = 0;
    while (ascii_compat.indexOfIgnoreCasePos(haystack, pos, needle)) |at| {
        const before_ok = at == 0 or !isWordByte(haystack[at - 1]);
        const end = at + needle.len;
        const after_ok = end == haystack.len or !isWordByte(haystack[end]);
        if (before_ok and after_ok) return true;
        pos = at + 1;
    }
    return false;
}

fn scanHitWord(scan: anytype, word: []const u8) bool {
    if (scan.subject) |s| {
        if (containsWordIgnoreCase(s, word)) return true;
    }
    return containsWordIgnoreCase(scan.text, word) or
        containsWordIgnoreCase(scan.mime_qp, word) or
        containsWordIgnoreCase(scan.decoded, word);
}

fn isMostlyUppercase(s: []const u8) bool {
    var letters: usize = 0;
    var upper: usize = 0;
    for (s) |c| {
        if (std.ascii.isAlphabetic(c)) {
            letters += 1;
            if (std.ascii.isUpper(c)) upper += 1;
        }
    }
    // Require a meaningful number of letters so "OK" / "RE: Hi" don't trip it.
    if (letters < 8) return false;
    return upper * 100 >= letters * 80;
}

fn highNonAsciiRatio(s: []const u8) bool {
    if (s.len < 6) return false;
    var non_ascii: usize = 0;
    for (s) |c| {
        if (c >= 0x80) non_ascii += 1;
    }
    return non_ascii * 100 >= s.len * 40;
}

fn countOccurrences(haystack: []const u8, needle: []const u8) usize {
    if (needle.len == 0) return 0;
    var count: usize = 0;
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, haystack, i, needle)) |pos| {
        count += 1;
        i = pos + needle.len;
    }
    return count;
}

fn countOccurrencesIgnoreCase(haystack: []const u8, needle: []const u8) usize {
    if (needle.len == 0) return 0;
    var count: usize = 0;
    var i: usize = 0;
    while (ascii_compat.indexOfIgnoreCasePos(haystack, i, needle)) |pos| {
        count += 1;
        i = pos + needle.len;
    }
    return count;
}

fn containsAnyIgnoreCase(haystack: []const u8, needles: []const []const u8) bool {
    for (needles) |n| {
        if (ascii_compat.indexOfIgnoreCase(haystack, n) != null) return true;
    }
    return false;
}

fn startsWithCI(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[0..needle.len], needle);
}

// =========================== tests ===========================

test "clean authenticated-looking mail scores zero and is accepted" {
    const headers =
        "From: Alice <alice@example.com>\n" ++
        "Subject: Lunch tomorrow?\n" ++
        "Date: Mon, 29 Jun 2026 10:00:00 +0000\n" ++
        "Message-ID: <abc@example.com>";
    const body = "Hi Bob, are you free for lunch tomorrow?\n";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expectEqual(@as(f32, 0), r.score);
    try std.testing.expectEqual(Disposition.accept, r.disposition);
}

test "DNSBL listing alone lands in Junk, not rejected" {
    const headers =
        "From: x@spammer.example\n" ++
        "Subject: Hello there friend\n" ++
        "Date: Mon, 29 Jun 2026 10:00:00 +0000\n" ++
        "Message-ID: <z@spammer.example>";
    const r = evaluate(.{ .spf = .pass, .dnsbl_hits = 1 }, headers, "hi\n", .{});
    try std.testing.expectEqual(Disposition.junk, r.disposition);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DNSBL_LISTED") != null);
}

test "botnet profile (DNSBL + SPF fail + no PTR + no auth) is rejected" {
    const headers = "From: a@b.example\nSubject: hi\nDate: x\nMessage-ID: <1@b>";
    const r = evaluate(.{
        .spf = .fail,
        .dnsbl_hits = 1,
        .no_ptr = true,
    }, headers, "buy now\n", .{});
    try std.testing.expect(r.score >= 12.0);
    try std.testing.expectEqual(Disposition.reject, r.disposition);
}

test "missing headers and shouty subject accumulate score" {
    const headers = "From: x@y.example\nSubject: WIN A FREE IPHONE RIGHT NOW";
    const r = evaluate(.{ .spf = .pass }, headers, "", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "NO_MSGID") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "NO_DATE") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SUBJ_ALL_CAPS") != null);
}

test "spam phrases are capped" {
    const headers = "From: x@y.example\nSubject: hi\nDate: d\nMessage-ID: <1@y>";
    const body = "viagra cialis casino lottery bitcoin forex inheritance wire transfer";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SPAM_PHRASES") != null);
    // capped at 3.0, so well under the reject threshold on its own
    try std.testing.expect(r.score <= 3.0 + 0.01);
}

test "dangerous attachment flagged" {
    const headers = "From: x@y.example\nSubject: invoice\nDate: d\nMessage-ID: <1@y>";
    const body = "Content-Disposition: attachment; filename=\"invoice.exe\"\n";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DANGEROUS_ATTACHMENT") != null);
}

test "RFC 2231 encoded dangerous attachment is flagged" {
    const headers = "From: x@y.example\nSubject: invoice\nDate: d\nMessage-ID: <1@y>";
    const body = "Content-Disposition: attachment; filename*=UTF-8''invoice%2Eps1\n";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DANGEROUS_ATTACHMENT") != null);
}

test "bare-domain link is not a dangerous attachment" {
    const headers = "From: Hetzner <support-cloud@hetzner.com>\nSubject: Invoice\nDate: d\nMessage-ID: <1@hetzner.com>";
    // A newsletter that links to the sender's homepage — the old body-wide
    // scan matched ".com\"" here and false-flagged DANGEROUS_ATTACHMENT.
    const body = "<html><body><a href=\"https://www.hetzner.com\">Home</a> " ++
        "and <a href='https://cloud.hetzner.com/'>Console</a></body></html>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DANGEROUS_ATTACHMENT") == null);
}

test "dkim fail is not scored when dmarc passes" {
    const headers = "From: Stripe <notifications@stripe.com>\nSubject: Receipt\nDate: d\nMessage-ID: <1@stripe.com>";
    // Real Stripe/SES shape: spf=pass, one DKIM signature fails to verify, but
    // the aligned signature yields dmarc=pass. Must not accrue DKIM_FAIL.
    const r = evaluate(.{ .spf = .pass, .dkim = .fail, .dmarc = .pass }, headers, "hi\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DKIM_FAIL") == null);
    try std.testing.expect(r.score < 5.0);
    try std.testing.expectEqual(Disposition.accept, r.disposition);
}

test "dkim fail still scores when dmarc does not pass" {
    const headers = "From: x@y.example\nSubject: hi\nDate: d\nMessage-ID: <1@y>";
    const r = evaluate(.{ .spf = .neutral, .dkim = .fail, .dmarc = .none }, headers, "hi\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DKIM_FAIL") != null);
}

test "authenticated newsletter with a preheader is not flagged as hidden text" {
    const headers =
        "From: Stripe <notifications@stripe.com>\n" ++
        "Subject: Your receipt\n" ++
        "Date: Mon, 29 Jun 2026 10:00:00 +0000\n" ++
        "Message-ID: <1@stripe.com>";
    // A single inbox-preview preheader span — the ubiquitous legitimate case.
    const body = "<html><body><span style=\"display:none\">Receipt preview text</span>" ++
        "<p>Thanks for your payment.</p></body></html>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "HTML_HIDDEN_TEXT") == null);
    try std.testing.expectEqual(Disposition.accept, r.disposition);
}

test "bulk hidden text on unauthenticated mail is still flagged" {
    const headers =
        "From: x@spammy.example\nSubject: hi\nDate: d\nMessage-ID: <1@y>";
    // Keyword-stuffing / cloaking stacks many hidden declarations.
    const body = "<div style=\"display:none\">a</div><div style=\"display: none\">b</div>" ++
        "<span style=\"visibility:hidden\">c</span><i style=\"font-size:0\">d</i>";
    const r = evaluate(.{ .spf = .neutral, .dkim = .none, .dmarc = .none }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "HTML_HIDDEN_TEXT") != null);
}

test "headerValue is case-insensitive and trims" {
    const headers = "subject:   Hello World  \nFrom: a@b.c";
    const v = headerValue(headers, "Subject").?;
    try std.testing.expectEqualStrings("Hello World", v);
}

test "headerDomain extracts From domain" {
    const headers = "From: Bob <bob@Example.COM>\n";
    const d = headerDomain(headers, "From").?;
    try std.testing.expectEqualStrings("Example.COM", d);
}

test "unsolicited SEO pitch from a free provider lands in Junk" {
    const headers =
        "From: Rekha <seo.services@outlook.com>\n" ++
        "Subject: Website Fix\n" ++
        "Date: Mon, 29 Jun 2026 10:00:00 +0000\n" ++
        "Message-ID: <1@outlook.com>";
    const body = "Hello, I am a Web Developer offering website design and website development, " ++
        "including a complete redesign of your existing website. Please share your mobile number.";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SEO_SOLICITATION") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "FREEMAIL_OUTREACH") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "CONTACT_HARVEST") != null);
    try std.testing.expectEqual(Disposition.junk, r.disposition);
}

test "real-world organic traffic follow-up lands in Junk" {
    const headers =
        "From: Ronit Roy <ronitroy17906@outlook.com>\n" ++
        "To: info@example.com\n" ++
        "Subject: Gentle Reminder.....\n" ++
        "Date: Mon, 6 Jul 2026 11:17:07 +0000\n" ++
        "Message-ID: <1@outlook.com>";
    const body =
        "Hi, Hope you're doing well. I wanted to follow up and see if you're interested in " ++
        "improving your website's visibility on Google. I can share details along with pricing. " ++
        "Many great websites struggle because they aren't properly optimized for search engines. " ++
        "We fix that - improving rankings, visibility, and conversions through data-driven SEO " ++
        "strategies. Would you like to explore how we can optimize your site? I can send our " ++
        "proposal and pricing.";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SEO_SOLICITATION") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "FREEMAIL_OUTREACH") != null);
    try std.testing.expectEqual(Disposition.junk, r.disposition);
}

test "real-world website ranking error pitch lands in Junk" {
    const headers =
        "From: Jessica <jessica@seopackagesprice.com>\n" ++
        "To: info@example.com\n" ++
        "Subject: Increase Web Reach\n" ++
        "Date: Mon, 6 Jul 2026 14:23:36 +0530\n" ++
        "Message-ID: <1@seopackagesprice.com>";
    const body =
        "Hi info@example.com, Greetings, I noticed some errors at your website ranking. " ++
        "I can help to fix errors for better Google ranking. " ++
        "May I send you screenshots of these errors? Sincerely, Jessica";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SEO_SOLICITATION") != null);
    try std.testing.expectEqual(Disposition.junk, r.disposition);
}

test "fabricated reply prefix without thread headers is flagged" {
    const headers =
        "From: Lucy <lucy@lexxdigital.com>\n" ++
        "Subject: Re: Hi,\n" ++
        "Date: Mon, 29 Jun 2026 10:00:00 +0000\n" ++
        "Message-ID: <1@lexxdigital.com>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass }, headers, "hi\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "FAKE_REPLY") != null);
}

test "genuine reply with In-Reply-To is not a fake reply" {
    const headers =
        "From: Bob <bob@example.com>\n" ++
        "Subject: Re: project update\n" ++
        "In-Reply-To: <prev@example.com>\n" ++
        "Date: Mon, 29 Jun 2026 10:00:00 +0000\n" ++
        "Message-ID: <2@example.com>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "thanks!\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "FAKE_REPLY") == null);
}

test "brand name in display with unrelated domain is brand spoofing" {
    const headers =
        "From: \"Netflix.com\" <l1xwv4u9@aqg.io>\n" ++
        "Subject: Membership will be canceled\n" ++
        "Date: Mon, 29 Jun 2026 10:00:00 +0000\n" ++
        "Message-ID: <1@aqg.io>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass }, headers, "update your payment\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SPOOF") != null);
}

test "brand in lookalike sender domain does not bypass spoof detection" {
    const headers =
        "From: PayPal <billing@paypal-security.example>\n" ++
        "Subject: Account notice\nDate: d\nMessage-ID: <1@paypal-security.example>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "review account", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SPOOF") != null);
}

test "encoded brand in folded From header is still detected" {
    const headers =
        "From: =?UTF-8?B?UGF5UGFs?=\n" ++
        " <billing@unrelated.example>\n" ++
        "Subject: Account notice\nDate: d\nMessage-ID: <1@unrelated.example>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "review account", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SPOOF") != null);
}

test "legit brand mail from its own domain is not brand spoofing" {
    const headers =
        "From: Netflix <info@mailer.netflix.com>\n" ++
        "Subject: New shows this week\n" ++
        "Date: Mon, 29 Jun 2026 10:00:00 +0000\n" ++
        "Message-ID: <1@netflix.com>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "watch now\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SPOOF") == null);
}

test "authenticated parcel payment phishing lands in Junk" {
    const headers =
        "From: Customs Department <random@blueoceancorp.com.vn>\n" ++
        "To: victim@example.com\n" ++
        "Subject: Shipment held - fee required\n" ++
        "Date: Thu, 9 Jul 2026 12:38:39 +0700\n" ++
        "Message-ID: <1@blueoceancorp.com.vn>";
    const body =
        "DHL Express Shipment Release Information. We received the customs documentation. " ++
        "A fee must be paid before final delivery. Total amount due $3.35. " ++
        "Status: Awaiting payment at the local facility. Make payment to complete the process.";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "CARRIER_PAYMENT_PHISH") != null);
    try std.testing.expectEqual(Disposition.junk, r.disposition);
}

test "legitimate carrier tracking notice is not parcel payment phishing" {
    const headers =
        "From: Shop <shipping@trusted-shop.example>\n" ++
        "To: customer@example.com\n" ++
        "Subject: Your order shipped\nDate: d\nMessage-ID: <1@trusted-shop.example>";
    const body = "DHL has your parcel. Track the shipment for the expected final delivery date.";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "CARRIER_PAYMENT_PHISH") == null);
    try std.testing.expectEqual(Disposition.accept, r.disposition);
}

test "legitimate carrier payment mail from carrier domain is not impersonation" {
    const headers =
        "From: DHL <billing@dhl.com>\nTo: customer@example.com\n" ++
        "Subject: Customs fee required\nDate: d\nMessage-ID: <1@dhl.com>";
    const body = "DHL shipment release: customs fee required, amount due, make payment.";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "CARRIER_PAYMENT_PHISH") == null);
    try std.testing.expectEqual(Disposition.accept, r.disposition);
}

test "UPS is matched as a word and not inside groups" {
    const headers =
        "From: Community <hello@community.example>\nTo: a@b\n" ++
        "Subject: Local groups\nDate: d\nMessage-ID: <1@community.example>";
    const body = "Our community groups discussed shipment release and amount due, then make payment.";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "CARRIER_PAYMENT_PHISH") == null);
}

test "folded subject is unfolded before scoring" {
    const headers =
        "From: x@promo.example\nTo: a@b\n" ++
        "Subject: Shipment held -\n\tfee required\n" ++
        "Date: d\nMessage-ID: <1@promo.example>";
    const body = "DHL shipment release, amount due, awaiting payment at the local facility.";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "CARRIER_PAYMENT_PHISH") != null);
}

test "content padded beyond eight KiB is still scanned" {
    const headers =
        "From: x@promo.example\nTo: a@b\nSubject: hello\nDate: d\nMessage-ID: <1@promo.example>";
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(std.testing.allocator);
    try body.appendNTimes(std.testing.allocator, 'x', 9000);
    try body.appendSlice(std.testing.allocator, " DHL shipment release fee required amount due awaiting payment");
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body.items, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "CARRIER_PAYMENT_PHISH") != null);
}

test "uppercase URL schemes count toward link farm" {
    const headers = "From: x@y.example\nSubject: links\nDate: d\nMessage-ID: <1@y>";
    const body = "HTTPS://a.test HTTPS://b.test HTTPS://c.test HTTPS://d.test HTTPS://e.test " ++
        "HTTPS://f.test HTTPS://g.test HTTPS://h.test HTTPS://i.test HTTPS://j.test " ++
        "HTTPS://k.test HTTPS://l.test HTTPS://m.test HTTPS://n.test HTTPS://o.test " ++
        "HTTPS://p.test HTTPS://q.test HTTPS://r.test HTTPS://s.test HTTPS://t.test";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "MANY_URLS") != null);
}

test "real-world app-dev cold outreach (QP, outlook freemail) lands in Junk" {
    // Reconstruction of a live miss: scored 1.5 (HTML_HIDDEN_TEXT only)
    // before the outreach/app-dev rules and QP decoding existed.
    const headers =
        "From: Ekta Pandey <ektapandey856@outlook.com>\n" ++
        "To: <info@example.com>\n" ++
        "Subject: Building a new app !!\n" ++
        "Date: Sat, 4 Jul 2026 05:11:19 +0000\n" ++
        "Message-ID: <CH2PR04MB7112@outlook.com>";
    const body =
        "Content-Type: text/plain; charset=\"Windows-1252\"\r\n" ++
        "Content-Transfer-Encoding: quoted-printable\r\n" ++
        "\r\n" ++
        "Hello,\r\n" ++
        "Just checking =97 are you interested in building a mobile app?\r\n" ++
        "If yes, I can send you:\r\n" ++
        "  *   Estimated cost\r\n" ++
        "  *   Timeline\r\n" ++
        "  *   Feature suggestions\r\n" ++
        "Let me know, and I=92ll share the details.\r\n" ++
        "Regards,\r\n" ++
        "Business Development Manager\r\n" ++
        "\r\n" ++
        "<style type=3D\"text/css\" style=3D\"display:none;\"> P {margin-top:0;} </style>\r\n";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "OUTREACH_PITCH") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SEO_SOLICITATION") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "FREEMAIL_OUTREACH") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SUBJ_EXCLAIM") != null);
    try std.testing.expectEqual(Disposition.junk, r.disposition);
}

test "QP soft line break cannot split a phrase" {
    const headers = "From: x@gmail.com\nTo: a@b\nSubject: hi\nDate: d\nMessage-ID: <1@g>";
    const body = "we do mobile app devel=\r\nopment and website des=\nign for you";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SEO_SOLICITATION") != null);
}

test "base64-encoded MIME part cannot hide the pitch" {
    // "Are you interested in seo services? I can send you our price list on whatsapp"
    const b64 = "QXJlIHlvdSBpbnRlcmVzdGVkIGluIHNlbyBzZXJ2aWNlcz8gSSBjYW4gc2VuZCB5b3Ugb3VyIHByaWNlIGxpc3Qgb24gd2hhdHNhcHA=";
    const headers = "From: x@gmail.com\nTo: a@b\nSubject: hello\nDate: d\nMessage-ID: <1@g>" ++
        "\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=boundary42";
    const body =
        "--boundary42\r\n" ++
        "Content-Type: text/html; charset=utf-8\r\n" ++
        "Content-Transfer-Encoding: base64\r\n" ++
        "\r\n" ++
        b64 ++ "\r\n" ++
        "--boundary42--\r\n";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SEO_SOLICITATION") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "CONTACT_HARVEST") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "OUTREACH_PITCH") != null);
}

test "a benign first base64 part cannot hide spam in a later part" {
    const headers = "From: x@gmail.com\nTo: a@b\nSubject: hello\nDate: d\nMessage-ID: <1@g>" ++
        "\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b";
    const body =
        "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n" ++
        "SGVsbG8sIHRoaXMgaXMgYSBub3JtYWwgYWx0ZXJuYXRpdmUu\r\n" ++
        "--b\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n" ++
        "c2VvIHNlcnZpY2VzIG1vYmlsZSBhcHAgZGV2ZWxvcG1lbnQgcHJpY2UgbGlzdCB3aGF0c2FwcA==\r\n--b--\r\n";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SEO_SOLICITATION") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "CONTACT_HARVEST") != null);
}

test "URLs in a base64 MIME part count toward link farm" {
    const headers = "From: x@y.example\nSubject: links\nDate: d\nMessage-ID: <1@y>" ++
        "\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b";
    const body =
        "--b\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n" ++
        "aHR0cHM6Ly9hLnRlc3QgaHR0cHM6Ly9iLnRlc3QgaHR0cHM6Ly9jLnRlc3QgaHR0cHM6Ly9kLnRlc3QgaHR0cHM6Ly9lLnRlc3QgaHR0cHM6Ly9mLnRlc3QgaHR0cHM6Ly9nLnRlc3QgaHR0cHM6Ly9oLnRlc3QgaHR0cHM6Ly9pLnRlc3QgaHR0cHM6Ly9qLnRlc3QgaHR0cHM6Ly9rLnRlc3QgaHR0cHM6Ly9sLnRlc3QgaHR0cHM6Ly9tLnRlc3QgaHR0cHM6Ly9uLnRlc3QgaHR0cHM6Ly9vLnRlc3QgaHR0cHM6Ly9wLnRlc3QgaHR0cHM6Ly9xLnRlc3QgaHR0cHM6Ly9yLnRlc3QgaHR0cHM6Ly9zLnRlc3QgaHR0cHM6Ly90LnRlc3Q=\r\n--b--\r\n";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "MANY_URLS") != null);
}

const encoded_mime_test_headers =
    "From: Example <person@example.org>\nTo: recipient@example.com\nSubject: A note\n" ++
    "Date: Sun, 22 Nov 2026 12:00:00 +0000\nMessage-ID: <tests@example.org>\n" ++
    "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=outer";
const encoded_mime_test_pitch = "Are you interested in seo services?";
const encoded_mime_test_base64 = "QXJlIHlvdSBpbnRlcmVzdGVkIGluIHNlbyBzZXJ2aWNlcz8=";

test "MIME scoring finds a bare LF encoded part beyond the old part cap" {
    var payload: [6300 + encoded_mime_test_pitch.len]u8 = @splat(' ');
    @memcpy(payload[6300..], encoded_mime_test_pitch);
    var encoded_buffer: [std.base64.standard.Encoder.calcSize(payload.len)]u8 = undefined;
    const encoded = std.base64.standard.Encoder.encode(&encoded_buffer, &payload);
    var message: std.ArrayList(u8) = .empty;
    defer message.deinit(std.testing.allocator);
    try message.appendSlice(std.testing.allocator, "--outer\nContent-Type: text/html\nContent-Transfer-Encoding: base64\n\n");
    var offset: usize = 0;
    while (offset < encoded.len) {
        const end = @min(offset + 76, encoded.len);
        try message.appendSlice(std.testing.allocator, encoded[offset..end]);
        try message.append(std.testing.allocator, '\n');
        offset = end;
    }
    try message.appendSlice(std.testing.allocator, "--outer--\n");
    const report = evaluate(.{ .spf = .pass }, encoded_mime_test_headers, message.items, .{});
    try std.testing.expect(std.mem.indexOf(u8, report.tests(), "SEO_SOLICITATION") != null);
}

test "MIME scoring unfolds the transfer encoding of a nested HTML part" {
    const body = "--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n" ++
        "--inner\r\nContent-Type: text/html\r\nContent-Transfer-Encoding:\r\n\tbase64\r\n\r\n" ++
        encoded_mime_test_base64 ++ "\r\n--inner--\r\n--outer--\r\n";
    const report = evaluate(.{ .spf = .pass }, encoded_mime_test_headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, report.tests(), "SEO_SOLICITATION") != null);
}

test "MIME scoring accepts a mixed-case transfer field with legacy whitespace before the colon" {
    const body = "--outer\r\ncOnTeNt-TyPe: TeXt/HtMl\r\ncOnTeNt-TrAnSfEr-EnCoDiNg\t: bAsE64\r\n\r\n" ++
        encoded_mime_test_base64 ++ "\r\n--outer--\r\n";
    const report = evaluate(.{ .spf = .pass }, encoded_mime_test_headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, report.tests(), "SEO_SOLICITATION") != null);
}

test "MIME scoring keeps the base64 budget separate from quoted printable text" {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(std.testing.allocator);
    const a = std.testing.allocator;
    try body.appendSlice(a, "--outer\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n");
    for (0..200) |_| try body.appendSlice(a, "A routine and unrelated first part. It continues onto another line.\n");
    try body.appendSlice(a, "--outer\nContent-Type: text/html\nContent-Transfer-Encoding: base64\n\n" ++
        encoded_mime_test_base64 ++ "\n--outer--\n");
    const report = evaluate(.{ .spf = .pass }, encoded_mime_test_headers, body.items, .{});
    try std.testing.expect(std.mem.indexOf(u8, report.tests(), "SEO_SOLICITATION") != null);
}

test "MIME scoring projects folded quoted printable text through the walker" {
    const body = "--outer\nContent-Type: text/html\nContent-Transfer-Encoding:\n\tquoted-printable\n\n" ++
        "<p>Are you interested in seo ser=\nvices?</p>\n--outer--\n";
    var b64: [decoded_mime_limit]u8 = undefined;
    var qp: [body_scan_limit]u8 = undefined;
    const projection = scanMimeText(encoded_mime_test_headers, body, &b64, &qp);
    try std.testing.expectEqualStrings("", projection.base64_text);
    try std.testing.expect(std.mem.indexOf(u8, qp[0..projection.qp_len], encoded_mime_test_pitch) != null);
}

test "MIME scoring does not decode binary attachments or count quoted printable links twice" {
    const body = "--outer\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n" ++
        encoded_mime_test_base64 ++ "\r\n" ++
        "--outer\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" ++
        "http://example.org/1=20http://example.org/2=20http://example.org/3\r\n" ++
        "http://example.org/4=20http://example.org/5=20http://example.org/6\r\n" ++
        "http://example.org/7=20http://example.org/8=20http://example.org/9\r\n" ++
        "http://example.org/10\r\n--outer--\r\n";
    const report = evaluate(.{ .spf = .pass }, encoded_mime_test_headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, report.tests(), "SEO_SOLICITATION") == null);
    try std.testing.expect(std.mem.indexOf(u8, report.tests(), "MANY_URLS") == null);
}

test "encoded-word subject is decoded before subject heuristics" {
    // =?UTF-8?B?...?= of "WIN A FREE IPHONE RIGHT NOW!!"
    const headers =
        "From: x@promo.example\nTo: a@b\n" ++
        "Subject: =?UTF-8?B?V0lOIEEgRlJFRSBJUEhPTkUgUklHSFQgTk9XISE=?=\n" ++
        "Date: d\nMessage-ID: <1@p>";
    const r = evaluate(.{ .spf = .pass }, headers, "", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SUBJ_ALL_CAPS") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SUBJ_EXCLAIM") != null);
}

test "html entities cannot split a phrase" {
    const headers = "From: x@gmail.com\nTo: a@b\nSubject: hi\nDate: d\nMessage-ID: <1@g>";
    const body = "<div>we offer mobile&nbsp;app development at an affordable&nbsp;price</div>";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SEO_SOLICITATION") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "OUTREACH_PITCH") != null);
}

test "numeric HTML entities cannot split a phrase" {
    const headers = "From: x@gmail.com\nTo: a@b\nSubject: hi\nDate: d\nMessage-ID: <1@g>";
    const body = "we offer mobile&#32;app development and seo&#x20;services";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SEO_SOLICITATION") != null);
}

test "zero-width Unicode cannot split a phrase" {
    const headers = "From: x@gmail.com\nTo: a@b\nSubject: hi\nDate: d\nMessage-ID: <1@g>";
    const body = "we offer mobile\xE2\x80\x8B app development and seo ser&#8203;vices";
    const r = evaluate(.{ .spf = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SEO_SOLICITATION") != null);
}

test "long subject is not truncated at 512 bytes" {
    var headers: std.ArrayList(u8) = .empty;
    defer headers.deinit(std.testing.allocator);
    try headers.appendSlice(std.testing.allocator, "From: x@y.example\nSubject: ");
    try headers.appendNTimes(std.testing.allocator, 'x', 600);
    try headers.appendSlice(std.testing.allocator, " viagra\nDate: d\nMessage-ID: <1@y>");
    const r = evaluate(.{ .spf = .pass }, headers.items, "", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SPAM_PHRASES") != null);
}

test "undisclosed recipients is flagged" {
    const headers = "From: x@y.example\nTo: undisclosed-recipients:;\nSubject: hi\nDate: d\nMessage-ID: <1@y>";
    const r = evaluate(.{ .spf = .pass }, headers, "hello\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "UNDISCLOSED_RCPTS") != null);
}

test "friendly mail using one outreach phrase is not junked" {
    const headers =
        "From: Sam <sam@gmail.com>\nTo: info@example.com\n" ++
        "Subject: coffee next week?\nDate: d\nMessage-ID: <7@g>";
    const body = "Hey! We met at the conference last month — are you interested in grabbing coffee next week?";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expectEqual(Disposition.accept, r.disposition);
}

test "personal testimony from a free provider is not junked" {
    const headers =
        "From: A Witness <witness2024@gmail.com>\nTo: info@example.com\n" ++
        "Subject: my experience\nDate: d\nMessage-ID: <8@g>";
    const body = "Hi, I found your site. I worked there in 2024 and experienced " ++
        "similar treatment. I can share more details if that helps — let me know how.";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expectEqual(Disposition.accept, r.disposition);
    try std.testing.expectEqual(@as(f32, 0), r.score);
}

test "a single website mention from gmail does not junk legit mail" {
    const headers =
        "From: Jamie <jamie@gmail.com>\n" ++
        "Subject: question about your site\n" ++
        "Date: Mon, 29 Jun 2026 10:00:00 +0000\n" ++
        "Message-ID: <9@gmail.com>";
    const body = "Hi, I noticed a broken link on your existing website's contact page. Thought you'd want to know.";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expectEqual(Disposition.accept, r.disposition);
}

test "authenticated registrar-expiry phishing is rejected" {
    // Real message (2026-08-19): a compromised but fully SPF/DKIM/DMARC-passing
    // domain wearing Porkbun's identity. Every legacy rule scored it 0.0.
    const headers =
        "From: Your domain has expired <info@bebarefoot.cz>\n" ++
        "To: hi@stacksjs.com\n" ++
        "Subject: Porkbun\n" ++
        "Date: Wed, 19 Aug 2026 14:48:01 +0000\n" ++
        "Message-ID: <0@bebarefoot.cz>";
    const body =
        "<p><strong>Your domain has expired</strong></p>" ++
        "<p>The following Porkbun Domain expired on 22.08.2026:<br>" ++
        "Domain Name: stacksjs.com<br>Expiration Date: 22.08.2026<br>" ++
        "To get your domain back online, please visit the " ++
        "<a href=\"https://porkbun.com/panel\">Domains panel</a> of your Porkbun site.</p>" ++
        "<p><a href=\"https://sslporkbunvalid.ros-ohrana.ru/\">RENEW DOMAIN</a></p>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DISPLAY_NAME_LURE") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_LINK_MISMATCH") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SUBJECT_SPOOF") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "EXPIRY_BRAND_PHISH") != null);
    try std.testing.expectEqual(Disposition.reject, r.disposition);
}

test "a registrar's own expiry notice is not phishing" {
    const headers =
        "From: Porkbun Support <support@porkbun.com>\n" ++
        "Subject: Porkbun: your domain expires soon\n" ++
        "Date: Wed, 19 Aug 2026 14:48:01 +0000\n" ++
        "Message-ID: <1@porkbun.com>";
    const body =
        "<p>Your domain expires on 22.08.2026. " ++
        "<a href=\"https://porkbun.com/renew\">Renew</a> to keep it online.</p>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expectEqual(Disposition.accept, r.disposition);
    try std.testing.expectEqual(@as(f32, 0), r.score);
}

test "brand in a link path is not a link mismatch" {
    // Legitimate social links ("twitter.com/Porkbun") must not fire the rule —
    // only the hostname is inspected.
    const headers =
        "From: Newsletter <news@example.com>\n" ++
        "Subject: Weekly roundup\nDate: d\nMessage-ID: <2@example.com>";
    const body = "<a href=\"https://twitter.com/Porkbun\">us</a> " ++
        "<a href=\"https://www.facebook.com/PorkbunLLC/\">fb</a>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_LINK_MISMATCH") == null);
}

test "brand subdomain of its own domain is not a link mismatch" {
    const headers =
        "From: Cloudflare <noreply@notify.cloudflare.com>\n" ++
        "Subject: [Action required] Verify your email address\nDate: d\nMessage-ID: <3@cloudflare.com>";
    const body = "<a href=\"https://dash.cloudflare.com/verify\">Verify</a>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expectEqual(Disposition.accept, r.disposition);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_LINK_MISMATCH") == null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SPOOF") == null);
}

test "a brand substring inside an unrelated host is not scanned" {
    // "apple" and "amazon" are excluded from the hostname substring scan
    // precisely so `pineapple.example` and `amazonia.example` stay clean.
    const headers =
        "From: Grocer <hi@example.com>\n" ++
        "Subject: Fruit delivery\nDate: d\nMessage-ID: <4@example.com>";
    const body = "<a href=\"https://pineapple-farms.example/order\">order</a>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_LINK_MISMATCH") == null);
}

test "brand leading the subject with a separator is an identity claim" {
    const headers =
        "From: \"SUPPORT\" <u9qun8zq@uep.io>\n" ++
        "Subject: MetaMask: Action Required\nDate: d\nMessage-ID: <5@uep.io>";
    const r = evaluate(.{ .spf = .none, .dkim = .none, .dmarc = .none }, headers, "confirm your email\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SUBJECT_SPOOF") != null);
}

test "brand mentioned mid-subject is ordinary correspondence" {
    const headers =
        "From: Sam <sam@example.com>\n" ++
        "Subject: Re: your Apple Developer agreement\nDate: d\nMessage-ID: <6@example.com>\n" ++
        "In-Reply-To: <prev@example.com>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "signed it, thanks\n", .{});
    try std.testing.expectEqual(Disposition.accept, r.disposition);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SUBJECT_SPOOF") == null);
}

test "display name carrying the alarm instead of an identity is flagged" {
    const headers =
        "From: \"Payment Failed\" <billing@unrelated.example>\n" ++
        "Subject: Notice\nDate: d\nMessage-ID: <7@unrelated.example>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "see attached\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DISPLAY_NAME_LURE") != null);
}

test "an ordinary display name is not a lure" {
    const headers =
        "From: Turo Support <support@turo.com>\n" ++
        "Subject: Your support call\nDate: d\nMessage-ID: <8@turo.com>\n" ++
        "In-Reply-To: <prev@turo.com>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "thanks for calling\n", .{});
    try std.testing.expectEqual(@as(f32, 0), r.score);
}

test "sender in a reserved TLD is flagged" {
    const headers =
        "From: Your domain has expired <contact@dcitsaqgvi.local>\n" ++
        "Subject: Notice\nDate: d\nMessage-ID: <9@dcitsaqgvi.local>";
    const r = evaluate(.{ .spf = .temperror, .dkim = .neutral, .dmarc = .temperror }, headers, "hello\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SENDER_BOGUS_TLD") != null);
}

test "a real TLD is not a reserved TLD" {
    const headers =
        "From: Alice <alice@localhost-services.com>\n" ++
        "Subject: Hi\nDate: d\nMessage-ID: <10@localhost-services.com>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "hello\n", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SENDER_BOGUS_TLD") == null);
}

test "base64 body cannot hide a brand link mismatch" {
    const headers =
        "From: Your domain has expired <info@compromised.example>\n" ++
        "Subject: Namecheap\nDate: d\nMessage-ID: <11@compromised.example>\n" ++
        "Content-Type: multipart/alternative; boundary=\"b\"";
    const body =
        "--b\n" ++
        "Content-Type: text/html; charset=\"utf-8\"\n" ++
        "Content-Transfer-Encoding: base64\n" ++
        "\n" ++
        // "<a href=\"https://namecheap-renew.attacker.example/\">renew</a>"
        "PGEgaHJlZj0iaHR0cHM6Ly9uYW1lY2hlYXAtcmVuZXcuYXR0YWNrZXIuZXhhbXBsZS8iPnJlbmV3PC9hPg==\n" ++
        "--b--\n";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_LINK_MISMATCH") != null);
}

test "a single-part base64 body is decoded" {
    // No MIME parts at all: the message-level Content-Transfer-Encoding is
    // base64, so the whole body is one opaque run. Skipping MIME is the
    // cheapest way to blind a body scanner.
    const headers =
        "From: Your domain has expired <info@compromised.example>\n" ++
        "Subject: Porkbun\n" ++
        "Date: d\nMessage-ID: <12@compromised.example>\n" ++
        "MIME-Version: 1.0\n" ++
        "Content-Type: text/html; charset=\"utf-8\"\n" ++
        "Content-Transfer-Encoding: base64";
    // "<p>Your domain has expired. <a href=\"https://porkbun-renew.evil.example/\">Renew</a></p>"
    const body =
        "PHA+WW91ciBkb21haW4gaGFzIGV4cGlyZWQuIDxhIGhyZWY9Imh0dHBzOi8vcG9ya2J1bi1yZW5l\n" ++
        "dy5ldmlsLmV4YW1wbGUvIj5SZW5ldzwvYT48L3A+\n";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_LINK_MISMATCH") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "EXPIRY_BRAND_PHISH") != null);
    try std.testing.expectEqual(Disposition.reject, r.disposition);
}

test "DANGEROUS_ATTACHMENT catches quoted filenames with spaces and RFC 2231 continuations" {
    try std.testing.expect(hasDangerousAttachment("Content-Disposition: attachment; filename=\"my invoice.exe\"\n"));
    try std.testing.expect(!hasDangerousAttachment("Content-Disposition: attachment; filename=\"my invoice.pdf\"\n"));

    const headers =
        "From: sender@example.com\nSubject: Invoice\nDate: d\nMessage-ID: <13@example.com>\n" ++
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"b\"";
    const body =
        "--b\nContent-Type: application/octet-stream\n" ++
        "Content-Disposition: attachment; filename*0=\"my invoice\"; filename*1=\".exe\"\n\nMZ\n--b--\n";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DANGEROUS_ATTACHMENT") != null);
}

test "real-world chfbees Porkbun domain renewal notice with 10KB data-URI logo is rejected" {
    // Reproduces the live 0.0-scoring miss: RFC 2047 Q-encoded Subject,
    // SPF/DKIM/DMARC-passing compromised domain, base64 HTML with a 10 KiB
    // embedded data:image logo before the visible text, Google redirector CTA,
    // and Support: support@porkbun.com / &copy; 2026 Porkbun LLC footer.
    const a = std.testing.allocator;
    var html: std.ArrayList(u8) = .empty;
    defer html.deinit(a);
    try html.appendSlice(a, "<!DOCTYPE html><html><head><title>Your domain stacksjs.com expires in 2 days</title></head><body><img src=\"data:image/jpeg;base64,");
    try html.appendNTimes(a, 'A', 10240);
    try html.appendSlice(a, "\"><p>Your domain stacksjs.com is expiring in 2 days. Please renew it on time to keep your website and email services active.</p>" ++
        "<a href=\"https://notifications.googleapis.com/email/redirect?t=abc\">Renew Domain</a>" ++
        "<p>Support: support@porkbun.com &copy; 2026 Porkbun LLC</p></body></html>");

    const enc_len = std.base64.standard.Encoder.calcSize(html.items.len);
    const enc = try a.alloc(u8, enc_len);
    defer a.free(enc);
    _ = std.base64.standard.Encoder.encode(enc, html.items);

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(a);
    try body.appendSlice(a, "--b836\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
    try body.appendSlice(a, enc);
    try body.appendSlice(a, "\r\n--b836--\r\n");

    const headers =
        "From: service <serviceprkllc@chfbees.com.au>\n" ++
        "To: hi@stacksjs.com\n" ++
        "Subject: =?utf-8?q?Domain_renewal_notice_for_stacksjs=2Ecom?=\n" ++
        "Date: Mon, 28 Dec 2026 23:59:07 +0800\n" ++
        "Message-ID: <1@chfbees.com.au>\n" ++
        "MIME-Version: 1.0\n" ++
        "Content-Type: multipart/alternative; boundary=\"b836\"";
    const r = evaluate(.{
        .spf = .pass,
        .dkim = .pass,
        .dmarc = .pass,
        .recipient_domain = "stacksjs.com",
    }, headers, body.items, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DOMAIN_RENEWAL_PHISH") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BODY_BRAND_IDENTITY_SPOOF") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "SUPPORT_MAILTO_MISMATCH") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "PHISH_OPEN_REDIRECTOR") != null);
    try std.testing.expectEqual(Disposition.reject, r.disposition);
}

test "real-world Porkbun billing scam on compromised WordPress site is rejected" {
    const headers =
        "From: \"Billing Department\" <noreply@notif.omst.it>\n" ++
        "To: hi@stacksjs.com\n" ++
        "Subject: Please Update Your Billing Information\n" ++
        "Date: Sat, 26 Dec 2026 02:51:50 +0100\n" ++
        "Message-ID: <1@notif.omst.it>\n" ++
        "Content-Type: text/html\n" ++
        "Content-Transfer-Encoding: quoted-printable";
    const body =
        "<html><head><title>Porkbun - Action Required: Payment Method Issue</title></head>" ++
        "<body><p>Your payment method could not be processed. Please update your billing information " ++
        "to keep your domains active.</p>" ++
        "<a href=3D\"https://link.vogadona.com/wp-content/themes/cartheme/\">Update Billing</a>" ++
        "<a href=3D\"mailto:support@porkbun.com\">support@porkbun.com</a></body></html>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BODY_BRAND_IDENTITY_SPOOF") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "PHISH_URL_COMPROMISED") != null);
    try std.testing.expectEqual(Disposition.reject, r.disposition);
}

test "real-world brandless domain service suspension scam lands in Junk without DNSBL" {
    const headers =
        "From: Billing Team <contact@maggi-mariano.it>\n" ++
        "To: chris@stacksjs.com\n" ++
        "Subject: Payment Needed to Restore Your Domain localtunnel.dev\n" ++
        "Date: Mon, 07 Dec 2026 14:31:33 +0000\n" ++
        "Message-ID: <1@maggi-mariano.it>";
    const body =
        "<html><body><img src=\"data:image/png;base64,iVBORw0KGgo=\">" ++
        "<p>Domain Service Suspension: localtunnel.dev has been suspended because an invoice " ++
        "associated with your account remains unpaid and is now overdue. Please settle the " ++
        "outstanding balance within three days. Settle Payment.</p></body></html>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DOMAIN_RENEWAL_PHISH") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DATA_URI_LOGO_LURE") != null);
    try std.testing.expectEqual(Disposition.junk, r.disposition);
}

test "direct From spoof of Porkbun with DMARC fail p=reject is rejected" {
    const headers =
        "From: Porkbun <support@porkbun.com>\n" ++
        "To: chris@stacksjs.com\n" ++
        "Subject: Domain renewal notice for stacksjs.com\n" ++
        "Date: Mon, 28 Dec 2026 10:00:00 +0000\n" ++
        "Message-ID: <1@attacker.example>";
    const r = evaluate(.{
        .spf = .pass,
        .dkim = .pass,
        .dmarc = .fail,
        .dmarc_policy = .reject,
    }, headers, "Please renew your domain now.", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "DMARC_FAIL_REJECT") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SPOOF") != null);
    try std.testing.expectEqual(Disposition.reject, r.disposition);
}

test "RFC 5322 comment in From cannot spoof domain exemption" {
    const headers =
        "From: \"Porkbun\" <scam@evil.example> (support@porkbun.com)\n" ++
        "Subject: Notice\nDate: d\nMessage-ID: <1@evil.example>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "hello", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SPOOF") != null);
    try std.testing.expectEqual(Disposition.junk, r.disposition);
}

test "adjacent RFC 2047 encoded words collapse whitespace per RFC 2047" {
    // "Pork" + "bun"
    const headers =
        "From: =?UTF-8?B?UG9yaw==?= =?UTF-8?B?YnVu?= <billing@unrelated.example>\n" ++
        "Subject: Account notice\nDate: d\nMessage-ID: <1@unrelated.example>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "review", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "BRAND_SPOOF") != null);
}

test "visible URL mismatch and multi-From headers are caught" {
    const headers =
        "From: Alice <alice@example.com>\n" ++
        "From: Spoof <spoof@porkbun.com>\n" ++
        "Subject: Check this\nDate: d\nMessage-ID: <1@example.com>";
    const body = "<a href=\"https://evil.example/steal\">https://porkbun.com/login</a>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, body, .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "MULTI_FROM_HEADER") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "VISIBLE_URL_MISMATCH") != null);
}

test "freemail Reply-To on corporate From is flagged even with DMARC pass" {
    const headers =
        "From: CFO <cfo@partner-corp.example>\n" ++
        "Reply-To: CFO <cfo.urgent@gmail.com>\n" ++
        "Subject: Quick favor\nDate: d\nMessage-ID: <1@partner-corp.example>";
    const r = evaluate(.{ .spf = .pass, .dkim = .pass, .dmarc = .pass }, headers, "are you at your desk?", .{});
    try std.testing.expect(std.mem.indexOf(u8, r.tests(), "REPLYTO_FREEMAIL_MISMATCH") != null);
}

test "legitimate GitHub token expiry and Cloudflare alerts score zero" {
    const gh_headers =
        "From: GitHub <noreply@github.com>\n" ++
        "To: chris@stacksjs.com\n" ++
        "Subject: [GitHub] Your fine-grained personal access token is about to expire\n" ++
        "Date: Mon, 28 Dec 2026 10:00:00 +0000\n" ++
        "Message-ID: <1@github.com>";
    const gh = evaluate(.{
        .spf = .pass,
        .dkim = .pass,
        .dmarc = .pass,
        .recipient_domain = "stacksjs.com",
    }, gh_headers, "Your personal access token expires in 7 days. Regenerate it at https://github.com/settings/tokens", .{});
    try std.testing.expectEqual(@as(f32, 0), gh.score);
    try std.testing.expectEqual(Disposition.accept, gh.disposition);

    const cf_headers =
        "From: Cloudflare <noreply@notify.cloudflare.com>\n" ++
        "To: chris@stacksjs.com\n" ++
        "Subject: [Alert] KV daily operation limit 50% reached\n" ++
        "Date: Mon, 28 Dec 2026 10:00:00 +0000\n" ++
        "Message-ID: <1@notify.cloudflare.com>";
    const cf = evaluate(.{
        .spf = .pass,
        .dkim = .pass,
        .dmarc = .pass,
        .recipient_domain = "stacksjs.com",
    }, cf_headers, "Your Cloudflare account reached 50% of its daily KV limit.", .{});
    try std.testing.expectEqual(@as(f32, 0), cf.score);
    try std.testing.expectEqual(Disposition.accept, cf.disposition);
}
