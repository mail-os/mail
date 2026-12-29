const std = @import("std");
const args = @import("args.zig");
const config_profiles = @import("config_profiles.zig");
const toml = @import("toml.zig");
const env = @import("env.zig");
const io_compat = @import("io_compat.zig");
const clamav = @import("../antispam/clamav.zig");
const mailbox_domains = @import("mailbox_domains.zig");

pub const ValidationError = error{
    InvalidPort,
    InvalidHost,
    InvalidHostname,
    InvalidMaxConnections,
    InvalidMaxMessageSize,
    InvalidMaxRecipients,
    InvalidTimeout,
    InvalidRateLimit,
    InvalidTLSConfiguration,
    InvalidWebhookConfiguration,
    InvalidClamAVConfiguration,
    TLSCertificateNotFound,
    TLSKeyNotFound,
    InvalidHostnameFormat,
    CatchAllNotLoopback,
    InvalidExactMailboxDomains,
};

pub const DeliveryMethod = enum {
    ses, // Relay through AWS SES (works when port 25 is blocked)
    direct, // Direct MX delivery (requires outbound port 25)
};

pub const Config = struct {
    host: []const u8,
    port: u16,
    max_connections: usize,
    enable_tls: bool,
    tls_cert_path: ?[]const u8,
    tls_key_path: ?[]const u8,
    enable_auth: bool,
    max_message_size: usize,

    // Timeout configuration with granularity
    timeout_seconds: u32, // General connection timeout
    data_timeout_seconds: u32, // Specific timeout for DATA command
    command_timeout_seconds: u32, // Timeout between commands
    greeting_timeout_seconds: u32, // Timeout for initial greeting

    rate_limit_per_ip: u32,
    rate_limit_per_user: u32,
    rate_limit_cleanup_interval: u64,
    max_recipients: usize,
    hostname: []const u8,
    /// Comma-separated list of additional domains this server delivers locally,
    /// beyond `hostname` and its parent domain. Lets one mail server host
    /// mailboxes for multiple domains (e.g. "example.org, another.com").
    extra_local_domains: ?[]const u8 = null,
    /// Hosted namespaces that require full addresses during delivery and login.
    /// Borrows the process environment so the policy stays fixed until restart.
    exact_mailbox_domains: ?[]const u8 = null,
    /// Comma-separated accounts that send on behalf of other domains: a
    /// sending service whose customers have each proved their domain to it.
    /// Such an account may author a message for an address that is not its
    /// own only when the message already carries a DKIM signature that
    /// verifies against a key published by that address's domain. Holding a
    /// key the domain publishes is the authorization; naming the account here
    /// only lets it present one. Empty by default: nobody relays.
    relay_accounts: ?[]const u8 = null,
    /// Trap mode: treat EVERY domain as local, so nothing is ever relayed and
    /// every message is delivered into a mailbox here.
    ///
    /// This is what a development mail catcher is. An application under test
    /// sends to whatever addresses its fixtures contain, and a server that
    /// answered "550 relay access denied" to all of them would be a trap that
    /// catches nothing — which is exactly what happens without this, because
    /// unauthenticated mail to a non-local domain is (correctly) refused.
    ///
    /// **Never enable this on a server reachable from the internet.** A machine
    /// that accepts mail for every domain and delivers it locally is an open
    /// relay's more embarrassing cousin: it does not forward the spam, it files
    /// it. `serve` refuses to start in this mode unless the listener is bound to
    /// a loopback address.
    catch_all: bool = false,
    /// The single mailbox a trap files everything into. See `catch_all`.
    ///
    /// One inbox, deliberately, and it is what makes a trap readable. Delivering
    /// by recipient would scatter a test run across a mailbox per address —
    /// and worse, collapse `someone@a.test` and `someone@b.test` into one
    /// anyway, because a recipient with no account is filed under its local
    /// part. A developer wants the list of what the app just sent, in one place.
    catch_all_mailbox: []const u8 = "dev",
    /// Domain appended to legacy bare usernames during authentication.
    /// Defaults to the parent of `hostname` (mail.example.com -> example.com).
    auth_default_domain: ?[]const u8 = null,
    webhook_url: ?[]const u8,
    webhook_enabled: bool,
    enable_dnsbl: bool,
    enable_greylist: bool,
    enable_tracing: bool,
    tracing_service_name: []const u8,
    enable_json_logging: bool,

    // Feature flags for new modules
    enable_dkim_rotation: bool = false,
    dkim_rotation_interval_days: u32 = 90,
    enable_sieve: bool = false,
    enable_dane: bool = false,
    enable_mta_sts: bool = false,
    enable_acme: bool = false,
    acme_email: ?[]const u8 = null,
    enable_tls_rpt: bool = false,
    enable_arc: bool = false,
    enable_bimi: bool = false,
    enable_list_unsubscribe: bool = false,
    list_unsubscribe_url: ?[]const u8 = null,
    enable_autoconfig: bool = false,
    enable_managesieve: bool = false,
    managesieve_port: u16 = 4190,
    enable_milter: bool = false,

    // Webmail HTTP API (browser client). Off by default; the listener is plain
    // HTTP intended for localhost/dev or behind TLS termination. See WEBMAIL.md.
    enable_webmail: bool = false,
    webmail_port: u16 = 8080,
    // Add Secure attribute to session cookies (disable for local plain-HTTP dev).
    webmail_secure_cookies: bool = true,
    /// Disable the dedicated HTTPS listener when a trusted local TLS gateway fronts it.
    webmail_tls: bool = true,
    webmail_attachment_max_file: usize = 20 * 1024 * 1024,
    webmail_attachment_max_total: usize = 20 * 1024 * 1024,
    webmail_attachment_max_count: usize = 20,
    webmail_undo_send_seconds: u32 = 10,
    webmail_external_senders_file: ?[]const u8 = null,

    // Require STARTTLS (or implicit TLS) before AUTH is offered/accepted.
    // Default off to avoid locking out existing plaintext-auth clients.
    require_tls_for_auth: bool = false,
    require_tls: bool = false,
    // Run inbound SPF/DKIM/DMARC/ARC checks and record Authentication-Results.
    antispam_check: bool = true,
    // When true, reject inbound mail that fails policy (DMARC reject). When
    // false (default), checks are advisory/log-only and never block mail.
    antispam_enforce: bool = false,

    /// Enabled by SMTP_CLAMAV_TRANSPORT. The address borrows the environment
    /// value until the daemon initializes its scanner and copies the address.
    clamav_scan: ?clamav.Config = null,

    // Content-based spam scoring. Combines SPF/DKIM/DMARC verdicts, DNSBL
    // listings, reverse-DNS/HELO sanity and message heuristics into a score.
    // Mail at/above `spam_junk_threshold` is filed into the Junk mailbox; mail
    // at/above `spam_reject_threshold` is rejected at SMTP time. Only applied to
    // unauthenticated inbound mail (our own authenticated users are never
    // scored). Adds X-Spam-Score / X-Spam-Status / X-Spam-Flag headers.
    spam_filter_enabled: bool = true,
    spam_junk_threshold: f32 = 5.0,
    spam_reject_threshold: f32 = 12.0,
    // Mailbox subfolder spam is delivered into (Maildir: mail/<user>/<folder>/).
    // null means the built-in default "Junk" (see junkFolder()).
    spam_junk_folder: ?[]const u8 = null,
    // Hard-reject (5xx) inbound mail from IPs on a DNS blocklist instead of just
    // scoring it toward Junk. Requires enable_dnsbl. Off by default because a
    // single rare false positive would bounce legitimate mail.
    dnsbl_reject: bool = false,

    // Outbound delivery method: "ses" (AWS SES relay), "direct" (direct MX delivery)
    delivery_method: DeliveryMethod = .ses,
    ses_region: []const u8 = default_ses_region,

    const default_ses_region: []const u8 = "us-east-1";

    /// Whether `domain` is delivered locally by this server. True for the
    /// configured hostname, its parent domain (mail.X -> X, never a bare TLD or
    /// public suffix), and any entry in `extra_local_domains`. Case-insensitive.
    pub fn isLocalDomain(self: Config, domain: []const u8) bool {
        const clean_domain = std.mem.trimEnd(u8, domain, ".");
        if (clean_domain.len == 0) return false;
        // Trap mode: everything is local, so the RCPT gate accepts every
        // recipient and delivery files every message into a mailbox rather than
        // queueing it for the outside world. One flag, checked in the one
        // function both of those decisions already go through.
        if (self.catch_all) return true;
        const clean_host = std.mem.trimEnd(u8, self.hostname, ".");
        if (std.ascii.eqlIgnoreCase(clean_domain, clean_host)) return true;
        if (std.mem.indexOfScalar(u8, clean_host, '.')) |dot_pos| {
            const parent = clean_host[dot_pos + 1 ..];
            // Only treat the parent as local when it has at least two labels
            // (e.g. mail.example.com -> example.com, never example.com -> com
            // or mail.co.uk -> co.uk).
            if (std.mem.indexOfScalar(u8, parent, '.') != null and
                !@import("../antispam/dmarc.zig").DMARCValidator.isMultiLabelPublicSuffix(parent) and
                std.ascii.eqlIgnoreCase(clean_domain, parent))
            {
                return true;
            }
        }
        return mailbox_domains.contains(self.extra_local_domains, clean_domain);
    }

    pub fn requiresFullMailbox(self: Config, address: []const u8) bool {
        return mailbox_domains.contains(self.exact_mailbox_domains, mailbox_domains.addressDomain(address) orelse return false);
    }

    /// Whether `account` is named in `relay_accounts`. Case-insensitive, and
    /// exact: an entry is a whole account name, never a domain or a pattern.
    pub fn isRelayAccount(self: Config, account: []const u8) bool {
        if (account.len == 0) return false;
        const list = self.relay_accounts orelse return false;
        var it = std.mem.splitScalar(u8, list, ',');
        while (it.next()) |raw| {
            const entry = std.mem.trim(u8, raw, " \t");
            if (entry.len > 0 and std.ascii.eqlIgnoreCase(account, entry)) return true;
        }
        return false;
    }

    /// Whether a bind address reaches only this machine.
    ///
    /// `localhost` is included because that is what people type, and it cannot
    /// resolve anywhere else in any configuration worth supporting.
    fn isLoopbackHost(host: []const u8) bool {
        if (std.mem.eql(u8, host, "127.0.0.1") or
            std.mem.eql(u8, host, "::1") or
            std.ascii.eqlIgnoreCase(host, "localhost"))
        {
            return true;
        }
        if (!std.mem.startsWith(u8, host, "127.")) return false;
        // Verify exact IPv4 127.x.y.z syntax so hostnames like 127.evil.com fail.
        var parts = std.mem.splitScalar(u8, host, '.');
        var count: usize = 0;
        while (parts.next()) |part| {
            if (part.len == 0 or part.len > 3) return false;
            _ = std.fmt.parseInt(u8, part, 10) catch return false;
            count += 1;
        }
        return count == 4;
    }

    /// Maildir subfolder that spam is delivered into. Defaults to "Junk".
    pub fn junkFolder(self: Config) []const u8 {
        const name = self.spam_junk_folder orelse return "Junk";
        if (name.len == 0 or name.len > 128 or std.mem.trim(u8, name, " ").len == 0) return "Junk";
        for (name) |byte| {
            if (!std.ascii.isAlphanumeric(byte) and byte != ' ' and byte != '_' and byte != '-') return "Junk";
        }
        for ([_][]const u8{
            "INBOX", "new",      "cur",     "tmp",       "Sent",   "Drafts", "Trash",   "Archive",    "Screening", "Declined", "Newsletters", "Receipts",
            "All",   "All Mail", "Starred", "Important", "Social", "Forums", "Updates", "Promotions", "Notes",
        }) |reserved| {
            if (std.ascii.eqlIgnoreCase(name, reserved)) return "Junk";
        }
        return name;
    }

    pub fn deinit(self: Config, allocator: std.mem.Allocator) void {
        allocator.free(self.tracing_service_name);
        allocator.free(self.host);
        allocator.free(self.hostname);
        if (self.ses_region.ptr != default_ses_region.ptr) allocator.free(self.ses_region);
        if (self.extra_local_domains) |v| allocator.free(v);
        if (self.relay_accounts) |v| allocator.free(v);
        if (self.auth_default_domain) |v| allocator.free(v);
        if (self.tls_cert_path) |path| allocator.free(path);
        if (self.tls_key_path) |path| allocator.free(path);
        if (self.webhook_url) |url| allocator.free(url);
        if (self.acme_email) |email| allocator.free(email);
        if (self.list_unsubscribe_url) |url| allocator.free(url);
        if (self.spam_junk_folder) |v| allocator.free(v);
        if (self.webmail_external_senders_file) |path| allocator.free(path);
    }

    /// Validates the configuration and returns detailed error messages
    pub fn validate(self: Config) ValidationError!void {
        if (self.clamav_scan) |scanner| {
            clamav.ClamAVScanner.validate(scanner) catch {
                std.debug.print("Configuration Error: Invalid SMTP ClamAV transport, timeout, or size limit\n", .{});
                return error.InvalidClamAVConfiguration;
            };
        }

        // Validate port range (0 for random port in testing, 1-65535 otherwise)
        // Port 0 is allowed and means the OS will assign a random available port
        _ = self.port; // Port 0 is valid for testing scenarios

        // Validate host is not empty
        if (self.host.len == 0) {
            std.debug.print("Configuration Error: Host cannot be empty\n", .{});
            return ValidationError.InvalidHost;
        }

        // Validate hostname is not empty and has valid format
        if (self.hostname.len == 0) {
            std.debug.print("Configuration Error: Hostname cannot be empty\n", .{});
            return ValidationError.InvalidHostname;
        }

        // A trap must never be reachable from anywhere but the machine running
        // it. `catch_all` accepts mail for every domain and files it locally, so
        // one bound to a public interface is a server that will happily receive
        // and store the internet's mail for anybody's domain. Refused at start
        // rather than logged: this is a mistake nobody notices from the outside.
        if (self.catch_all and !isLoopbackHost(self.host)) {
            std.debug.print(
                "Configuration Error: catch_all is on but the server binds {s}. " ++
                    "A catch-all accepts mail for every domain and must stay on 127.0.0.1 or ::1.\n",
                .{self.host},
            );
            return ValidationError.CatchAllNotLoopback;
        }

        if (self.exact_mailbox_domains) |list| {
            var domains = std.mem.splitScalar(u8, list, ',');
            while (domains.next()) |entry| {
                const domain = std.mem.trim(u8, entry, " \t");
                if (self.catch_all or !self.isLocalDomain(domain)) {
                    std.debug.print("Configuration Error: SMTP_EXACT_MAILBOX_DOMAINS requires local domains and catch-all mode off\n", .{});
                    return ValidationError.InvalidExactMailboxDomains;
                }
            }
        }

        // Basic hostname format validation (no spaces, basic characters)
        for (self.hostname) |c| {
            if (c == ' ' or c == '\t' or c == '\r' or c == '\n') {
                std.debug.print("Configuration Error: Hostname contains invalid whitespace characters\n", .{});
                return ValidationError.InvalidHostnameFormat;
            }
        }

        // Validate max_connections is reasonable (1-100000)
        if (self.max_connections == 0 or self.max_connections > 100000) {
            std.debug.print("Configuration Error: max_connections must be between 1 and 100000, got {d}\n", .{self.max_connections});
            return ValidationError.InvalidMaxConnections;
        }

        // Validate max_message_size is reasonable (1KB - 100MB)
        const min_message_size = 1024; // 1KB
        const max_message_size = 100 * 1024 * 1024; // 100MB
        if (self.max_message_size < min_message_size or self.max_message_size > max_message_size) {
            std.debug.print("Configuration Error: max_message_size must be between {d} and {d}, got {d}\n", .{ min_message_size, max_message_size, self.max_message_size });
            return ValidationError.InvalidMaxMessageSize;
        }

        // Validate max_recipients is reasonable (1-10000)
        if (self.max_recipients == 0 or self.max_recipients > 10000) {
            std.debug.print("Configuration Error: max_recipients must be between 1 and 10000, got {d}\n", .{self.max_recipients});
            return ValidationError.InvalidMaxRecipients;
        }

        // Validate timeout values (1 second - 1 hour)
        const min_timeout: u32 = 1;
        const max_timeout: u32 = 3600;

        if (self.timeout_seconds < min_timeout or self.timeout_seconds > max_timeout) {
            std.debug.print("Configuration Error: timeout_seconds must be between {d} and {d}, got {d}\n", .{ min_timeout, max_timeout, self.timeout_seconds });
            return ValidationError.InvalidTimeout;
        }

        if (self.data_timeout_seconds < min_timeout or self.data_timeout_seconds > max_timeout) {
            std.debug.print("Configuration Error: data_timeout_seconds must be between {d} and {d}, got {d}\n", .{ min_timeout, max_timeout, self.data_timeout_seconds });
            return ValidationError.InvalidTimeout;
        }

        if (self.command_timeout_seconds < min_timeout or self.command_timeout_seconds > max_timeout) {
            std.debug.print("Configuration Error: command_timeout_seconds must be between {d} and {d}, got {d}\n", .{ min_timeout, max_timeout, self.command_timeout_seconds });
            return ValidationError.InvalidTimeout;
        }

        if (self.greeting_timeout_seconds < min_timeout or self.greeting_timeout_seconds > max_timeout) {
            std.debug.print("Configuration Error: greeting_timeout_seconds must be between {d} and {d}, got {d}\n", .{ min_timeout, max_timeout, self.greeting_timeout_seconds });
            return ValidationError.InvalidTimeout;
        }

        // Validate rate limits (1-1000000 per hour)
        if (self.rate_limit_per_ip == 0 or self.rate_limit_per_ip > 1000000) {
            std.debug.print("Configuration Error: rate_limit_per_ip must be between 1 and 1000000, got {d}\n", .{self.rate_limit_per_ip});
            return ValidationError.InvalidRateLimit;
        }

        if (self.rate_limit_per_user == 0 or self.rate_limit_per_user > 1000000) {
            std.debug.print("Configuration Error: rate_limit_per_user must be between 1 and 1000000, got {d}\n", .{self.rate_limit_per_user});
            return ValidationError.InvalidRateLimit;
        }

        // Validate rate limit cleanup interval (60 seconds - 24 hours)
        const min_cleanup_interval: u64 = 60;
        const max_cleanup_interval: u64 = 86400;
        if (self.rate_limit_cleanup_interval < min_cleanup_interval or self.rate_limit_cleanup_interval > max_cleanup_interval) {
            std.debug.print("Configuration Error: rate_limit_cleanup_interval must be between {d} and {d}, got {d}\n", .{ min_cleanup_interval, max_cleanup_interval, self.rate_limit_cleanup_interval });
            return ValidationError.InvalidRateLimit;
        }

        // Validate TLS configuration
        if (self.enable_tls) {
            if (self.tls_cert_path == null) {
                std.debug.print("Configuration Error: TLS is enabled but tls_cert_path is not set\n", .{});
                return ValidationError.InvalidTLSConfiguration;
            }
            if (self.tls_key_path == null) {
                std.debug.print("Configuration Error: TLS is enabled but tls_key_path is not set\n", .{});
                return ValidationError.InvalidTLSConfiguration;
            }

            // Check if TLS certificate file exists
            if (self.tls_cert_path) |cert_path| {
                std.Io.Dir.cwd().access(io_compat.getIo(), cert_path, .{}) catch {
                    std.debug.print("Configuration Error: TLS certificate file not found: {s}\n", .{cert_path});
                    return ValidationError.TLSCertificateNotFound;
                };
            }

            // Check if TLS key file exists
            if (self.tls_key_path) |key_path| {
                std.Io.Dir.cwd().access(io_compat.getIo(), key_path, .{}) catch {
                    std.debug.print("Configuration Error: TLS key file not found: {s}\n", .{key_path});
                    return ValidationError.TLSKeyNotFound;
                };
            }
        }

        // Validate webhook configuration
        if (self.webhook_enabled) {
            if (self.webhook_url == null or self.webhook_url.?.len == 0) {
                std.debug.print("Configuration Error: Webhooks are enabled but webhook_url is not set\n", .{});
                return ValidationError.InvalidWebhookConfiguration;
            }

            // Basic URL validation (must start with http:// or https://)
            if (self.webhook_url) |url| {
                if (!std.mem.startsWith(u8, url, "http://") and !std.mem.startsWith(u8, url, "https://")) {
                    std.debug.print("Configuration Error: webhook_url must start with http:// or https://, got: {s}\n", .{url});
                    return ValidationError.InvalidWebhookConfiguration;
                }
            }
        }
    }
};

/// Standard configuration file locations (in order of priority)
const CONFIG_FILE_PATHS = [_][]const u8{
    "./config.toml",
    "./mail.toml",
    "/etc/mail/config.toml",
};

pub fn loadConfig(allocator: std.mem.Allocator, cli_args: args.Args) !Config {
    // Determine which profile to use (from env var or default to development)
    const profile = determineProfile();

    var cfg = try loadDefaultsFromProfile(allocator, profile);
    errdefer cfg.deinit(allocator);

    // Try to load from config file (CLI arg takes priority, then standard paths)
    if (cli_args.config_file) |config_path| {
        try applyConfigFile(allocator, &cfg, config_path);
    } else if (env.get("SMTP_CONFIG_FILE")) |config_path| {
        try applyConfigFile(allocator, &cfg, config_path);
    } else {
        // Try standard config file locations
        for (CONFIG_FILE_PATHS) |path| {
            if (applyConfigFile(allocator, &cfg, path)) {
                break;
            } else |_| {
                // File not found, try next location
                continue;
            }
        }
    }

    // Override with environment variables
    try applyEnvironmentVariables(allocator, &cfg);

    // Override with command-line arguments (highest priority)
    try applyCommandLineArgs(allocator, &cfg, cli_args);

    // Validate the final configuration
    if (env.get("SMTP_CLAMAV_TRANSPORT")) |value| {
        if (value.len > 0) cfg.clamav_scan = try loadClamAVConfig(value);
    }
    try cfg.validate();

    return cfg;
}

/// Determine which configuration profile to use
fn determineProfile() config_profiles.Profile {
    if (env.get("SMTP_PROFILE")) |profile_str| {
        if (config_profiles.Profile.fromString(profile_str)) |profile| {
            return profile;
        }
        // If invalid profile specified, log warning and use development
        std.debug.print("Warning: Invalid SMTP_PROFILE '{s}', using 'development'\n", .{profile_str});
    }
    // Default to development profile
    return .development;
}

/// Load configuration defaults from a profile
/// This is the single source of truth for all default values
fn loadDefaultsFromProfile(allocator: std.mem.Allocator, profile: config_profiles.Profile) !Config {
    const profile_config = config_profiles.getProfileConfig(profile);

    // Log which profile is being used
    std.debug.print("Using configuration profile: {s}\n", .{profile.toString()});

    const host = try allocator.dupe(u8, "0.0.0.0");
    errdefer allocator.free(host);
    const hostname = try allocator.dupe(u8, "localhost");
    errdefer allocator.free(hostname);
    const tracing_service_name = try allocator.dupe(u8, "mail");
    errdefer allocator.free(tracing_service_name);
    const ses_region = try allocator.dupe(u8, "us-east-1");
    errdefer allocator.free(ses_region);

    return Config{
        .host = host,
        .port = profile_config.smtp_port,
        .max_connections = @intCast(profile_config.max_connections),
        .enable_tls = profile_config.require_tls,
        .require_tls = profile_config.require_tls,
        .require_tls_for_auth = profile_config.require_tls,
        .tls_cert_path = null,
        .tls_key_path = null,
        .enable_auth = profile_config.require_auth,
        .max_message_size = profile_config.max_message_size,
        .timeout_seconds = profile_config.connection_timeout_seconds,
        .data_timeout_seconds = profile_config.connection_timeout_seconds * 2, // DATA needs longer timeout
        .command_timeout_seconds = profile_config.command_timeout_seconds,
        .greeting_timeout_seconds = 30, // Fixed at 30 seconds for all profiles
        .rate_limit_per_ip = profile_config.rate_limit_max_requests,
        .rate_limit_per_user = profile_config.rate_limit_max_per_user,
        .rate_limit_cleanup_interval = @as(u64, profile_config.rate_limit_window_seconds) * 60, // Convert to seconds
        .max_recipients = @intCast(profile_config.max_recipients),
        .hostname = hostname,
        .webhook_url = null,
        .webhook_enabled = false, // Only enable when URL is provided via env var
        .enable_dnsbl = true, // DNSBL feeds the spam score (safe: errors fail open)
        .enable_greylist = profile_config.enable_greylist,
        .enable_tracing = profile_config.enable_tracing,
        .tracing_service_name = tracing_service_name,
        .enable_json_logging = profile_config.enable_json_logging,
        .enable_dkim_rotation = false,
        .dkim_rotation_interval_days = 90,
        .enable_sieve = false,
        .enable_dane = false,
        .enable_mta_sts = false,
        .enable_acme = false,
        .acme_email = null,
        .enable_tls_rpt = false,
        .enable_arc = false,
        .enable_bimi = false,
        .enable_list_unsubscribe = false,
        .list_unsubscribe_url = null,
        .enable_autoconfig = false,
        .enable_managesieve = false,
        .managesieve_port = 4190,
        .enable_milter = false,
        .ses_region = ses_region,
    };
}

fn loadClamAVConfig(endpoint: []const u8) !clamav.Config {
    var scanner = clamav.Config{
        .transport = clamav.Transport.parse(endpoint) catch {
            std.debug.print("Configuration Error: SMTP_CLAMAV_TRANSPORT requires a Unix socket path or TCP IP:port\n", .{});
            return error.InvalidClamAVConfiguration;
        },
    };
    if (env.get("SMTP_CLAMAV_FAIL_MODE")) |value| {
        scanner.fail_mode = clamav.FailMode.parse(value) orelse {
            std.debug.print("Configuration Error: SMTP_CLAMAV_FAIL_MODE must be open or closed\n", .{});
            return error.InvalidClamAVConfiguration;
        };
    }
    scanner.connect_timeout_ms = try clamavOption(u32, "SMTP_CLAMAV_CONNECT_TIMEOUT_MS", scanner.connect_timeout_ms);
    scanner.timeout_ms = try clamavOption(u32, "SMTP_CLAMAV_TIMEOUT_MS", scanner.timeout_ms);
    scanner.max_stream_bytes = try clamavOption(usize, "SMTP_CLAMAV_MAX_STREAM_BYTES", scanner.max_stream_bytes);
    return scanner;
}

fn clamavOption(comptime T: type, name: [:0]const u8, default: T) !T {
    const value = env.get(name) orelse return default;
    return std.fmt.parseInt(T, value, 10) catch {
        std.debug.print("Configuration Error: {s} requires a positive integer\n", .{name});
        return error.InvalidClamAVConfiguration;
    };
}

fn replaceOwnedString(allocator: std.mem.Allocator, slot: *[]const u8, value: []const u8) !void {
    const dup = try allocator.dupe(u8, value);
    allocator.free(slot.*);
    slot.* = dup;
}

fn replaceOptionalString(allocator: std.mem.Allocator, slot: *?[]const u8, value: []const u8) !void {
    const dup = try allocator.dupe(u8, value);
    if (slot.*) |old| allocator.free(old);
    slot.* = dup;
}

fn applyEnvironmentVariables(allocator: std.mem.Allocator, cfg: *Config) !void {
    // SMTP_HOST
    if (env.get("SMTP_HOST")) |value| {
        try replaceOwnedString(allocator, &cfg.host, value);
    }

    // SMTP_PORT
    if (env.get("SMTP_PORT")) |value| {
        cfg.port = std.fmt.parseInt(u16, value, 10) catch cfg.port;
    }

    // SMTP_HOSTNAME
    if (env.get("SMTP_HOSTNAME")) |value| {
        try replaceOwnedString(allocator, &cfg.hostname, value);
    }

    // SMTP_LOCAL_DOMAINS — comma-separated additional local-delivery domains
    if (env.get("SMTP_LOCAL_DOMAINS")) |value| {
        try replaceOptionalString(allocator, &cfg.extra_local_domains, value);
    }

    if (env.get("SMTP_EXACT_MAILBOX_DOMAINS")) |value| {
        const entries = std.mem.trim(u8, value, " \t");
        cfg.exact_mailbox_domains = if (entries.len == 0) null else entries;
    }

    // SMTP_RELAY_ACCOUNTS — comma-separated accounts that may send for a
    // domain whose published DKIM key their message is signed with
    if (env.get("SMTP_RELAY_ACCOUNTS")) |value| {
        try replaceOptionalString(allocator, &cfg.relay_accounts, value);
    }

    // SMTP_AUTH_DEFAULT_DOMAIN - qualifies legacy bare mailbox usernames
    if (env.get("SMTP_AUTH_DEFAULT_DOMAIN")) |value| {
        try replaceOptionalString(allocator, &cfg.auth_default_domain, value);
    }

    // SMTP_MAX_CONNECTIONS
    if (env.get("SMTP_MAX_CONNECTIONS")) |value| {
        cfg.max_connections = std.fmt.parseInt(usize, value, 10) catch cfg.max_connections;
    }

    // SMTP_MAX_MESSAGE_SIZE
    if (env.get("SMTP_MAX_MESSAGE_SIZE")) |value| {
        cfg.max_message_size = std.fmt.parseInt(usize, value, 10) catch cfg.max_message_size;
    }

    // SMTP_MAX_RECIPIENTS
    if (env.get("SMTP_MAX_RECIPIENTS")) |value| {
        cfg.max_recipients = std.fmt.parseInt(usize, value, 10) catch cfg.max_recipients;
    }

    // SMTP_TIMEOUT_SECONDS (connection timeout)
    if (env.get("SMTP_TIMEOUT_SECONDS")) |value| {
        cfg.timeout_seconds = std.fmt.parseInt(u32, value, 10) catch cfg.timeout_seconds;
    }

    // SMTP_DATA_TIMEOUT_SECONDS (DATA command timeout)
    if (env.get("SMTP_DATA_TIMEOUT_SECONDS")) |value| {
        cfg.data_timeout_seconds = std.fmt.parseInt(u32, value, 10) catch cfg.data_timeout_seconds;
    }

    // SMTP_COMMAND_TIMEOUT_SECONDS (timeout between commands)
    if (env.get("SMTP_COMMAND_TIMEOUT_SECONDS")) |value| {
        cfg.command_timeout_seconds = std.fmt.parseInt(u32, value, 10) catch cfg.command_timeout_seconds;
    }

    // SMTP_GREETING_TIMEOUT_SECONDS (timeout for initial greeting)
    if (env.get("SMTP_GREETING_TIMEOUT_SECONDS")) |value| {
        cfg.greeting_timeout_seconds = std.fmt.parseInt(u32, value, 10) catch cfg.greeting_timeout_seconds;
    }

    // SMTP_ENABLE_TLS
    if (env.get("SMTP_ENABLE_TLS")) |value| {
        cfg.enable_tls = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_ENABLE_AUTH
    if (env.get("SMTP_ENABLE_AUTH")) |value| {
        cfg.enable_auth = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_ENABLE_DNSBL
    if (env.get("SMTP_CATCH_ALL")) |value| {
        cfg.catch_all = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_ENABLE_DNSBL")) |value| {
        cfg.enable_dnsbl = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    if (env.get("SMTP_REQUIRE_TLS")) |value| {
        cfg.require_tls = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_REQUIRE_TLS_FOR_AUTH
    if (env.get("SMTP_REQUIRE_TLS_FOR_AUTH")) |value| {
        cfg.require_tls_for_auth = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_ANTISPAM_CHECK (default true)
    if (env.get("SMTP_ANTISPAM_CHECK")) |value| {
        cfg.antispam_check = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_ANTISPAM_ENFORCE (default false = log-only)
    if (env.get("SMTP_ANTISPAM_ENFORCE")) |value| {
        cfg.antispam_enforce = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_ENABLE_GREYLIST
    if (env.get("SMTP_ENABLE_GREYLIST")) |value| {
        cfg.enable_greylist = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_SPAM_FILTER (default true) — content-based spam scoring + Junk foldering
    if (env.get("SMTP_SPAM_FILTER")) |value| {
        cfg.spam_filter_enabled = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_SPAM_JUNK_SCORE — score at/above which mail is filed into Junk
    if (env.get("SMTP_SPAM_JUNK_SCORE")) |value| {
        if (std.fmt.parseFloat(f32, value)) |parsed| {
            if (std.math.isFinite(parsed) and parsed >= 0) cfg.spam_junk_threshold = parsed;
        } else |_| {}
    }

    // SMTP_SPAM_REJECT_SCORE — score at/above which mail is rejected at SMTP time
    if (env.get("SMTP_SPAM_REJECT_SCORE")) |value| {
        if (std.fmt.parseFloat(f32, value)) |parsed| {
            if (std.math.isFinite(parsed) and parsed >= 0) cfg.spam_reject_threshold = parsed;
        } else |_| {}
    }
    if (cfg.spam_reject_threshold < cfg.spam_junk_threshold) {
        cfg.spam_reject_threshold = cfg.spam_junk_threshold;
    }

    // SMTP_JUNK_FOLDER — Maildir subfolder spam is delivered into
    if (env.get("SMTP_JUNK_FOLDER")) |value| {
        if (value.len > 0) {
            try replaceOptionalString(allocator, &cfg.spam_junk_folder, value);
        }
    }

    // SMTP_DNSBL_REJECT (default false) — hard-reject DNSBL-listed IPs at RCPT
    if (env.get("SMTP_DNSBL_REJECT")) |value| {
        cfg.dnsbl_reject = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_TLS_CERT
    if (env.get("SMTP_TLS_CERT")) |value| {
        try replaceOptionalString(allocator, &cfg.tls_cert_path, value);
    }

    // SMTP_TLS_KEY
    if (env.get("SMTP_TLS_KEY")) |value| {
        try replaceOptionalString(allocator, &cfg.tls_key_path, value);
    }

    // SMTP_WEBHOOK_URL
    if (env.get("SMTP_WEBHOOK_URL")) |value| {
        try replaceOptionalString(allocator, &cfg.webhook_url, value);
        cfg.webhook_enabled = true;
    }

    // SMTP_WEBHOOK_ENABLED
    if (env.get("SMTP_WEBHOOK_ENABLED")) |value| {
        cfg.webhook_enabled = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_RATE_LIMIT_PER_IP
    if (env.get("SMTP_RATE_LIMIT_PER_IP")) |value| {
        cfg.rate_limit_per_ip = std.fmt.parseInt(u32, value, 10) catch cfg.rate_limit_per_ip;
    }

    // SMTP_RATE_LIMIT_PER_USER
    if (env.get("SMTP_RATE_LIMIT_PER_USER")) |value| {
        cfg.rate_limit_per_user = std.fmt.parseInt(u32, value, 10) catch cfg.rate_limit_per_user;
    }

    // SMTP_RATE_LIMIT_CLEANUP_INTERVAL
    if (env.get("SMTP_RATE_LIMIT_CLEANUP_INTERVAL")) |value| {
        cfg.rate_limit_cleanup_interval = std.fmt.parseInt(u64, value, 10) catch cfg.rate_limit_cleanup_interval;
    }

    // SMTP_ENABLE_TRACING
    if (env.get("SMTP_ENABLE_TRACING")) |value| {
        cfg.enable_tracing = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // SMTP_TRACING_SERVICE_NAME
    if (env.get("SMTP_TRACING_SERVICE_NAME")) |value| {
        try replaceOwnedString(allocator, &cfg.tracing_service_name, value);
    }

    // SMTP_ENABLE_JSON_LOGGING
    if (env.get("SMTP_ENABLE_JSON_LOGGING")) |value| {
        cfg.enable_json_logging = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // Feature flags for new modules
    if (env.get("SMTP_ENABLE_DKIM_ROTATION")) |value| {
        cfg.enable_dkim_rotation = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_DKIM_ROTATION_INTERVAL_DAYS")) |value| {
        cfg.dkim_rotation_interval_days = std.fmt.parseInt(u32, value, 10) catch cfg.dkim_rotation_interval_days;
    }
    if (env.get("SMTP_ENABLE_SIEVE")) |value| {
        cfg.enable_sieve = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_ENABLE_DANE")) |value| {
        cfg.enable_dane = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_ENABLE_MTA_STS")) |value| {
        cfg.enable_mta_sts = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_ENABLE_ACME")) |value| {
        cfg.enable_acme = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_ACME_EMAIL")) |value| {
        try replaceOptionalString(allocator, &cfg.acme_email, value);
    }
    if (env.get("SMTP_ENABLE_TLS_RPT")) |value| {
        cfg.enable_tls_rpt = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_ENABLE_ARC")) |value| {
        cfg.enable_arc = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_ENABLE_BIMI")) |value| {
        cfg.enable_bimi = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_ENABLE_LIST_UNSUBSCRIBE")) |value| {
        cfg.enable_list_unsubscribe = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_LIST_UNSUBSCRIBE_URL")) |value| {
        try replaceOptionalString(allocator, &cfg.list_unsubscribe_url, value);
    }
    if (env.get("SMTP_ENABLE_AUTOCONFIG")) |value| {
        cfg.enable_autoconfig = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_ENABLE_MANAGESIEVE")) |value| {
        cfg.enable_managesieve = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_MANAGESIEVE_PORT")) |value| {
        cfg.managesieve_port = std.fmt.parseInt(u16, value, 10) catch cfg.managesieve_port;
    }
    if (env.get("SMTP_ENABLE_MILTER")) |value| {
        cfg.enable_milter = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }

    // Webmail HTTP API
    if (env.get("SMTP_ENABLE_WEBMAIL")) |value| {
        cfg.enable_webmail = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_WEBMAIL_PORT")) |value| {
        cfg.webmail_port = std.fmt.parseInt(u16, value, 10) catch cfg.webmail_port;
    }
    if (env.get("SMTP_WEBMAIL_TLS")) |value| {
        cfg.webmail_tls = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_WEBMAIL_SECURE_COOKIES")) |value| {
        cfg.webmail_secure_cookies = std.ascii.eqlIgnoreCase(value, "true") or std.ascii.eqlIgnoreCase(value, "1");
    }
    if (env.get("SMTP_WEBMAIL_ATTACHMENT_MAX_FILE")) |value| cfg.webmail_attachment_max_file = std.fmt.parseInt(usize, value, 10) catch cfg.webmail_attachment_max_file;
    if (env.get("SMTP_WEBMAIL_ATTACHMENT_MAX_TOTAL")) |value| cfg.webmail_attachment_max_total = std.fmt.parseInt(usize, value, 10) catch cfg.webmail_attachment_max_total;
    if (env.get("SMTP_WEBMAIL_ATTACHMENT_MAX_COUNT")) |value| cfg.webmail_attachment_max_count = std.fmt.parseInt(usize, value, 10) catch cfg.webmail_attachment_max_count;
    if (env.get("SMTP_WEBMAIL_UNDO_SEND_SECONDS")) |value| cfg.webmail_undo_send_seconds = std.fmt.parseInt(u32, value, 10) catch cfg.webmail_undo_send_seconds;
    if (env.get("SMTP_WEBMAIL_EXTERNAL_SENDERS_FILE")) |value| try replaceOptionalString(allocator, &cfg.webmail_external_senders_file, value);

    // SMTP_DELIVERY_METHOD (ses or direct)
    if (env.get("SMTP_DELIVERY_METHOD")) |value| {
        if (std.ascii.eqlIgnoreCase(value, "direct")) {
            cfg.delivery_method = .direct;
        } else {
            cfg.delivery_method = .ses;
        }
    }

    // SMTP_SES_REGION
    if (env.get("SMTP_SES_REGION")) |value| {
        try replaceOwnedString(allocator, &cfg.ses_region, value);
    }
}

fn applyCommandLineArgs(allocator: std.mem.Allocator, cfg: *Config, cli_args: args.Args) !void {
    if (cli_args.host) |value| {
        try replaceOwnedString(allocator, &cfg.host, value);
    }

    if (cli_args.port) |value| {
        cfg.port = value;
    }

    if (cli_args.max_connections) |value| {
        cfg.max_connections = value;
    }

    if (cli_args.enable_tls) |value| {
        cfg.enable_tls = value;
    }

    if (cli_args.enable_auth) |value| {
        cfg.enable_auth = value;
    }
}

/// Apply configuration from a TOML file
fn applyConfigFile(allocator: std.mem.Allocator, cfg: *Config, path: []const u8) !void {
    var parser = toml.TomlParser.init(allocator);
    var doc = try parser.parseFile(path);
    defer doc.deinit();

    std.debug.print("Loaded configuration from: {s}\n", .{path});

    // Apply [server] section
    if (doc.getSection("server")) |server| {
        if (server.getString("host")) |value| {
            try replaceOwnedString(allocator, &cfg.host, value);
        }
        if (server.getInt("port")) |value| {
            if (std.math.cast(u16, value)) |v| cfg.port = v;
        }
        if (server.getString("hostname")) |value| {
            try replaceOwnedString(allocator, &cfg.hostname, value);
        }
        if (server.getString("local_domains")) |value| {
            try replaceOptionalString(allocator, &cfg.extra_local_domains, value);
        }
        if (server.getString("relay_accounts")) |value| {
            try replaceOptionalString(allocator, &cfg.relay_accounts, value);
        }
        if (server.getBool("catch_all")) |value| {
            cfg.catch_all = value;
        }
        if (server.getString("auth_default_domain")) |value| {
            try replaceOptionalString(allocator, &cfg.auth_default_domain, value);
        }
        if (server.getInt("max_connections")) |value| {
            if (std.math.cast(usize, value)) |v| cfg.max_connections = v;
        }
        if (server.getInt("max_message_size")) |value| {
            if (std.math.cast(usize, value)) |v| cfg.max_message_size = v;
        }
        if (server.getInt("max_recipients")) |value| {
            if (std.math.cast(usize, value)) |v| cfg.max_recipients = v;
        }
    }

    // Apply [timeouts] section
    if (doc.getSection("timeouts")) |timeouts| {
        if (timeouts.getInt("connection")) |value| {
            if (std.math.cast(u32, value)) |v| cfg.timeout_seconds = v;
        }
        if (timeouts.getInt("data")) |value| {
            if (std.math.cast(u32, value)) |v| cfg.data_timeout_seconds = v;
        }
        if (timeouts.getInt("command")) |value| {
            if (std.math.cast(u32, value)) |v| cfg.command_timeout_seconds = v;
        }
        if (timeouts.getInt("greeting")) |value| {
            if (std.math.cast(u32, value)) |v| cfg.greeting_timeout_seconds = v;
        }
    }

    // Apply [tls] section
    if (doc.getSection("tls")) |tls| {
        if (tls.getBool("enabled")) |value| {
            cfg.enable_tls = value;
        }
        if (tls.getString("cert_path")) |value| {
            try replaceOptionalString(allocator, &cfg.tls_cert_path, value);
        }
        if (tls.getString("key_path")) |value| {
            try replaceOptionalString(allocator, &cfg.tls_key_path, value);
        }
    }

    // Apply [auth] section
    if (doc.getSection("auth")) |auth_section| {
        if (auth_section.getBool("enabled")) |value| {
            cfg.enable_auth = value;
        }
    }

    // Apply [rate_limit] section
    if (doc.getSection("rate_limit")) |rate_limit| {
        if (rate_limit.getInt("per_ip")) |value| {
            if (std.math.cast(u32, value)) |v| cfg.rate_limit_per_ip = v;
        }
        if (rate_limit.getInt("per_user")) |value| {
            if (std.math.cast(u32, value)) |v| cfg.rate_limit_per_user = v;
        }
        if (rate_limit.getInt("cleanup_interval")) |value| {
            if (std.math.cast(u64, value)) |v| cfg.rate_limit_cleanup_interval = v;
        }
    }

    // Apply [webhook] section
    if (doc.getSection("webhook")) |webhook| {
        if (webhook.getBool("enabled")) |value| {
            cfg.webhook_enabled = value;
        }
        if (webhook.getString("url")) |value| {
            try replaceOptionalString(allocator, &cfg.webhook_url, value);
        }
    }

    // Apply [antispam] section
    if (doc.getSection("antispam")) |antispam| {
        if (antispam.getBool("dnsbl")) |value| {
            cfg.enable_dnsbl = value;
        }
        if (antispam.getBool("greylist")) |value| {
            cfg.enable_greylist = value;
        }
        if (antispam.getBool("spam_filter")) |value| {
            cfg.spam_filter_enabled = value;
        }
        if (antispam.getBool("dnsbl_reject")) |value| {
            cfg.dnsbl_reject = value;
        }
        if (antispam.getFloat("junk_score")) |value| {
            if (std.math.isFinite(value) and value >= 0) cfg.spam_junk_threshold = @floatCast(value);
        } else if (antispam.getInt("junk_score")) |value| {
            if (value >= 0) cfg.spam_junk_threshold = @floatFromInt(value);
        }
        if (antispam.getFloat("reject_score")) |value| {
            if (std.math.isFinite(value) and value >= 0) cfg.spam_reject_threshold = @floatCast(value);
        } else if (antispam.getInt("reject_score")) |value| {
            if (value >= 0) cfg.spam_reject_threshold = @floatFromInt(value);
        }
        if (cfg.spam_reject_threshold < cfg.spam_junk_threshold) {
            cfg.spam_reject_threshold = cfg.spam_junk_threshold;
        }
        if (antispam.getString("junk_folder")) |value| {
            if (value.len > 0) {
                try replaceOptionalString(allocator, &cfg.spam_junk_folder, value);
            }
        }
    }

    // Apply [observability] section
    if (doc.getSection("observability")) |obs| {
        if (obs.getBool("tracing")) |value| {
            cfg.enable_tracing = value;
        }
        if (obs.getString("service_name")) |value| {
            try replaceOwnedString(allocator, &cfg.tracing_service_name, value);
        }
        if (obs.getBool("json_logging")) |value| {
            cfg.enable_json_logging = value;
        }
    }

    // Apply [dkim] section
    if (doc.getSection("dkim")) |section| {
        if (section.getBool("rotation_enabled")) |value| {
            cfg.enable_dkim_rotation = value;
        }
        if (section.getInt("rotation_interval_days")) |value| {
            if (std.math.cast(u32, value)) |v| cfg.dkim_rotation_interval_days = v;
        }
    }

    // Apply [sieve] section
    if (doc.getSection("sieve")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_sieve = value;
        }
    }

    // Apply [dane] section
    if (doc.getSection("dane")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_dane = value;
        }
    }

    // Apply [mta_sts] section
    if (doc.getSection("mta_sts")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_mta_sts = value;
        }
    }

    // Apply [acme] section
    if (doc.getSection("acme")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_acme = value;
        }
        if (section.getString("email")) |value| {
            try replaceOptionalString(allocator, &cfg.acme_email, value);
        }
    }

    // Apply [tls_rpt] section
    if (doc.getSection("tls_rpt")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_tls_rpt = value;
        }
    }

    // Apply [arc] section
    if (doc.getSection("arc")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_arc = value;
        }
    }

    // Apply [bimi] section
    if (doc.getSection("bimi")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_bimi = value;
        }
    }

    // Apply [list_unsubscribe] section
    if (doc.getSection("list_unsubscribe")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_list_unsubscribe = value;
        }
        if (section.getString("url_base")) |value| {
            try replaceOptionalString(allocator, &cfg.list_unsubscribe_url, value);
        }
    }

    // Apply [autoconfig] section
    if (doc.getSection("autoconfig")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_autoconfig = value;
        }
    }

    // Apply [managesieve] section
    if (doc.getSection("managesieve")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_managesieve = value;
        }
        if (section.getInt("port")) |value| {
            if (std.math.cast(u16, value)) |v| cfg.managesieve_port = v;
        }
    }

    // Apply [milter] section
    if (doc.getSection("milter")) |section| {
        if (section.getBool("enabled")) |value| {
            cfg.enable_milter = value;
        }
    }
}

test "security: production profile requires encryption for authentication and mail" {
    const cfg = try loadDefaultsFromProfile(std.testing.allocator, .production);
    defer cfg.deinit(std.testing.allocator);
    try std.testing.expect(cfg.require_tls);
    try std.testing.expect(cfg.require_tls_for_auth);
}
