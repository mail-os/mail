const std = @import("std");
const cli = @import("zig-cli");
const io_compat = @import("../core/io_compat.zig");
const fs = @import("../core/fs_compat.zig");
const database = @import("../storage/database.zig");
const identity = @import("../storage/backup_identity.zig");
const erasure_checkpoint = @import("../storage/hosted_erasure_checkpoint.zig");
const erasure_restore = @import("../storage/hosted_erasure_restore.zig");

const MAIL_CLI_PATH = "/opt/mail/packages/zig/zig-out/bin/mail";

/// Where the installed service keeps its data. It stores mail in `mail` below
/// its working directory, and the databases there or where mail.env says.
const locate_data =
    \\directory=$(systemctl show mail -p WorkingDirectory --value 2>/dev/null || true)
    \\case "$directory" in /?*) ;; *) echo 'The mail service has no working directory.' >&2; exit 1 ;; esac
    \\configured() {
    \\    path=$(sed -n "s/^$1=//p" /etc/mail/mail.env 2>/dev/null | tail -n 1 | tr -d '"')
    \\    path=${path:-$2}
    \\    case "$path" in /*) ;; *) path="$directory/${path#./}" ;; esac
    \\    printf '%s' "$path"
    \\}
    \\database=$(configured SMTP_DB_PATH smtp.db)
    \\calendars=$(configured CALDAV_DB_PATH caldav.db)
    \\
;

// ============================================================================
// Helpers (shared with user_remote.zig pattern)
// ============================================================================

const ExecResult = struct {
    stdout: []u8,
    stderr: []u8,
    success: bool,
};

fn execCommand(allocator: std.mem.Allocator, argv: []const []const u8) !ExecResult {
    const result = try std.process.run(allocator, io_compat.getIo(), .{
        .argv = argv,
    });
    const success = switch (result.term) {
        .exited => |code| code == 0,
        else => false,
    };
    return .{ .stdout = result.stdout, .stderr = result.stderr, .success = success };
}

fn getInstanceId(ctx: *cli.BaseCommand.ParseContext, allocator: std.mem.Allocator) ![]const u8 {
    if (ctx.getOption("instance-id")) |id| {
        return id;
    }

    const env_val = std.c.getenv("MAIL_INSTANCE_ID");
    if (env_val) |ptr| {
        const id = std.mem.sliceTo(ptr, 0);
        if (id.len > 0) return id;
    }

    const detect_argv = &[_][]const u8{
        "aws",                         "ec2",
        "describe-instances",          "--filters",
        "Name=tag:Name,Values=*mail*", "Name=instance-state-name,Values=running",
        "--query",                     "Reservations[0].Instances[0].InstanceId",
        "--output",                    "text",
    };

    const result = execCommand(allocator, detect_argv) catch {
        std.debug.print("Failed to auto-detect instance ID. Provide --instance-id or set MAIL_INSTANCE_ID.\n", .{});
        return error.MissingInstanceId;
    };
    defer allocator.free(result.stderr);

    if (!result.success or result.stdout.len == 0 or std.mem.startsWith(u8, result.stdout, "None")) {
        allocator.free(result.stdout);
        std.debug.print("Could not find a running mail server instance. Provide --instance-id or set MAIL_INSTANCE_ID.\n", .{});
        return error.MissingInstanceId;
    }

    const trimmed = std.mem.trim(u8, result.stdout, &std.ascii.whitespace);
    if (trimmed.len != result.stdout.len) {
        const duped = try allocator.dupe(u8, trimmed);
        allocator.free(result.stdout);
        return duped;
    }

    return result.stdout;
}

fn runRemoteCommandWithTimeout(allocator: std.mem.Allocator, instance_id: []const u8, remote_cmd: []const u8, max_attempts: u32) !ExecResult {
    const send_argv = &[_][]const u8{
        "aws",                "ssm",
        "send-command",       "--instance-ids",
        instance_id,          "--document-name",
        "AWS-RunShellScript", "--parameters",
        remote_cmd,           "--timeout-seconds",
        "600",                "--query",
        "Command.CommandId",  "--output",
        "text",
    };

    const send_result = try execCommand(allocator, send_argv);
    defer allocator.free(send_result.stderr);

    if (!send_result.success) {
        std.debug.print("Failed to send SSM command: {s}\n", .{send_result.stderr});
        allocator.free(send_result.stdout);
        return error.SsmCommandFailed;
    }

    const command_id = std.mem.trim(u8, send_result.stdout, &std.ascii.whitespace);
    defer allocator.free(send_result.stdout);

    var attempt: u32 = 0;
    while (attempt < max_attempts) : (attempt += 1) {
        const ts = std.c.timespec{ .sec = 2, .nsec = 0 };
        _ = std.c.nanosleep(&ts, null);

        const get_argv = &[_][]const u8{
            "aws",                    "ssm",
            "get-command-invocation", "--command-id",
            command_id,               "--instance-id",
            instance_id,              "--output",
            "json",
        };

        const get_result = try execCommand(allocator, get_argv);

        if (!get_result.success) {
            allocator.free(get_result.stdout);
            allocator.free(get_result.stderr);
            continue;
        }
        allocator.free(get_result.stderr);

        const parsed = std.json.parseFromSlice(std.json.Value, allocator, get_result.stdout, .{}) catch {
            allocator.free(get_result.stdout);
            continue;
        };
        defer parsed.deinit();
        allocator.free(get_result.stdout);

        if (parsed.value != .object) continue;
        const root = parsed.value.object;
        const status_val = root.get("StatusDetails") orelse continue;
        if (status_val != .string) continue;
        const status_str = status_val.string;

        if (std.mem.eql(u8, status_str, "Success") or
            std.mem.eql(u8, status_str, "Failed") or
            std.mem.eql(u8, status_str, "TimedOut") or
            std.mem.eql(u8, status_str, "Cancelled") or
            std.mem.eql(u8, status_str, "Cancelling"))
        {
            const stdout_content = if (root.get("StandardOutputContent")) |v| (if (v == .string) v.string else "") else "";
            const stderr_content = if (root.get("StandardErrorContent")) |v| (if (v == .string) v.string else "") else "";

            const out_dup = try allocator.dupe(u8, stdout_content);
            errdefer allocator.free(out_dup);
            const err_dup = try allocator.dupe(u8, stderr_content);

            return .{
                .stdout = out_dup,
                .stderr = err_dup,
                .success = std.mem.eql(u8, status_str, "Success"),
            };
        }

        if (attempt % 15 == 14) {
            printStdout("  Still waiting... ({d}s elapsed)\n", .{(attempt + 1) * 2});
        }
    }

    std.debug.print("Timed out waiting for remote command to complete.\n", .{});
    return error.CommandTimeout;
}

fn writeStdout(msg: []const u8) void {
    var buf: [8192]u8 = undefined;
    var file_writer = std.Io.File.stdout().writerStreaming(std.Options.debug_io, &buf);
    const w = &file_writer.interface;
    w.writeAll(msg) catch {};
    w.flush() catch {};
}

fn printStdout(comptime fmt: []const u8, args: anytype) void {
    var buf: [8192]u8 = undefined;
    var file_writer = std.Io.File.stdout().writerStreaming(std.Options.debug_io, &buf);
    const w = &file_writer.interface;
    w.print(fmt, args) catch {};
    w.flush() catch {};
}

fn getBucketName(allocator: std.mem.Allocator, env: []const u8) ![]const u8 {
    // Get the S3 bucket from CloudFormation stack outputs
    const stack_name = try std.fmt.allocPrint(allocator, "mail-server-{s}", .{env});
    defer allocator.free(stack_name);

    const argv = &[_][]const u8{
        "aws",                                                     "cloudformation",
        "describe-stacks",                                         "--stack-name",
        stack_name,                                                "--query",
        "Stacks[0].Outputs[?OutputKey=='BucketName'].OutputValue", "--output",
        "text",
    };

    const result = execCommand(allocator, argv) catch {
        // Fallback: try to find the bucket by prefix
        return try findBucketByPrefix(allocator, env);
    };
    defer allocator.free(result.stderr);

    if (result.success and result.stdout.len > 0 and !std.mem.startsWith(u8, result.stdout, "None")) {
        const trimmed = std.mem.trim(u8, result.stdout, &std.ascii.whitespace);
        if (trimmed.len != result.stdout.len) {
            const duped = try allocator.dupe(u8, trimmed);
            allocator.free(result.stdout);
            return duped;
        }
        return result.stdout;
    }
    allocator.free(result.stdout);

    return try findBucketByPrefix(allocator, env);
}

fn findBucketByPrefix(allocator: std.mem.Allocator, env: []const u8) ![]const u8 {
    const prefix = try std.fmt.allocPrint(allocator, "mail-server-emails-{s}", .{env});
    defer allocator.free(prefix);

    const query = try std.fmt.allocPrint(allocator, "Buckets[?starts_with(Name, '{s}')].Name | [0]", .{prefix});
    defer allocator.free(query);

    const argv = &[_][]const u8{
        "aws",     "s3api", "list-buckets",
        "--query", query,   "--output",
        "text",
    };

    const result = execCommand(allocator, argv) catch {
        std.debug.print("Failed to find S3 bucket. Ensure AWS credentials are configured.\n", .{});
        return error.SsmCommandFailed;
    };
    defer allocator.free(result.stderr);

    if (result.success and result.stdout.len > 0 and !std.mem.startsWith(u8, result.stdout, "None")) {
        const trimmed = std.mem.trim(u8, result.stdout, &std.ascii.whitespace);
        if (trimmed.len != result.stdout.len) {
            const duped = try allocator.dupe(u8, trimmed);
            allocator.free(result.stdout);
            return duped;
        }
        return result.stdout;
    }
    allocator.free(result.stdout);

    std.debug.print("Could not find S3 bucket for backups. Create one or specify via --bucket.\n", .{});
    return error.SsmCommandFailed;
}

// ============================================================================
// Command Actions
// ============================================================================

/// Any step that fails ends the script with an error: an incomplete backup
/// must never be reported as a good one.
const create_script =
    \\umask 077
    \\[ -f "$database" ] || { echo "There is no mail database at $database." >&2; exit 1; }
    \\[ -d "$directory/mail" ] || { echo "There are no mailboxes at $directory/mail." >&2; exit 1; }
    \\TIMESTAMP=$(date +%Y%m%d-%H%M%S)
    \\WORK=$(mktemp -d /tmp/mail-backup.XXXXXXXX)
    \\BACKUP_DIR="$WORK/mail-backup-$TIMESTAMP"
    \\ARCHIVE="$WORK/mail-backup-$TIMESTAMP.tar.gz"
    \\WAS_ACTIVE=no
    \\cleanup() {
    \\    rm -rf "$WORK"
    \\    if [ "$WAS_ACTIVE" = yes ]; then systemctl start mail || true; fi
    \\}
    \\trap cleanup EXIT
    \\mkdir -p "$BACKUP_DIR"
    \\if systemctl is-active --quiet mail; then WAS_ACTIVE=yes; fi
    \\echo 'Stopping mail service...'
    \\systemctl stop mail
    \\echo 'Backing up databases...'
    \\copy_database() {
    \\    if [ -s "$1-wal" ]; then sqlite3 "$1" 'PRAGMA wal_checkpoint(TRUNCATE);' >/dev/null; fi
    \\    cp "$1" "$BACKUP_DIR/$2"
    \\}
    \\copy_database "$database" smtp.db
    \\if [ -f "$calendars" ]; then copy_database "$calendars" caldav.db; else echo "No calendar database at $calendars."; fi
    \\echo 'Backing up mailboxes...'
    \\tar czf "$BACKUP_DIR/mailboxes.tar.gz" -C "$directory/mail" .
    \\echo 'Backing up config...'
    \\if [ -d /etc/mail ]; then tar czf "$BACKUP_DIR/config.tar.gz" -C /etc/mail .; fi
    \\if [ "$WAS_ACTIVE" = yes ]; then echo 'Restarting mail service...'; systemctl start mail; WAS_ACTIVE=no; fi
    \\echo 'Creating backup archive...'
    \\tar czf "$ARCHIVE" -C "$WORK" "mail-backup-$TIMESTAMP"
    \\echo 'Uploading to S3...'
    \\aws s3 cp "$ARCHIVE" "s3://$bucket/backups/mail-backup-$TIMESTAMP.tar.gz"
    \\echo "BACKUP_ID=mail-backup-$TIMESTAMP"
    \\echo 'Backup complete!'
;

fn createAction(ctx: *cli.BaseCommand.ParseContext) !void {
    const allocator = ctx.allocator;
    const env = ctx.getOption("env") orelse "production";
    const instance_id = try getInstanceId(ctx, allocator);

    // Determine and validate bucket name before interpolating into remote script
    const bucket = if (ctx.getOption("bucket")) |b| b else try getBucketName(allocator, env);
    if (bucket.len == 0 or bucket.len > 63) return error.InvalidBackupBucket;
    for (bucket) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '.') return error.InvalidBackupBucket;

    printStdout("Creating backup on instance {s}...\n", .{instance_id});
    printStdout("  Backup bucket: {s}\n", .{bucket});

    // Build the backup shell script with EXIT trap so mail is always restarted
    // and temporary archives containing secrets are always cleaned up.
    const script = try std.mem.concat(allocator, u8, &.{ "set -eu\n", locate_data, "bucket='", bucket, "'\n", create_script });
    defer allocator.free(script);

    const backup_script = try std.json.Stringify.valueAlloc(allocator, .{ .commands = .{script} }, .{});
    defer allocator.free(backup_script);

    const result = try runRemoteCommandWithTimeout(allocator, instance_id, backup_script, 150);
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    if (result.success) {
        printStdout("\nBackup completed successfully!\n", .{});
        if (result.stdout.len > 0) writeStdout(result.stdout);
    } else {
        std.debug.print("Backup failed!\n", .{});
        if (result.stderr.len > 0) std.debug.print("{s}", .{result.stderr});
        if (result.stdout.len > 0) writeStdout(result.stdout);
        return error.BackupFailed;
    }
}

const restore_script =
    \\umask 077
    \\work=$(mktemp -d /tmp/mail-restore.XXXXXXXX)
    \\trap 'rm -rf "$work"' EXIT
    \\aws s3 cp "s3://$bucket/backups/$backup_id.tar.gz" "$work/archive.tgz"
    \\tar -xzf "$work/archive.tgz" -C "$work"
    \\backup="$work/$backup_id"
    \\test -d "$backup" && test ! -L "$backup"
    \\snapshot="$backup/smtp.db"
    \\if [ ! -f "$snapshot" ]; then snapshot="$backup/mail.db"; fi
    \\test -f "$snapshot" && test ! -L "$snapshot"
    \\mkdir "$work/mail"
    \\if [ -f "$backup/mailboxes.tar.gz" ]; then tar -xzf "$backup/mailboxes.tar.gz" -C "$work/mail"; fi
    \\binary=/opt/mail/mail-server
    \\if [ ! -x "$binary" ]; then binary="$legacy_binary"; fi
    \\test -x "$binary"
    \\if [ -e /opt/mail/smtp.db ]; then
    \\    echo 'Use the isolated Restic recovery procedure for this Mail installation.' >&2
    \\    exit 1
    \\fi
    \\current=$(realpath -e "$database")
    \\test -f "$current"
    \\was_active=no
    \\if systemctl is-active --quiet mail; then was_active=yes; fi
    \\systemctl stop mail
    \\if ! "$binary" backup verify-erasure-restore "$current" "$snapshot" "$work/mail" --legacy; then
    \\    if [ "$was_active" = yes ]; then systemctl start mail; fi
    \\    exit 1
    \\fi
    \\replace_database() {
    \\    rm -f "$2-wal" "$2-shm"
    \\    cp "$1" "$2"
    \\    chown mail-server:mail-server "$2"
    \\}
    \\replace_database "$snapshot" "$current"
    \\if [ -f "$backup/caldav.db" ] && [ ! -L "$backup/caldav.db" ]; then replace_database "$backup/caldav.db" "$calendars"; fi
    \\if [ -f "$backup/mailboxes.tar.gz" ]; then
    \\    mkdir -p "$directory/mail"
    \\    cp -a "$work/mail/." "$directory/mail/"
    \\    chown -R mail-server:mail-server "$directory/mail/"
    \\fi
    \\if [ -f "$backup/config.tar.gz" ]; then
    \\    tar -xzf "$backup/config.tar.gz" -C /etc/mail
    \\    chown -R mail-server:mail-server /etc/mail
    \\fi
    \\systemctl start mail
    \\systemctl is-active --quiet mail
;

fn restoreAction(ctx: *cli.BaseCommand.ParseContext) !void {
    const allocator = ctx.allocator;
    const backup_id = ctx.getArgument(0) orelse return error.MissingBackupId;
    if (!std.mem.startsWith(u8, backup_id, "mail-backup-") or backup_id.len > 80) return error.InvalidBackupId;
    for (backup_id) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-') return error.InvalidBackupId;
    const env = ctx.getOption("env") orelse "production";
    const instance_id = try getInstanceId(ctx, allocator);
    const bucket = if (ctx.getOption("bucket")) |b| b else try getBucketName(allocator, env);
    if (bucket.len == 0 or bucket.len > 63) return error.InvalidBackupBucket;
    for (bucket) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '.') return error.InvalidBackupBucket;

    printStdout("Preparing backup {s} on instance {s} for verification.\n", .{ backup_id, instance_id });
    const script = try std.mem.concat(allocator, u8, &.{
        "set -eu\n",          locate_data,
        "bucket='",           bucket,
        "'\nbackup_id='",     backup_id,
        "'\nlegacy_binary='", MAIL_CLI_PATH,
        "'\n",                restore_script,
    });
    defer allocator.free(script);
    const parameters = try std.json.Stringify.valueAlloc(allocator, .{ .commands = .{script} }, .{});
    defer allocator.free(parameters);
    const result = try runRemoteCommandWithTimeout(allocator, instance_id, parameters, 150);
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    if (result.stdout.len != 0) writeStdout(result.stdout);
    if (!result.success) {
        if (result.stderr.len != 0) std.debug.print("{s}", .{result.stderr});
        return error.BackupRestoreRejected;
    }
    printStdout("Backup restored and Mail service is active.\n", .{});
}

fn listAction(ctx: *cli.BaseCommand.ParseContext) !void {
    const allocator = ctx.allocator;
    const env = ctx.getOption("env") orelse "production";
    const bucket = if (ctx.getOption("bucket")) |b| b else try getBucketName(allocator, env);

    printStdout("Listing backups in s3://{s}/backups/...\n\n", .{bucket});

    const argv = &[_][]const u8{
        "aws",              "s3",
        "ls",               try std.fmt.allocPrint(allocator, "s3://{s}/backups/", .{bucket}),
        "--human-readable",
    };

    const result = try execCommand(allocator, argv);
    defer allocator.free(result.stderr);

    if (result.success) {
        if (result.stdout.len > 0) {
            writeStdout(result.stdout);
        } else {
            printStdout("No backups found.\n", .{});
        }
    } else {
        std.debug.print("Failed to list backups: {s}\n", .{result.stderr});
        allocator.free(result.stdout);
        return error.BackupListFailed;
    }
    allocator.free(result.stdout);
}

const report_script =
    \\echo '=== Service Status ==='
    \\if systemctl is-active --quiet mail; then echo 'Mail service: RUNNING'; else echo 'Mail service: STOPPED'; fi
    \\echo; echo '=== Disk Usage ==='
    \\df -h "$directory/mail/" 2>/dev/null || df -h /
    \\echo; echo '=== Database ==='
    \\ls -lh "$database" 2>/dev/null || echo "No database at $database"
    \\echo; echo '=== Mailbox Count ==='
    \\echo "$(find "$directory/mail/" -type f 2>/dev/null | wc -l) messages"
    \\echo; echo '=== Config ==='
    \\ls -la /etc/mail/ 2>/dev/null || echo 'No config directory'
    \\echo; echo '=== TLS Certificates ==='
    \\ls -la /etc/mail/mail.crt /etc/mail/mail.key /etc/letsencrypt/live/*/fullchain.pem 2>/dev/null || echo 'No TLS certificates found'
    \\echo; echo '=== Service Uptime ==='
    \\systemctl show mail --property=ActiveEnterTimestamp 2>/dev/null || echo 'Unknown'
    \\
;

fn statusAction(ctx: *cli.BaseCommand.ParseContext) !void {
    const allocator = ctx.allocator;
    const instance_id = try getInstanceId(ctx, allocator);

    printStdout("Checking mail server status on {s}...\n\n", .{instance_id});

    const status_script = try std.json.Stringify.valueAlloc(allocator, .{ .commands = .{locate_data ++ report_script} }, .{});
    defer allocator.free(status_script);

    const result = try runRemoteCommandWithTimeout(allocator, instance_id, status_script, 30);
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    if (result.success) {
        if (result.stdout.len > 0) writeStdout(result.stdout);
    } else {
        std.debug.print("Failed to get status:\n", .{});
        if (result.stderr.len > 0) std.debug.print("{s}", .{result.stderr});
        if (result.stdout.len > 0) writeStdout(result.stdout);
        return error.RemoteCommandFailed;
    }
}

// ============================================================================
// Command Setup
// ============================================================================

fn addCommonOptions(cmd: *cli.BaseCommand) !void {
    _ = try cmd.addOption(
        cli.Option.init("instance-id", "instance-id", "EC2 instance ID (overrides auto-detection)", .string),
    );
    _ = try cmd.addOption(
        cli.Option.init("env", "env", "Target environment (default: production)", .string)
            .withDefault("production"),
    );
    _ = try cmd.addOption(
        cli.Option.init("bucket", "bucket", "S3 bucket for backups (auto-detected from stack)", .string),
    );
}

fn localIdentityAction(ctx: *cli.BaseCommand.ParseContext, comptime restore: bool) !void {
    const snapshot = ctx.getArgument(0) orelse return error.MissingBackupDatabase;
    const mail_root = ctx.getArgument(1) orelse return error.MissingBackupMaildir;
    // Opening an absent SQLite path would create an empty database.
    try fs.cwd().access(snapshot, .{});
    try fs.cwd().access(mail_root, .{});
    var db = try database.Database.init(ctx.allocator, snapshot);
    defer db.deinit();
    if (restore) {
        const rebound = try identity.rebind(&db, ctx.allocator, mail_root);
        try db.exec("DELETE FROM mail_client_passwords");
        printStdout("Rebound {d} verified message identities in the restored database.\n", .{rebound});
    } else {
        const result = try identity.capture(&db, ctx.allocator, mail_root);
        try db.exec("DELETE FROM mail_client_passwords");
        printStdout("Recorded {d} message identities in the backup database ({d} unavailable).\n", .{ result.recorded, result.unavailable });
    }
}

fn captureLocalAction(ctx: *cli.BaseCommand.ParseContext) !void {
    try localIdentityAction(ctx, false);
}

fn rebindLocalAction(ctx: *cli.BaseCommand.ParseContext) !void {
    try localIdentityAction(ctx, true);
}

fn verifyErasureRestoreAction(ctx: *cli.BaseCommand.ParseContext) !void {
    const authority = ctx.getArgument(0) orelse return error.MissingRestoreErasureAuthority;
    const restored = ctx.getArgument(1) orelse return error.MissingBackupDatabase;
    const root = ctx.getArgument(2) orelse return error.MissingBackupMaildir;
    const io = io_compat.getIo();
    var arena = std.heap.ArenaAllocator.init(ctx.allocator);
    defer arena.deinit();
    const receipt = try erasure_restore.verify(arena.allocator(), io, authority, restored, root, ctx.getArgument(3), ctx.hasOption("legacy"));
    try writeErasureJson(io, receipt);
}

fn writeErasureJson(io: std.Io, value: anytype) !void {
    var buffer: [4096]u8 = undefined;
    var output = std.Io.File.stdout().writerStreaming(io, &buffer);
    try std.json.Stringify.value(value, .{ .whitespace = .indent_2 }, &output.interface);
    try output.interface.writeByte('\n');
    try output.interface.flush();
}

fn sealErasureAuthorityAction(ctx: *cli.BaseCommand.ParseContext) !void {
    const authority = ctx.getArgument(0) orelse return error.MissingRestoreErasureAuthority;
    const scope = ctx.getArgument(1) orelse return error.InvalidErasureCheckpointScope;
    const seed_path = ctx.getArgument(2) orelse return error.MissingErasureCheckpointSigningKey;
    const io = io_compat.getIo();
    var arena = std.heap.ArenaAllocator.init(ctx.allocator);
    defer arena.deinit();
    try writeErasureJson(io, try erasure_checkpoint.seal(arena.allocator(), io, authority, scope, seed_path));
}

fn verifyErasureCheckpointAction(ctx: *cli.BaseCommand.ParseContext) !void {
    const checkpoint = ctx.getArgument(0) orelse return error.MissingRestoreErasureAuthority;
    const restored = ctx.getArgument(1) orelse return error.MissingBackupDatabase;
    const root = ctx.getArgument(2) orelse return error.MissingBackupMaildir;
    const pin = try checkpointPin(ctx);
    const io = io_compat.getIo();
    var arena = std.heap.ArenaAllocator.init(ctx.allocator);
    defer arena.deinit();
    const receipt = try erasure_checkpoint.verify(arena.allocator(), io, checkpoint, pin, restored, root, ctx.getArgument(3));
    try writeErasureJson(io, receipt);
}

fn checkpointPin(ctx: *cli.BaseCommand.ParseContext) !erasure_checkpoint.Pin {
    const pin: erasure_checkpoint.Pin = .{
        .scope = ctx.getOption("scope") orelse return error.InvalidErasureCheckpointPin,
        .public_key = ctx.getOption("public-key") orelse return error.InvalidErasureCheckpointPin,
        .sha256 = ctx.getOption("expected-sha256") orelse return error.InvalidErasureCheckpointPin,
        .not_before = try std.fmt.parseInt(i64, ctx.getOption("not-before") orelse return error.InvalidErasureCheckpointPin, 10),
    };
    return pin;
}

fn checkErasureReplayTargetAction(ctx: *cli.BaseCommand.ParseContext) !void {
    const checkpoint = ctx.getArgument(0) orelse return error.MissingRestoreErasureAuthority;
    const restored = ctx.getArgument(1) orelse return error.MissingBackupDatabase;
    const review = ctx.getArgument(2) orelse return error.MissingErasureReview;
    const io = io_compat.getIo();
    var arena = std.heap.ArenaAllocator.init(ctx.allocator);
    defer arena.deinit();
    const receipt = try erasure_checkpoint.checkReplayTarget(arena.allocator(), io, checkpoint, try checkpointPin(ctx), restored, review, ctx.getOption("isolate-maildir"));
    try writeErasureJson(io, receipt);
}

fn sealErasureReplayAction(ctx: *cli.BaseCommand.ParseContext) !void {
    const checkpoint = ctx.getArgument(0) orelse return error.MissingRestoreErasureAuthority;
    const restored = ctx.getArgument(1) orelse return error.MissingBackupDatabase;
    const root = ctx.getArgument(2) orelse return error.MissingBackupMaildir;
    const seed = ctx.getArgument(3) orelse return error.MissingErasureCheckpointSigningKey;
    const approval = ctx.getOption("approval-reference") orelse return error.InvalidErasureReplayApproval;
    const io = io_compat.getIo();
    var arena = std.heap.ArenaAllocator.init(ctx.allocator);
    defer arena.deinit();
    const document = try erasure_checkpoint.sealReplay(arena.allocator(), io, checkpoint, try checkpointPin(ctx), restored, root, ctx.getArgument(4), seed, approval);
    try writeErasureJson(io, document);
}

fn verifyErasureReplayChainAction(ctx: *cli.BaseCommand.ParseContext) !void {
    const source = ctx.getArgument(0) orelse return error.MissingRestoreErasureAuthority;
    const replay = ctx.getArgument(1) orelse return error.MissingErasureReplayEvidence;
    const authority = ctx.getArgument(2) orelse return error.MissingBackupDatabase;
    const review = ctx.getArgument(3) orelse return error.MissingErasureReview;
    const replay_digest = ctx.getOption("replay-sha256") orelse return error.InvalidErasureCheckpointPin;
    const io = io_compat.getIo();
    var arena = std.heap.ArenaAllocator.init(ctx.allocator);
    defer arena.deinit();
    const receipt = try erasure_checkpoint.verifyReplayChain(arena.allocator(), io, source, try checkpointPin(ctx), replay, replay_digest, authority, review);
    try writeErasureJson(io, receipt);
}

fn addCheckpointPinOptions(command: *cli.BaseCommand) !void {
    _ = try command.addOption(cli.Option.init("scope", "scope", "Expected scope from a trusted recovery record", .string).withRequired(true));
    _ = try command.addOption(cli.Option.init("public-key", "public-key", "Pinned hexadecimal Ed25519 public key", .string).withRequired(true));
    _ = try command.addOption(cli.Option.init("expected-sha256", "expected-sha256", "Pinned SHA-256 of the current checkpoint file", .string).withRequired(true));
    _ = try command.addOption(cli.Option.init("not-before", "not-before", "Earliest acceptable observation as Unix seconds", .string).withRequired(true));
}

pub fn setup(allocator: std.mem.Allocator) !*cli.BaseCommand {
    const backup_cmd = try cli.BaseCommand.init(allocator, "backup", "Backup and restore mail server data");

    // backup create
    const create_cmd = try cli.BaseCommand.init(allocator, "create", "Create a backup of database, mailboxes, and config");
    try addCommonOptions(create_cmd);
    _ = create_cmd.setAction(createAction);
    _ = try backup_cmd.addCommand(create_cmd);

    // backup restore
    const restore_cmd = try cli.BaseCommand.init(allocator, "restore", "Restore from a backup");
    _ = try restore_cmd.addArgument(cli.Argument.init("backup-id", "Backup ID (e.g. mail-backup-20240101-120000)", .string));
    try addCommonOptions(restore_cmd);
    _ = restore_cmd.setAction(restoreAction);
    _ = try backup_cmd.addCommand(restore_cmd);

    // backup list
    const list_cmd = try cli.BaseCommand.init(allocator, "list", "List available backups");
    try addCommonOptions(list_cmd);
    _ = list_cmd.setAction(listAction);
    _ = try backup_cmd.addCommand(list_cmd);

    // backup status
    const status_cmd = try cli.BaseCommand.init(allocator, "status", "Check mail server data status");
    _ = try status_cmd.addOption(
        cli.Option.init("instance-id", "instance-id", "EC2 instance ID (overrides auto-detection)", .string),
    );
    _ = try status_cmd.addOption(
        cli.Option.init("env", "env", "Target environment (default: production)", .string)
            .withDefault("production"),
    );
    _ = status_cmd.setAction(statusAction);
    _ = try backup_cmd.addCommand(status_cmd);

    const capture_cmd = try cli.BaseCommand.init(allocator, "capture-local", "Record verified file identities in a local backup database");
    _ = try capture_cmd.addArgument(cli.Argument.init("snapshot-db", "Path to the SMTP database copy", .string));
    _ = try capture_cmd.addArgument(cli.Argument.init("source-maildir", "Path to the source mail directory", .string));
    _ = capture_cmd.setAction(captureLocalAction);
    _ = try backup_cmd.addCommand(capture_cmd);

    const rebind_cmd = try cli.BaseCommand.init(allocator, "rebind-local", "Restore verified file identities in an offline local backup");
    _ = try rebind_cmd.addArgument(cli.Argument.init("restored-db", "Path to the extracted SMTP database", .string));
    _ = try rebind_cmd.addArgument(cli.Argument.init("restored-maildir", "Path to the extracted mail directory", .string));
    _ = rebind_cmd.setAction(rebindLocalAction);
    _ = try backup_cmd.addCommand(rebind_cmd);

    const verify_cmd = try cli.BaseCommand.init(allocator, "verify-erasure-restore", "Verify restored Mail data against a separate current lifecycle database");
    _ = try verify_cmd.addArgument(cli.Argument.init("authority-db", "Current SMTP database from outside the restore", .string).withRequired(true));
    _ = try verify_cmd.addArgument(cli.Argument.init("restored-db", "SMTP database from isolated restore", .string).withRequired(true));
    _ = try verify_cmd.addArgument(cli.Argument.init("restored-maildir", "Maildir from isolated restore", .string).withRequired(true));
    _ = try verify_cmd.addArgument(cli.Argument.init("restored-dav", "DAV database from isolated restore", .string).withRequired(false));
    _ = try verify_cmd.addOption(cli.Option.init("legacy", "legacy", "Refuse legacy restores when the current database has an erasure reservation", .bool));
    _ = verify_cmd.setAction(verifyErasureRestoreAction);
    _ = try backup_cmd.addCommand(verify_cmd);

    const seal_cmd = try cli.BaseCommand.init(allocator, "seal-erasure-authority", "Sign a redacted checkpoint of the current Mail lifecycle database");
    _ = try seal_cmd.addArgument(cli.Argument.init("authority-db", "Current SMTP database from outside the restore", .string));
    _ = try seal_cmd.addArgument(cli.Argument.init("scope", "Trusted identifier of this Mail deployment", .string));
    _ = try seal_cmd.addArgument(cli.Argument.init("private-seed", "Private file containing a 32-byte hex Ed25519 seed", .string));
    _ = seal_cmd.setAction(sealErasureAuthorityAction);
    _ = try backup_cmd.addCommand(seal_cmd);

    const checkpoint_cmd = try cli.BaseCommand.init(allocator, "verify-erasure-checkpoint", "Check an isolated Mail restore against pinned signed erasure evidence");
    _ = try checkpoint_cmd.addArgument(cli.Argument.init("checkpoint", "Signed checkpoint restored from independent storage", .string));
    _ = try checkpoint_cmd.addArgument(cli.Argument.init("restored-db", "SMTP database from isolated restore", .string));
    _ = try checkpoint_cmd.addArgument(cli.Argument.init("restored-maildir", "Maildir from isolated restore", .string));
    _ = try checkpoint_cmd.addArgument(cli.Argument.init("restored-dav", "DAV database from isolated restore", .string).withRequired(false));
    try addCheckpointPinOptions(checkpoint_cmd);
    _ = checkpoint_cmd.setAction(verifyErasureCheckpointAction);
    _ = try backup_cmd.addCommand(checkpoint_cmd);

    const check_replay_cmd = try cli.BaseCommand.init(allocator, "check-erasure-replay-target", "Match an isolated restore case to its original signed lifecycle identity");
    _ = try check_replay_cmd.addArgument(cli.Argument.init("checkpoint", "Current signed checkpoint from independent storage", .string));
    _ = try check_replay_cmd.addArgument(cli.Argument.init("restored-db", "SMTP database from isolated restore", .string));
    _ = try check_replay_cmd.addArgument(cli.Argument.init("review", "Private erasure review for the recovered mailbox", .string));
    try addCheckpointPinOptions(check_replay_cmd);
    _ = try check_replay_cmd.addOption(cli.Option.init("isolate-maildir", "isolate-maildir", "Lock the restored Maildir and disable the matched mailbox while preserving linked sessions", .string));
    _ = check_replay_cmd.setAction(checkErasureReplayTargetAction);
    _ = try backup_cmd.addCommand(check_replay_cmd);

    const seal_replay_cmd = try cli.BaseCommand.init(allocator, "seal-erasure-replay", "Certify a fully reconciled backup against its original signed checkpoint");
    _ = try seal_replay_cmd.addArgument(cli.Argument.init("checkpoint", "Current signed checkpoint from independent storage", .string));
    _ = try seal_replay_cmd.addArgument(cli.Argument.init("restored-db", "SMTP database from isolated restore", .string));
    _ = try seal_replay_cmd.addArgument(cli.Argument.init("restored-maildir", "Maildir from isolated restore", .string));
    _ = try seal_replay_cmd.addArgument(cli.Argument.init("private-seed", "Private file containing the trusted publisher Ed25519 seed", .string));
    _ = try seal_replay_cmd.addArgument(cli.Argument.init("restored-dav", "DAV database from isolated restore", .string).withRequired(false));
    try addCheckpointPinOptions(seal_replay_cmd);
    _ = try seal_replay_cmd.addOption(cli.Option.init("approval-reference", "approval-reference", "Independent operator approval for the reconciled backup", .string).withRequired(true));
    _ = seal_replay_cmd.setAction(sealErasureReplayAction);
    _ = try backup_cmd.addCommand(seal_replay_cmd);

    const chain_cmd = try cli.BaseCommand.init(allocator, "verify-erasure-replay-chain", "Verify a signed recovery record for an original erasure case");
    _ = try chain_cmd.addArgument(cli.Argument.init("checkpoint", "Original signed checkpoint from independent storage", .string));
    _ = try chain_cmd.addArgument(cli.Argument.init("replay-checkpoint", "Signed checkpoint from the isolated replay", .string));
    _ = try chain_cmd.addArgument(cli.Argument.init("authority-db", "Current SMTP database from outside the restore", .string));
    _ = try chain_cmd.addArgument(cli.Argument.init("review", "Private erasure review from the original case", .string));
    try addCheckpointPinOptions(chain_cmd);
    _ = try chain_cmd.addOption(cli.Option.init("replay-sha256", "replay-sha256", "Pinned SHA-256 of the replay checkpoint", .string).withRequired(true));
    _ = chain_cmd.setAction(verifyErasureReplayChainAction);
    _ = try backup_cmd.addCommand(chain_cmd);

    return backup_cmd;
}
