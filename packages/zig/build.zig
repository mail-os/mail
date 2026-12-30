const std = @import("std");

/// The release version, read straight from build.zig.zon so there is exactly
/// one place it lives. `scripts/release.ts` already bumps the .zon; deriving
/// the compiled-in version from it means `mail version` can never drift from
/// the tag that produced the binary — which is what `mail upgrade` compares
/// against to decide whether an unattended update is needed at all.
///
/// Scraped from the source text rather than `@import`ed: a .zon import must
/// model *every* field, which would couple this file to the dependency list
/// and break the build each time a dependency is added.
const release_version = blk: {
    const src = @embedFile("build.zig.zon");
    const at = std.mem.indexOf(u8, src, ".version") orelse
        @compileError("build.zig.zon has no .version field");
    const open = std.mem.indexOfScalarPos(u8, src, at, '"') orelse
        @compileError("build.zig.zon .version is not a string");
    const close = std.mem.indexOfScalarPos(u8, src, open + 1, '"') orelse
        @compileError("build.zig.zon .version string is unterminated");
    break :blk src[open + 1 .. close];
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const version_options = b.addOptions();
    version_options.addOption([]const u8, "version", release_version);
    const build_options_module = version_options.createModule();

    // Cross-compilation options
    const build_all_targets = b.option(bool, "all-targets", "Build for all supported platforms") orelse false;

    // Add zig-tls dependency
    const tls = b.dependency("tls", .{
        .target = target,
        .optimize = optimize,
    });
    const tls_module = tls.module("tls");

    // Add zig-cli dependency
    const zig_cli_dep = b.dependency("zig_cli", .{
        .target = target,
        .optimize = optimize,
    });
    const zig_cli_module = zig_cli_dep.module("zig_cli");

    // zig-mime: the streaming MIME walker shared with the scan engine.
    // Imported as "zig-mime" so it is never confused with the in-tree adapter
    // (src/message/mime.zig), which tests reach as `mail.mime`.
    const zig_mime_dep = b.dependency("zig_mime", .{
        .target = target,
        .optimize = optimize,
    });
    const zig_mime_module = zig_mime_dep.module("mime");

    // Add zig-search-engine dependency (SearchHQ / zig-search full-text search)
    const search_engine_dep = b.dependency("search_engine", .{
        .target = target,
        .optimize = optimize,
    });
    const search_engine_module = search_engine_dep.module("search-engine");

    // Translate sqlite3.h into a Zig module (replaces @cImport in source files)
    const sqlite_module = sqliteModule(b, target, optimize);
    const sqlite_lib = buildVendoredSqlite(b, target, optimize);
    const ascii_compat_module = b.createModule(.{
        .root_source_file = b.path("src/core/ascii_compat.zig"),
    });

    // Build the webmail frontend (renders pages -> src/api/webmail_dist/*) before
    // compiling any executable, so the @embedFile'd assets in webmail_http.zig
    // are always fresh and never race with cross targets.
    // Best-effort: when bun or the webmail package is unavailable (the Docker
    // context only ships packages/zig), skip the step and embed an existing
    // pre-rendered webmail_dist instead of failing on an unspawnable command.
    const have_bun = b.findProgram(.{ .names = &.{"bun"} }) != null;
    const have_webmail_pkg = blk: {
        b.root.access(b.graph.io, "../webmail", .{}) catch break :blk false;
        break :blk true;
    };
    const webmail_build_step: ?*std.Build.Step = if (have_bun and have_webmail_pkg) blk: {
        const webmail_build = b.addSystemCommand(&.{ "bun", "run", "build" });
        webmail_build.setCwd(b.path("../webmail"));
        break :blk &webmail_build.step;
    } else null;

    // Cross-platform build step (always wired so `zig build cross` works
    // directly without also needing `-Dall-targets=true`).
    const cross_step = b.step("cross", "Build for all supported platforms");
    const cross_targets = [_]std.Build.ResolvedTarget{
        b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu }),
        b.resolveTargetQuery(.{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .gnu }),
        b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .macos }),
        b.resolveTargetQuery(.{ .cpu_arch = .aarch64, .os_tag = .macos }),
    };

    for (cross_targets) |t| {
        const install_step = buildForTarget(b, t, optimize, ascii_compat_module, build_options_module, webmail_build_step);
        cross_step.dependOn(install_step);
        if (build_all_targets) {
            b.getInstallStep().dependOn(install_step);
        }
    }

    // Single unified binary: mail
    const mail_module = b.createModule(.{
        .root_source_file = b.path("src/mail_cli.zig"),
        .target = target,
        .optimize = optimize,
    });
    mail_module.addImport("tls", tls_module);
    mail_module.addImport("search-engine", search_engine_module);
    mail_module.addImport("zig-cli", zig_cli_module);
    mail_module.addImport("zig-mime", zig_mime_module);
    mail_module.addImport("sqlite", sqlite_module);
    mail_module.addImport("ascii-compat", ascii_compat_module);
    mail_module.addImport("build-options", build_options_module);
    linkVendoredSqlite(b, mail_module, sqlite_lib);

    const mail_exe = b.addExecutable(.{
        .name = "mail",
        .root_module = mail_module,
    });

    if (webmail_build_step) |step| {
        mail_exe.step.dependOn(step);
    }

    linkPlatformLibraries(mail_exe, target);
    b.installArtifact(mail_exe);

    // Run step: mail serve
    const run_cmd = b.addRunArtifact(mail_exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    const run_step = b.step("run", "Run the mail CLI");
    run_step.dependOn(&run_cmd.step);

    // Create test step
    const test_step = b.step("test", "Run unit tests");

    const test_filter = b.option([]const u8, "test-filter", "Run tests matching this substring");

    // The coverage job runs the test programs itself: tracing `zig build test`
    // would measure the build runner rather than the tests it starts.
    const test_bins_step = b.step("test-bins", "Install the unit and RFC test programs to zig-out/test-bin");
    const test_llvm = b.option(bool, "test-llvm", "Compile the unit and RFC tests with LLVM");

    // Add tests for each module
    const test_files = [_][]const u8{
        "src/security_test.zig",
        "src/security_regression_test.zig",
        "src/errors_test.zig",
        "src/config_test.zig",
        "src/fs_compat_test.zig",
        "src/core/io_compat.zig",
        "src/core/socket_compat.zig",
        "src/core/connection_limit.zig",
        "src/mail_health_test.zig",
        "src/imap_test.zig",
        "src/pop3_test.zig",
        "src/connection_wrapper_test.zig",
        "src/webmail_session_test.zig",
        "src/eas_state_test.zig",
        "src/uid_consistency_test.zig",
        "src/antispam/spam_filter.zig",
        "src/dkim_verify_test.zig",
        "src/clamav_test.zig",
        "src/mime_test.zig",
        "src/domain_migrate_test.zig",
        "src/core/version.zig",
        "src/core/log_safe.zig",
        "src/upgrade_test.zig",
        "src/user_local_test.zig",
        "src/module_test.zig",
    };

    // RFC compliance tests
    const rfc_compliance_tests = [_][]const u8{
        "tests/rfc5321_compliance_test.zig",
        "tests/rfc5322_compliance_test.zig",
        "tests/rfc6376_dkim_rotation_test.zig",
        "tests/rfc5228_sieve_test.zig",
        "tests/rfc7672_dane_test.zig",
        "tests/rfc8461_mta_sts_test.zig",
        "tests/acme_test.zig",
        "tests/rfc8460_tls_rpt_test.zig",
        "tests/rfc8617_arc_test.zig",
        "tests/bimi_test.zig",
        "tests/rfc8058_unsubscribe_test.zig",
        "tests/autoconfig_test.zig",
        "tests/rfc5804_managesieve_test.zig",
        "tests/milter_test.zig",
        "tests/rfc6352_carddav_test.zig",
        "tests/imap_notes_test.zig",
        "tests/security_hardening_test.zig",
        "tests/imap_starttls_test.zig",
        "tests/rfc4954_smtp_auth_test.zig",
    };

    for (test_files) |test_file| {
        const test_module = b.createModule(.{
            .root_source_file = b.path(test_file),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        test_module.addImport("tls", tls_module);
        test_module.addImport("search-engine", search_engine_module);
        test_module.addImport("sqlite", sqlite_module);
        test_module.addImport("ascii-compat", ascii_compat_module);
        test_module.addImport("build-options", build_options_module);
        // upgrade_test roots at src/ and reaches cli/upgrade.zig, which builds
        // its command surface with zig-cli.
        test_module.addImport("zig-cli", zig_cli_module);
        test_module.addImport("zig-mime", zig_mime_module);
        linkVendoredSqlite(b, test_module, sqlite_lib);

        const unit_tests = b.addTest(.{
            .use_llvm = test_llvm,
            .root_module = test_module,
            .filters = if (test_filter) |filter| &.{filter} else if (std.mem.eql(u8, test_file, "src/security_regression_test.zig")) &.{"security:"} else &.{},
        });

        // The sources embed the generated webmail files, which a fresh
        // checkout does not have yet.
        if (webmail_build_step) |step| unit_tests.step.dependOn(step);

        const run_unit_tests = b.addRunArtifact(unit_tests);
        test_step.dependOn(&run_unit_tests.step);
        installTestProgram(b, test_bins_step, unit_tests, test_file);
    }

    // RFC compliance tests
    const rfc_test_step = b.step("test-rfc", "Run RFC compliance tests");

    const mail_test_module = b.createModule(.{
        .root_source_file = b.path("src/test_exports.zig"),
        .target = target,
        .optimize = optimize,
    });
    mail_test_module.addImport("tls", tls_module);
    mail_test_module.addImport("search-engine", search_engine_module);
    mail_test_module.addImport("sqlite", sqlite_module);
    mail_test_module.addImport("ascii-compat", ascii_compat_module);
    mail_test_module.addImport("build-options", build_options_module);
    mail_test_module.addImport("zig-mime", zig_mime_module);
    linkVendoredSqlite(b, mail_test_module, sqlite_lib);

    for (rfc_compliance_tests) |test_file| {
        const test_module = b.createModule(.{
            .root_source_file = b.path(test_file),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });

        test_module.addImport("mail", mail_test_module);

        const compliance_tests = b.addTest(.{
            .use_llvm = test_llvm,
            .root_module = test_module,
        });

        if (webmail_build_step) |step| compliance_tests.step.dependOn(step);

        const run_compliance_tests = b.addRunArtifact(compliance_tests);
        rfc_test_step.dependOn(&run_compliance_tests.step);
        installTestProgram(b, test_bins_step, compliance_tests, test_file);
    }

    // End-to-end tests
    const e2e_step = b.step("test-e2e", "Run end-to-end tests");
    const e2e_module = b.createModule(.{
        .root_source_file = b.path("tests/e2e_test.zig"),
        .target = target,
        .optimize = optimize,
        // It reads MAIL_E2E_SMTP with libc's getenv. macOS links libc
        // implicitly, so this compiled there and failed only on Linux CI.
        .link_libc = true,
    });
    const e2e_tests = b.addTest(.{
        .root_module = e2e_module,
    });
    const run_e2e_tests = b.addRunArtifact(e2e_tests);
    // They talk to whatever server MAIL_E2E_SMTP names, which the build
    // cache cannot see: never serve a cached result.
    run_e2e_tests.has_side_effects = true;
    e2e_step.dependOn(&run_e2e_tests.step);

    // Fuzzing tests
    const fuzz_step = b.step("test-fuzz", "Run fuzzing tests");
    const fuzz_tests = [_][]const u8{
        "tests/fuzz_test.zig",
        "tests/fuzz_mime_parser.zig",
    };
    for (fuzz_tests) |test_file| {
        const fuzz_module = b.createModule(.{
            .root_source_file = b.path(test_file),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        fuzz_module.addImport("mail", mail_test_module);
        const fuzz_program = b.addTest(.{
            .root_module = fuzz_module,
        });
        if (webmail_build_step) |step| fuzz_program.step.dependOn(step);

        const run_fuzz_tests = b.addRunArtifact(fuzz_program);
        fuzz_step.dependOn(&run_fuzz_tests.step);
    }

    // All tests step
    const test_all_step = b.step("test-all", "Run all tests (unit + rfc + e2e + fuzz)");
    test_all_step.dependOn(test_step);
    test_all_step.dependOn(rfc_test_step);
    test_all_step.dependOn(e2e_step);
    test_all_step.dependOn(fuzz_step);
}

/// Build executable for a specific target platform
fn buildForTarget(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    ascii_compat_module: *std.Build.Module,
    build_options_module: *std.Build.Module,
    webmail_build_step: ?*std.Build.Step,
) *std.Build.Step {
    const target_query = target.query;
    const triple = b.fmt("{s}-{s}", .{
        @tagName(target_query.cpu_arch orelse .x86_64),
        @tagName(target_query.os_tag orelse .linux),
    });

    // Resolve all target-dependent packages for this specific cross target.
    const target_tls = b.dependency("tls", .{
        .target = target,
        .optimize = optimize,
    });
    const target_mime = b.dependency("zig_mime", .{
        .target = target,
        .optimize = optimize,
    });
    const target_cli = b.dependency("zig_cli", .{
        .target = target,
        .optimize = optimize,
    });
    const target_search = b.dependency("search_engine", .{
        .target = target,
        .optimize = optimize,
    });
    const target_sqlite_lib = buildVendoredSqlite(b, target, optimize);

    const root_module = b.createModule(.{
        .root_source_file = b.path("src/mail_cli.zig"),
        .target = target,
        .optimize = optimize,
    });
    root_module.addImport("tls", target_tls.module("tls"));
    root_module.addImport("zig-mime", target_mime.module("mime"));
    root_module.addImport("search-engine", target_search.module("search-engine"));
    root_module.addImport("zig-cli", target_cli.module("zig_cli"));
    root_module.addImport("sqlite", sqliteModule(b, target, optimize));
    root_module.addImport("ascii-compat", ascii_compat_module);
    root_module.addImport("build-options", build_options_module);
    linkVendoredSqlite(b, root_module, target_sqlite_lib);

    const exe = b.addExecutable(.{
        .name = b.fmt("mail-{s}", .{triple}),
        .root_module = root_module,
    });
    if (webmail_build_step) |step| {
        exe.step.dependOn(step);
    }

    linkPlatformLibraries(exe, target);

    // Output under zig-out/cross/<triple>/ so the Pantry GitHub Action auto-discovers
    // and packages each platform for the release (it scans zig-out/cross/<target>/).
    const install = b.addInstallArtifact(exe, .{
        .dest_dir = .{
            .override = .{
                .custom = b.fmt("cross/{s}", .{triple}),
            },
        },
    });
    return &install.step;
}

/// Build a Zig module from the vendored sqlite3.h via translate-c.
fn sqliteModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Module {
    const translate = b.addTranslateC(.{
        .root_source_file = b.path("vendor/sqlite3.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    return translate.createModule();
}

/// Link platform-specific libraries
/// Install one test program under a name that says which file it came from.
fn installTestProgram(b: *std.Build, step: *std.Build.Step, program: *std.Build.Step.Compile, source: []const u8) void {
    const name = b.dupe(std.fs.path.stem(source));
    const install = b.addInstallArtifact(program, .{
        .dest_dir = .{ .override = .{ .custom = "test-bin" } },
        .dest_sub_path = name,
    });
    step.dependOn(&install.step);
}

fn linkPlatformLibraries(exe: *std.Build.Step.Compile, target: std.Build.ResolvedTarget) void {
    const target_query = target.query;
    const os_tag = target_query.os_tag orelse .linux;
    exe.root_module.link_libc = true;

    if (os_tag == .windows) {
        exe.root_module.linkSystemLibrary("ws2_32", .{});
        exe.root_module.linkSystemLibrary("advapi32", .{});
    }
}

/// Compile the pinned SQLite amalgamation once per target as a static library.
/// Sharing this archive across the main binary and every test target avoids
/// recompiling sqlite3.c dozens of times while keeping native and cross builds identical.
fn buildVendoredSqlite(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Compile {
    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addCSourceFile(.{
        .file = b.path("vendor/sqlite3.c"),
        .flags = &.{
            "-DSQLITE_THREADSAFE=1",
            "-DSQLITE_ENABLE_FTS5",
            "-DSQLITE_ENABLE_JSON1",
            "-DSQLITE_ENABLE_RTREE",
            "-DSQLITE_DQS=0",
        },
    });
    mod.addIncludePath(b.path("vendor"));
    return b.addLibrary(.{
        .name = "sqlite3",
        .linkage = .static,
        .root_module = mod,
    });
}

fn linkVendoredSqlite(
    b: *std.Build,
    module: *std.Build.Module,
    sqlite_lib: *std.Build.Step.Compile,
) void {
    module.link_libc = true;
    module.linkLibrary(sqlite_lib);
    module.addIncludePath(b.path("vendor"));
}
