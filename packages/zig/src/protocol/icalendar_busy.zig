//! Expand calendar occurrences for free/busy and time-range matching.
//! Availability responses expose only merged busy periods.
const std = @import("std");
const ical = @import("icalendar.zig");
const clock = @import("icalendar_time.zig");
const Allocator = std.mem.Allocator;
const Date = clock.Date;
const day: i64 = 86400;

pub const Window = struct { start: i64, end: i64 };
pub const BusyType = enum {
    busy,
    tentative,
    unavailable,

    pub fn label(self: BusyType) []const u8 {
        return switch (self) {
            .busy => "BUSY",
            .tentative => "BUSY-TENTATIVE",
            .unavailable => "BUSY-UNAVAILABLE",
        };
    }
};
pub const Period = struct { start: i64, end: i64, kind: BusyType };
pub const Grouping = enum { combined, by_type };
pub const expansion_budget: usize = 250_000;
pub const Source = struct {
    icalendar: []const u8,
    start: i64,
    end: ?i64,
    all_day: bool,
    cancelled: bool,
    tentative: bool,
    timezone: ?[]const u8 = null,
};

pub fn calculate(a: Allocator, scratch_allocator: Allocator, sources: []const Source, window: Window, timezone: []const u8, grouping: Grouping) ![]Period {
    var periods: std.ArrayList(Period) = .empty;
    const output = OccurrenceOutput{ .window = window, .busy = .{ .allocator = a, .items = &periods } };
    var budget = expansion_budget;
    for (sources) |source| {
        if (source.icalendar.len == 0) {
            const end = source.end orelse (source.start +| if (source.all_day) day else 0);
            if (!source.cancelled) try output.add(source.start, end, if (source.tentative) .tentative else .busy);
            continue;
        }
        var scratch = std.heap.ArenaAllocator.init(scratch_allocator);
        defer scratch.deinit();
        try appendResource(output, scratch.allocator(), source.icalendar, source.timezone orelse timezone, null, &budget);
    }
    std.mem.sort(Period, periods.items, {}, struct {
        fn lessThan(_: void, left: Period, right: Period) bool {
            return left.start < right.start or (left.start == right.start and left.end < right.end);
        }
    }.lessThan);
    var count: usize = 0;
    var previous: [std.meta.tags(BusyType).len]?usize = @splat(null);
    for (periods.items) |period| {
        const slot = &previous[if (grouping == .combined) 0 else @backingInt(period.kind)];
        if (slot.*) |index| {
            if (period.start <= periods.items[index].end) {
                periods.items[index].end = @max(periods.items[index].end, period.end);
                continue;
            }
        }
        periods.items[count] = period;
        slot.* = count;
        count += 1;
    }
    return periods.items[0..count];
}

test "combined busy periods preserve each calendar's floating time zone" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:floating\r\n" ++
        "DTSTART:20281106T090000\r\nDTEND:20281106T100000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    const source: Source = .{
        .icalendar = ics,
        .start = 0,
        .end = null,
        .all_day = false,
        .cancelled = false,
        .tentative = false,
    };
    var new_york = source;
    new_york.timezone = "America/New_York";
    const periods = try calculate(arena.allocator(), a, &.{ source, new_york }, .{
        .start = Date.parse("20281106T000000Z").?.epoch(),
        .end = Date.parse("20281107T000000Z").?.epoch(),
    }, "UTC", .combined);
    try std.testing.expectEqualSlices(Period, &.{
        .{ .start = Date.parse("20281106T090000Z").?.epoch(), .end = Date.parse("20281106T100000Z").?.epoch(), .kind = .busy },
        .{ .start = Date.parse("20281106T140000Z").?.epoch(), .end = Date.parse("20281106T150000Z").?.epoch(), .kind = .busy },
    }, periods);
}

test "a series that began long ago costs no more than a new one" {
    const t = std.testing;
    const Case = struct { rule: []const u8, start: []const u8, hit: []const u8 };
    for ([_]Case{
        .{ .rule = "FREQ=YEARLY", .start = "16040229", .hit = "20280229" },
        .{ .rule = "FREQ=YEARLY;INTERVAL=3", .start = "19500614", .hit = "20280614" },
        .{ .rule = "FREQ=MONTHLY;BYDAY=2TU", .start = "19700113", .hit = "20281114" },
        .{ .rule = "FREQ=MONTHLY;INTERVAL=5;BYMONTHDAY=-1", .start = "20200131", .hit = "20281031" },
        .{ .rule = "FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE", .start = "20180101", .hit = "20281108" },
        .{ .rule = "FREQ=DAILY;INTERVAL=3", .start = "20000101", .hit = "20281108" },
    }) |case| {
        var text: [512]u8 = undefined;
        const ics = try std.fmt.bufPrint(&text, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:old\r\n" ++
            "DTSTART;VALUE=DATE:{s}\r\nDURATION:P1D\r\nRRULE:{s}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n", .{ case.start, case.rule });
        const source: Source = .{ .icalendar = ics, .start = 0, .end = null, .all_day = true, .cancelled = false, .tentative = false };
        var stamp: [32]u8 = undefined;
        const hit = Date.parse(try std.fmt.bufPrint(&stamp, "{s}T000000Z", .{case.hit})).?.epoch();
        // Exactly on the day it falls, and on neither side of it.
        for ([_]i64{ -1, 0, 1 }) |offset| {
            var budget: usize = 1000;
            const start = hit + offset * day;
            const found = try overlaps(t.allocator, source, .{ .start = start, .end = start + day }, "UTC", null, &budget);
            t.expectEqual(offset == 0, found) catch |err| {
                std.debug.print("{s} from {s}, day {d}\n", .{ case.rule, case.start, offset });
                return err;
            };
        }
    }
    // A long event is found by its tail.
    const trip = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:trip\r\nDTSTART;VALUE=DATE:19801215\r\n" ++
        "DURATION:P40D\r\nRRULE:FREQ=YEARLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    var budget: usize = 1000;
    const january = Date.parse("20280120T000000Z").?.epoch();
    try t.expect(try overlaps(t.allocator, .{ .icalendar = trip, .start = 0, .end = null, .all_day = true, .cancelled = false, .tentative = false }, .{ .start = january, .end = january + day }, "UTC", null, &budget));
}

pub fn overlaps(a: Allocator, source: Source, window: Window, timezone: []const u8, query_zone: ?clock.Zone, budget: *usize) !bool {
    if (source.icalendar.len == 0) {
        const end = source.end orelse (source.start +| if (source.all_day) day else 0);
        return !source.cancelled and occurrenceOverlaps(window, source.start, end);
    }
    var scratch = std.heap.ArenaAllocator.init(a);
    defer scratch.deinit();
    appendResource(.{ .window = window }, scratch.allocator(), source.icalendar, timezone, query_zone, budget) catch |err| switch (err) {
        error.OccurrenceFound => return true,
        else => return err,
    };
    return false;
}

pub const Instance = struct {
    start: i64,
    end: i64,
    recurrence_id: i64,
    all_day: bool,
    tentative: bool,
    master: ?ical.Component,
    replacement: ?ical.Component,
};

/// Resolve a recurrence ID on the original grid, even if an override moved
/// the occurrence. Return UTC times for timed events and civil dates for DATE.
pub fn findInstance(arena: Allocator, source: []const u8, timezone: []const u8, stamp: i64) !?Instance {
    var selection = InstanceSelection{ .stamp = stamp };
    var budget = expansion_budget;
    appendResource(.{
        .window = .{ .start = stamp, .end = stamp + 1 },
        .instance = &selection,
    }, arena, source, timezone, null, &budget) catch |err| switch (err) {
        error.OccurrenceFound => return selection.result,
        else => return err,
    };
    return null;
}

const InstanceSelection = struct { stamp: i64, master: ?ical.Component = null, result: ?Instance = null };

const OccurrenceOutput = struct {
    window: Window,
    busy: ?struct { allocator: Allocator, items: *std.ArrayList(Period) } = null,
    instance: ?*InstanceSelection = null,

    fn add(self: OccurrenceOutput, start: i64, end: i64, kind: BusyType) !void {
        if (self.busy) |periods| {
            return appendPeriod(periods.allocator, periods.items, self.window, start, end, kind);
        }
        if (occurrenceOverlaps(self.window, start, end)) return error.OccurrenceFound;
    }

    fn ignores(self: OccurrenceOutput, status: Event.Status, transparent: bool) bool {
        return status == .cancelled or (self.busy != null and transparent);
    }

    fn addEvent(self: OccurrenceOutput, nominal: Moment, start: Moment, end: i64, kind: BusyType, replacement: ?ical.Component) !void {
        if (self.instance) |selection| {
            if (nominal.stamp() != selection.stamp) return;
            const all_day = start.date.kind == .date;
            const civil_end = if (all_day and start.zone != null)
                (start.zone.?.dateAt(end, .date) orelse return error.InvalidCalendar).epoch()
            else
                end;
            selection.result = .{
                .start = if (all_day) start.date.epoch() else start.stamp(),
                .end = civil_end,
                .recurrence_id = if (all_day) nominal.date.epoch() else selection.stamp,
                .all_day = all_day,
                .tentative = kind == .tentative,
                .master = selection.master,
                .replacement = replacement,
            };
            return error.OccurrenceFound;
        }
        try self.add(start.stamp(), end, kind);
    }
};

fn occurrenceOverlaps(window: Window, start: i64, end: i64) bool {
    if (start == end) return window.start <= start and start < window.end;
    return window.start < end and start < window.end;
}

fn appendPeriod(a: Allocator, periods: *std.ArrayList(Period), window: Window, start: i64, end: i64, kind: BusyType) !void {
    const clipped = Period{ .start = @max(window.start, start), .end = @min(window.end, end), .kind = kind };
    if (clipped.start >= clipped.end) return;
    if (periods.items.len >= 32_000) return error.AvailabilityLimit;
    try periods.append(a, clipped);
}

const Zones = struct {
    parsed: std.StringHashMapUnmanaged(clock.Zone) = .empty,
    embedded: std.StringHashMapUnmanaged(ical.Component) = .empty,

    fn include(self: *Zones, a: Allocator, component: ical.Component) !void {
        const name = try ical.componentText(a, component, "TZID") orelse return error.InvalidCalendar;
        const entry = try self.embedded.getOrPut(a, name);
        if (entry.found_existing and !std.mem.eql(u8, entry.value_ptr.bytes, component.bytes)) return error.InvalidCalendar;
        entry.value_ptr.* = component;
    }

    fn get(self: *Zones, a: Allocator, name: []const u8) !clock.Zone {
        if (self.parsed.get(name)) |value| return value;
        const component: ical.Component = self.embedded.get(name) orelse .{
            .name = "VTIMEZONE",
            .bytes = clock.bundledTimezone(name) orelse return error.AvailabilityUnsupported,
        };
        const zone = try clock.Zone.parse(a, component);
        try self.parsed.put(a, name, zone);
        return zone;
    }
};

const Moment = struct {
    date: Date,
    zone: ?clock.Zone,

    fn read(a: Allocator, zones: *Zones, value: []const u8, property: ical.Property, fallback: ?clock.Zone) !Moment {
        const date = Date.parse(value) orelse return error.InvalidCalendar;
        const zone = if (date.kind == .utc) null else if (property.param("TZID")) |name|
            if (std.ascii.eqlIgnoreCase(name, "UTC")) null else try zones.get(a, name)
        else
            fallback;
        return .{ .date = date, .zone = zone };
    }

    pub fn stamp(self: Moment) i64 {
        return self.date.epoch() - (if (self.zone) |zone| zone.offsetAt(self.date) else 0);
    }

    fn withDate(self: Moment, date: Date) Moment {
        return .{ .date = date, .zone = self.zone };
    }

    fn wallIn(self: Moment, target: ?clock.Zone) !i64 {
        if (target) |zone| {
            if (self.zone) |source| {
                if (zone.rules.ptr == source.rules.ptr) return self.date.epoch();
            }
            const date = zone.dateAt(self.stamp(), self.date.kind) orelse return error.AvailabilityUnsupported;
            return date.epoch();
        }
        return self.stamp();
    }
};

/// Find and move range anchors on the original recurrence grid. Explicit
/// occurrence overrides occupy their own slots and are skipped by projection.
pub const RangeProjection = struct {
    zones: Zones = .{},
    seed: Moment,
    seed_field: ical.Property,
    master: ical.Component,

    pub const Nominal = struct {
        field: ical.Property,
        period: ?Length = null,
    };

    pub fn init(a: Allocator, master: ical.Component, components: []const ical.Component) !RangeProjection {
        return initWithTimezone(a, master, components, "UTC");
    }

    pub fn initWithTimezone(a: Allocator, master: ical.Component, components: []const ical.Component, timezone: []const u8) !RangeProjection {
        var zones: Zones = .{};
        for (components) |component| {
            if (std.ascii.eqlIgnoreCase(component.name, "VTIMEZONE")) try zones.include(a, component);
        }
        const event = try Event.read(a, master);
        const field = event.start orelse return error.InvalidCalendar;
        const fallback = if (field.value.len == 15 and field.param("TZID") == null and !std.ascii.eqlIgnoreCase(timezone, "UTC"))
            try zones.get(a, timezone)
        else
            null;
        const seed = try Moment.read(a, &zones, field.value, field, fallback);
        return .{ .zones = zones, .seed = seed, .seed_field = field, .master = master };
    }

    pub fn seedEnd(self: *RangeProjection, a: Allocator) !i64 {
        return (try (try Event.read(a, self.master)).length(a, &self.zones, self.seed)).end(self.seed);
    }

    pub fn stamp(self: *RangeProjection, a: Allocator, field: ical.Property) !i64 {
        const moment = try Moment.read(a, &self.zones, field.value, field, self.seed.zone);
        return moment.stamp();
    }

    pub fn next(self: *RangeProjection, a: Allocator, after: i64, before: i64, occupied: []const i64, budget: *usize) !?Nominal {
        return self.nextNominal(a, after, before, occupied, budget, false);
    }

    pub fn nextNominal(self: *RangeProjection, a: Allocator, after: i64, before: i64, occupied: []const i64, budget: *usize, include_excluded: bool) !?Nominal {
        if (after >= before) return null;
        var excluded: std.AutoHashMapUnmanaged(i64, void) = .empty;
        for (occupied) |key| try excluded.put(a, key, {});
        var fields = ical.Properties.init(self.master);
        while (try fields.next(a)) |field| {
            if (include_excluded or !field.named("EXDATE")) continue;
            var values = std.mem.splitScalar(u8, field.value, ',');
            while (values.next()) |value| {
                const removed = try Moment.read(a, &self.zones, value, field, self.seed.zone);
                try excluded.put(a, removed.stamp(), {});
            }
        }
        var search: NominalSearch = .{ .after = after, .before = before };
        _ = search.consider(self.seed, null, &excluded);
        fields = ical.Properties.init(self.master);
        while (try fields.next(a)) |field| {
            if (!field.named("RDATE")) continue;
            var values = std.mem.splitScalar(u8, field.value, ',');
            while (values.next()) |value| {
                const split = std.mem.indexOfScalar(u8, value, '/') orelse value.len;
                const start = try Moment.read(a, &self.zones, value[0..split], field, self.seed.zone);
                const period: ?Length = if (split == value.len) null else blk: {
                    const end = value[split + 1 ..];
                    if (clock.duration(end)) |length| break :blk .{ .wall = length };
                    const finish = try Moment.read(a, &self.zones, end, field, self.seed.zone);
                    break :blk .{ .exact = finish.stamp() - start.stamp() };
                };
                if (period) |length| {
                    if (start.date.kind == .date or length.end(start) <= start.stamp()) return error.InvalidCalendar;
                }
                _ = search.consider(start, period, &excluded);
            }
        }
        var expansion = Expansion{
            .output = .{ .window = .{ .start = after, .end = before } },
            .seed = self.seed,
            .length = .{ .exact = 0 },
            .kind = null,
            .ranges = &.{},
            .exclude = &excluded,
            .budget = budget,
            .nominal = &search,
        };
        fields = ical.Properties.init(self.master);
        while (try fields.next(a)) |field| {
            if (!field.named("RRULE")) continue;
            expansion.output.window.end = if (search.best) |best| best.start.stamp() + 1 else before;
            try expansion.rule(a, try Rule.parse(a, field.value));
        }
        const best = search.best orelse return null;
        const wall = try best.start.wallIn(self.seed.zone);
        const date = Date.fromEpoch(wall, self.seed.date.kind);
        if (self.seed.withDate(date).stamp() != best.start.stamp()) return error.AvailabilityUnsupported;
        var field = self.seed_field;
        field.name = "RECURRENCE-ID";
        field.value = try formatDate(a, date);
        return .{ .field = field, .period = best.period };
    }

    pub fn move(self: *RangeProjection, a: Allocator, component: ical.Component, anchor: Nominal, future: bool) !ical.Component {
        const event = try Event.read(a, component);
        const original = event.recurrence_id orelse return error.InvalidCalendar;
        const old_anchor = try Moment.read(a, &self.zones, original.value, original, self.seed.zone);
        const new_anchor = try Moment.read(a, &self.zones, anchor.field.value, anchor.field, self.seed.zone);
        const delta = try new_anchor.wallIn(self.seed.zone) - try old_anchor.wallIn(self.seed.zone);
        if ((old_anchor.date.kind == .date) != (new_anchor.date.kind == .date)) return error.InvalidCalendar;
        const start_field = event.start orelse return error.InvalidCalendar;
        const start = try Moment.read(a, &self.zones, start_field.value, start_field, self.seed.zone);
        const shifted = start.withDate(Date.fromEpoch(start.date.epoch() + delta, start.date.kind));

        var output: ical.Export = .{ .allocator = a };
        try output.events.appendSlice(a, "BEGIN:VEVENT\r\n");
        var properties = ical.Properties.init(component);
        while (try properties.next(a)) |property| {
            if (property.named("RECURRENCE-ID")) {
                const kind = if (new_anchor.date.kind == .date) ";VALUE=DATE" else "";
                const tz = if (anchor.field.param("TZID")) |name| try std.fmt.allocPrint(a, ";TZID=\"{s}\"", .{name}) else "";
                const range = if (future) ";RANGE=THISANDFUTURE" else "";
                try output.foldedLine(&output.events, try std.fmt.allocPrint(a, "RECURRENCE-ID{s}{s}{s}:{s}", .{ kind, tz, range, anchor.field.value }));
            } else if (property.named("DTSTART")) {
                try emitProperty(&output, property, try formatDate(a, shifted.date));
            } else if (property.named("DTEND")) {
                const previous_end = try Moment.read(a, &self.zones, property.value, property, start.zone);
                const end = (try event.length(a, &self.zones, start)).end(shifted);
                try emitDateEnd(&output, property, previous_end, end);
            } else {
                try emitProperty(&output, property, property.value);
            }
        }
        if (anchor.period) |length| {
            if (!future and event.finish == null and event.duration == null) {
                try emitDateEnd(&output, .{ .name = "DTEND", .params = start_field.params, .value = "" }, shifted, length.end(shifted));
            }
        }
        for (try ical.childComponents(a, component)) |child| try output.addComponent(&output.events, a, child);
        try output.events.appendSlice(a, "END:VEVENT\r\n");
        return .{ .name = "VEVENT", .bytes = output.events.items };
    }
};

const NominalSearch = struct {
    after: i64,
    before: i64,
    best: ?struct { start: Moment, period: ?Length } = null,

    fn consider(self: *NominalSearch, candidate: Moment, period: ?Length, excluded: *const std.AutoHashMapUnmanaged(i64, void)) bool {
        const key = candidate.stamp();
        if (key <= self.after or key >= self.before or excluded.contains(key)) return false;
        if (self.best) |best| {
            if (key > best.start.stamp() or (key == best.start.stamp() and period == null)) return true;
        }
        self.best = .{ .start = candidate, .period = period };
        return true;
    }
};

fn emitProperty(output: *ical.Export, property: ical.Property, value: []const u8) !void {
    const params = if (property.params.len > 0) ";" else "";
    try output.foldedLine(&output.events, try std.fmt.allocPrint(output.allocator, "{s}{s}{s}:{s}", .{ property.name, params, property.params, value }));
}

fn emitDateEnd(output: *ical.Export, property: ical.Property, template: Moment, end: i64) !void {
    const local = if (template.zone) |zone| zone.dateAt(end, template.date.kind) else Date.fromEpoch(end, template.date.kind);
    if (local) |date| {
        try emitProperty(output, property, try formatDate(output.allocator, date));
    } else {
        if (template.date.kind == .date) return error.InvalidCalendar;
        try emitProperty(output, .{ .name = property.name, .params = "", .value = "" }, try formatDate(output.allocator, Date.fromEpoch(end, .utc)));
    }
}

fn formatDate(a: Allocator, date: Date) ![]const u8 {
    if (date.year < 1 or date.year > 9999) return error.InvalidCalendar;
    const year: u16 = @intCast(date.year);
    const seconds: u32 = @intCast(date.seconds);
    if (date.kind == .date) return std.fmt.allocPrint(a, "{d:0>4}{d:0>2}{d:0>2}", .{ year, date.month, date.day });
    return std.fmt.allocPrint(a, "{d:0>4}{d:0>2}{d:0>2}T{d:0>2}{d:0>2}{d:0>2}{s}", .{
        year,                               date.month, date.day, seconds / 3600, seconds / 60 % 60, seconds % 60,
        if (date.kind == .utc) "Z" else "",
    });
}

const Length = union(enum) {
    exact: i64,
    wall: clock.Duration,

    fn end(self: Length, start: Moment) i64 {
        return switch (self) {
            .exact => |seconds| start.stamp() + seconds,
            .wall => |interval| start.withDate(Date.fromEpoch(start.date.epoch() + interval.days * day, start.date.kind)).stamp() + interval.seconds,
        };
    }

    fn wallSeconds(self: Length) i64 {
        return switch (self) {
            .exact => |seconds| seconds,
            .wall => |interval| interval.days * day + interval.seconds,
        };
    }
};

const Event = struct {
    component: ical.Component,
    start: ?ical.Property = null,
    finish: ?ical.Property = null,
    duration: ?[]const u8 = null,
    recurrence_id: ?ical.Property = null,
    status: ?Status = null,
    transparent: ?bool = null,

    const Status = enum { confirmed, tentative, cancelled };

    fn busyKind(self: Event, output: OccurrenceOutput, master: Event) ?BusyType {
        const status = self.status orelse master.status orelse .confirmed;
        if (output.ignores(status, self.transparent orelse master.transparent orelse false)) return null;
        return if (status == .tentative) .tentative else .busy;
    }

    fn read(a: Allocator, component: ical.Component) !Event {
        var event = Event{ .component = component };
        var fields = ical.Properties.init(component);
        while (try fields.next(a)) |field| {
            if (field.named("DTSTART")) event.start = field;
            if (field.named("DTEND")) event.finish = field;
            if (field.named("DURATION")) event.duration = field.value;
            if (field.named("RECURRENCE-ID")) event.recurrence_id = field;
            if (field.named("TRANSP")) event.transparent = std.ascii.eqlIgnoreCase(field.value, "TRANSPARENT");
            if (field.named("STATUS")) event.status = if (std.ascii.eqlIgnoreCase(field.value, "CANCELLED"))
                .cancelled
            else if (std.ascii.eqlIgnoreCase(field.value, "TENTATIVE"))
                .tentative
            else
                .confirmed;
            if (field.named("EXRULE")) return error.AvailabilityUnsupported;
        }
        return event;
    }

    fn length(self: Event, a: Allocator, zones: *Zones, start: Moment) !Length {
        if (self.finish) |field| {
            const end = try Moment.read(a, zones, field.value, field, start.zone);
            if (self.duration != null or end.stamp() < start.stamp() or (start.date.kind == .date) != (end.date.kind == .date))
                return error.InvalidCalendar;
            return if (start.date.kind == .date)
                .{ .wall = .{ .days = @divExact(end.date.epoch() - start.date.epoch(), day) } }
            else
                .{ .exact = end.stamp() - start.stamp() };
        }
        if (self.duration) |raw| {
            const interval = clock.duration(raw) orelse return error.InvalidCalendar;
            if (start.date.kind == .date and interval.seconds != 0) return error.InvalidCalendar;
            return .{ .wall = interval };
        }
        return if (start.date.kind == .date) .{ .wall = .{ .days = 1 } } else .{ .exact = 0 };
    }
};

const RangeEdit = struct {
    key: i64,
    replacement: ?Replacement,

    const Replacement = struct {
        shift: i64,
        anchor: Moment,
        length: ?Length,
        kind: BusyType,
        component: ical.Component,
    };

    fn lessThan(_: void, lhs: RangeEdit, rhs: RangeEdit) bool {
        return lhs.key < rhs.key;
    }

    fn anchorOrder(key: i64, item: RangeEdit) std.math.Order {
        return std.math.order(key, item.key);
    }
};

fn appendStoredFreeBusy(a: Allocator, periods: *std.ArrayList(Period), scratch: Allocator, component: ical.Component, window: Window) !void {
    var fields = ical.Properties.init(component);
    while (try fields.next(scratch)) |field| {
        if (!field.named("FREEBUSY")) continue;
        const kind = if (field.param("FBTYPE")) |name| blk: {
            if (std.ascii.eqlIgnoreCase(name, "FREE")) continue;
            if (std.ascii.eqlIgnoreCase(name, "BUSY-TENTATIVE")) break :blk BusyType.tentative;
            if (std.ascii.eqlIgnoreCase(name, "BUSY-UNAVAILABLE")) break :blk BusyType.unavailable;
            break :blk BusyType.busy;
        } else .busy;
        var values = std.mem.splitScalar(u8, field.value, ',');
        while (values.next()) |value| {
            const slash = std.mem.indexOfScalar(u8, value, '/') orelse return error.InvalidCalendar;
            const start = Date.parse(value[0..slash]) orelse return error.InvalidCalendar;
            if (start.kind != .utc) return error.InvalidCalendar;
            const right = value[slash + 1 ..];
            const end = if (clock.duration(right)) |duration|
                start.epoch() + duration.days * day + duration.seconds
            else blk: {
                const date = Date.parse(right) orelse return error.InvalidCalendar;
                if (date.kind != .utc) return error.InvalidCalendar;
                break :blk date.epoch();
            };
            if (end <= start.epoch()) return error.InvalidCalendar;
            try appendPeriod(a, periods, window, start.epoch(), end, kind);
        }
    }
}

fn appendResource(output: OccurrenceOutput, scratch: Allocator, source: []const u8, timezone: []const u8, query_zone: ?clock.Zone, budget: *usize) !void {
    var zones = Zones{};
    var master: ?Event = null;
    var detached: std.ArrayList(Event) = .empty;
    for (try ical.components(scratch, source)) |component| {
        if (std.ascii.eqlIgnoreCase(component.name, "VTIMEZONE")) {
            try zones.include(scratch, component);
        } else if (std.ascii.eqlIgnoreCase(component.name, "VEVENT")) {
            const event = try Event.read(scratch, component);
            if (event.recurrence_id != null) {
                try detached.append(scratch, event);
            } else {
                if (master != null) return error.InvalidCalendar;
                master = event;
            }
        } else if (std.ascii.eqlIgnoreCase(component.name, "VFREEBUSY")) {
            if (output.busy) |periods| try appendStoredFreeBusy(periods.allocator, periods.items, scratch, component, output.window);
        } else if (!std.ascii.eqlIgnoreCase(component.name, "VTODO") and !std.ascii.eqlIgnoreCase(component.name, "VJOURNAL")) {
            if (output.busy != null) return error.AvailabilityUnsupported;
        }
    }
    if (master == null and detached.items.len == 0) return;
    const fallback = query_zone orelse if (std.ascii.eqlIgnoreCase(timezone, "UTC")) null else try zones.get(scratch, timezone);
    const event = master orelse {
        if (output.busy != null) return error.InvalidCalendar;
        for (detached.items) |item| {
            if (output.ignores(item.status orelse .confirmed, item.transparent orelse false)) continue;
            if (item.recurrence_id.?.param("RANGE") != null) return error.AvailabilityUnsupported;
            const field = item.start orelse return error.InvalidCalendar;
            const start = try Moment.read(scratch, &zones, field.value, field, if (output.instance != null and field.value.len == 8) null else fallback);
            const length = try item.length(scratch, &zones, start);
            const recurrence = if (output.instance != null) blk: {
                const original = item.recurrence_id.?;
                break :blk try Moment.read(scratch, &zones, original.value, original, start.zone);
            } else start;
            const kind: BusyType = if (item.status == .tentative) .tentative else .busy;
            try output.addEvent(recurrence, start, length.end(start), kind, item.component);
        }
        return;
    };
    if (output.instance) |selection| selection.master = event.component;
    const start_field = event.start orelse return error.InvalidCalendar;
    const start = try Moment.read(scratch, &zones, start_field.value, start_field, if (output.instance != null and start_field.value.len == 8) null else fallback);
    const length = try event.length(scratch, &zones, start);
    var exclude: std.AutoHashMapUnmanaged(i64, void) = .empty;
    var ranges: std.ArrayList(RangeEdit) = .empty;
    for (detached.items) |item| {
        const original = item.recurrence_id.?;
        const range = original.param("RANGE");
        if (range) |value| if (!std.ascii.eqlIgnoreCase(value, "THISANDFUTURE")) return error.AvailabilityUnsupported;
        const recurrence = try Moment.read(scratch, &zones, original.value, original, start.zone);
        const key = recurrence.stamp();
        if ((try exclude.getOrPut(scratch, key)).found_existing) return error.InvalidCalendar;
        const kind = item.busyKind(output, event) orelse {
            if (range != null) try ranges.append(scratch, .{ .key = key, .replacement = null });
            continue;
        };
        const start_value = item.start orelse return error.InvalidCalendar;
        const moved = try Moment.read(scratch, &zones, start_value.value, start_value, start.zone);
        if ((moved.date.kind == .date) != (start.date.kind == .date) or (recurrence.date.kind == .date) != (start.date.kind == .date))
            return error.InvalidCalendar;
        const modified_length = if (item.finish == null and item.duration == null) null else try item.length(scratch, &zones, moved);
        if (range != null) try ranges.append(scratch, .{
            .key = key,
            .replacement = .{
                .shift = moved.date.epoch() - try recurrence.wallIn(start.zone),
                .anchor = moved,
                .length = modified_length,
                .kind = kind,
                .component = item.component,
            },
        });
        try output.addEvent(recurrence, moved, (modified_length orelse length).end(moved), kind, item.component);
    }
    const kind = event.busyKind(output, event);
    if (kind == null and ranges.items.len == 0) return;
    std.mem.sort(RangeEdit, ranges.items, {}, RangeEdit.lessThan);

    var properties = ical.Properties.init(event.component);
    while (try properties.next(scratch)) |property| {
        if (!property.named("EXDATE")) continue;
        var values = std.mem.splitScalar(u8, property.value, ',');
        while (values.next()) |value| {
            const removed = try Moment.read(scratch, &zones, value, property, start.zone);
            try exclude.put(scratch, removed.stamp(), {});
        }
    }
    // Explicit RDATE periods can replace the event's usual duration.
    const ExplicitInstance = struct { start: Moment, length: ?Length };
    var included: std.AutoHashMapUnmanaged(i64, ExplicitInstance) = .empty;
    properties = ical.Properties.init(event.component);
    while (try properties.next(scratch)) |property| {
        if (!property.named("RDATE")) continue;
        var values = std.mem.splitScalar(u8, property.value, ',');
        while (values.next()) |value| {
            const division = std.mem.indexOfScalar(u8, value, '/') orelse value.len;
            const candidate = try Moment.read(scratch, &zones, value[0..division], property, start.zone);
            if (exclude.contains(candidate.stamp())) continue;
            const period: ?Length = if (division == value.len) null else blk: {
                const right = value[division + 1 ..];
                if (clock.duration(right)) |interval| break :blk .{ .wall = interval };
                const finish = try Moment.read(scratch, &zones, right, property, start.zone);
                break :blk .{ .exact = finish.stamp() - candidate.stamp() };
            };
            const explicit = try included.getOrPut(scratch, candidate.stamp());
            if (period) |duration| {
                if (candidate.date.kind == .date or duration.end(candidate) <= candidate.stamp()) return error.InvalidCalendar;
                if (explicit.found_existing) {
                    if (explicit.value_ptr.length) |prior| {
                        if (prior.end(explicit.value_ptr.start) != duration.end(candidate)) return error.InvalidCalendar;
                        continue;
                    }
                }
            } else if (explicit.found_existing) {
                continue;
            }
            explicit.value_ptr.* = .{ .start = candidate, .length = period };
        }
    }
    var expansion = Expansion{
        .output = output,
        .seed = start,
        .length = length,
        .kind = kind,
        .ranges = ranges.items,
        .exclude = &exclude,
        .budget = budget,
    };
    var explicit = included.iterator();
    while (explicit.next()) |item| {
        try expansion.add(item.value_ptr.start, item.value_ptr.length orelse length);
        try exclude.put(scratch, item.key_ptr.*, {});
    }
    try expansion.append(start);
    properties = ical.Properties.init(event.component);
    while (try properties.next(scratch)) |property| {
        if (property.named("RRULE")) try expansion.rule(scratch, try Rule.parse(scratch, property.value));
    }
}

const Frequency = enum { secondly, minutely, hourly, daily, weekly, monthly, yearly };
const Weekday = struct { day_of_week: i64, ordinal: i8 = 0 };

pub const Rule = struct {
    frequency: Frequency,
    interval: i64 = 1,
    count: ?i64 = null,
    until: ?Date = null,
    week_start: i64 = 1, // Monday
    months: u12 = 0,
    weekdays: []const Weekday = &.{},
    month_days: []const i8 = &.{},
    year_days: []const i16 = &.{},
    positions: []const i16 = &.{},
    hours: u64 = 0,
    minutes: u64 = 0,
    seconds: u64 = 0,

    pub fn parse(a: Allocator, source: []const u8) !Rule {
        var result: Rule = .{ .frequency = .daily };
        var frequency: ?Frequency = null;
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        var parts = std.mem.splitScalar(u8, source, ';');
        while (parts.next()) |part| {
            const equals = std.mem.indexOfScalar(u8, part, '=') orelse return error.InvalidCalendar;
            const name = try std.ascii.allocUpperString(a, part[0..equals]);
            const value = part[equals + 1 ..];
            if ((try seen.getOrPut(a, name)).found_existing) return error.InvalidCalendar;
            if (std.mem.eql(u8, name, "FREQ")) {
                const lower = try std.ascii.allocLowerString(a, value);
                frequency = std.meta.stringToEnum(Frequency, lower) orelse return error.AvailabilityUnsupported;
            } else if (std.mem.eql(u8, name, "INTERVAL")) {
                result.interval = try int(i64, value, 1, 9999);
            } else if (std.mem.eql(u8, name, "COUNT")) {
                result.count = try int(i64, value, 1, std.math.maxInt(i32));
            } else if (std.mem.eql(u8, name, "UNTIL")) {
                result.until = Date.parse(value) orelse return error.InvalidCalendar;
            } else if (std.mem.eql(u8, name, "WKST")) {
                result.week_start = weekday(value) orelse return error.InvalidCalendar;
            } else if (std.mem.eql(u8, name, "BYMONTH")) {
                var values = std.mem.splitScalar(u8, value, ',');
                while (values.next()) |month| result.months |= @as(u12, 1) << @intCast((try int(u8, month, 1, 12)) - 1);
            } else if (std.mem.eql(u8, name, "BYMONTHDAY")) {
                result.month_days = try intList(i8, a, value, 31);
            } else if (std.mem.eql(u8, name, "BYYEARDAY")) {
                result.year_days = try intList(i16, a, value, 366);
            } else if (std.mem.eql(u8, name, "BYHOUR")) {
                result.hours = try timeMask(value, 23);
            } else if (std.mem.eql(u8, name, "BYMINUTE")) {
                result.minutes = try timeMask(value, 59);
            } else if (std.mem.eql(u8, name, "BYSECOND")) {
                result.seconds = try timeMask(value, 60);
            } else if (std.mem.eql(u8, name, "BYSETPOS")) {
                result.positions = try intList(i16, a, value, 366);
            } else if (std.mem.eql(u8, name, "BYDAY")) {
                var items: std.ArrayList(Weekday) = .empty;
                var values = std.mem.splitScalar(u8, value, ',');
                while (values.next()) |item| {
                    if (item.len < 2) return error.InvalidCalendar;
                    const prefix = item[0 .. item.len - 2];
                    const ordinal = if (prefix.len == 0) 0 else try int(i8, prefix, -53, 53);
                    try items.append(a, .{ .day_of_week = weekday(item[item.len - 2 ..]) orelse return error.InvalidCalendar, .ordinal = ordinal });
                }
                result.weekdays = items.items;
            } else return error.AvailabilityUnsupported;
        }
        result.frequency = frequency orelse return error.InvalidCalendar;
        if (result.count != null and result.until != null) return error.InvalidCalendar;
        if (result.frequency == .weekly and result.month_days.len != 0) return error.InvalidCalendar;
        switch (result.frequency) {
            .daily, .weekly, .monthly => if (result.year_days.len != 0) return error.InvalidCalendar,
            else => {},
        }
        for (result.weekdays) |item| {
            if (item.ordinal != 0 and result.frequency != .monthly and result.frequency != .yearly)
                return error.InvalidCalendar;
        }
        return result;
    }

    pub fn matches(self: Rule, seed: Date, date: Date) bool {
        if (self.months != 0 and self.months & (@as(u12, 1) << @intCast(date.month - 1)) == 0) return false;
        if (self.frequency == .yearly and self.months == 0 and self.month_days.len == 0 and
            self.year_days.len == 0 and self.weekdays.len == 0 and date.month != seed.month)
            return false;
        if (self.year_days.len != 0) {
            const year_start = monthStart(date.year, 0);
            const year_end = monthStart(date.year + 1, 0);
            if (!matchesOrdinal(i16, self.year_days, @divFloor(date.epoch() - year_start, day) + 1, @divExact(year_end - year_start, day)))
                return false;
        }
        const month_start = dayStart(.{ .year = date.year, .month = date.month, .day = 1, .seconds = 0, .kind = .date });
        const month_end = monthStart(date.year, @as(i64, date.month));
        const days_in_month = @divExact(month_end - month_start, day);
        if (self.month_days.len != 0 and !matchesOrdinal(i8, self.month_days, date.day, days_in_month)) return false;
        if (self.weekdays.len == 0) {
            if (self.frequency == .weekly) return dayOfWeek(date.epoch()) == dayOfWeek(seed.epoch());
            if ((self.frequency == .monthly or self.frequency == .yearly) and self.month_days.len == 0 and self.year_days.len == 0)
                return date.day == seed.day;
            return true;
        }
        const dow = dayOfWeek(date.epoch());
        for (self.weekdays) |entry| {
            if (entry.day_of_week != dow) continue;
            if (entry.ordinal == 0) return true;
            const first = if (self.frequency == .yearly and self.months == 0) monthStart(date.year, 0) else month_start;
            const last = if (self.frequency == .yearly and self.months == 0) monthStart(date.year + 1, 0) else month_end;
            const ordinal = if (entry.ordinal > 0)
                @divFloor(dayStart(date) - first, 7 * day) + 1
            else
                -1 - @divFloor(last - day - dayStart(date), 7 * day);
            if (ordinal == entry.ordinal) return true;
        }
        return false;
    }

    fn fixedPeriod(self: Rule) ?i64 {
        return switch (self.frequency) {
            .secondly => 1,
            .minutely => 60,
            .hourly => 3600,
            .daily => day,
            .weekly => 7 * day,
            .monthly, .yearly => null,
        };
    }

    fn firstPeriod(self: Rule, seed: Date) i64 {
        return switch (self.frequency) {
            .weekly => dayStart(seed) - @mod(dayOfWeek(seed.epoch()) - self.week_start, 7) * day,
            .monthly => monthStart(seed.year, @as(i64, seed.month) - 1),
            .yearly => monthStart(seed.year, 0),
            else => seed.epoch() - @mod(seed.epoch(), self.fixedPeriod().?),
        };
    }

    fn advance(self: Rule, current: i64, periods: i64) i64 {
        if (self.fixedPeriod()) |seconds| return current + seconds * periods;
        const date = Date.fromEpoch(current, .date);
        const months = if (self.frequency == .yearly) 12 * periods else periods;
        return monthStart(date.year, @as(i64, date.month) - 1 + months);
    }

    fn clocks(self: Rule, seed: Date, period_start: i64) [3]u64 {
        if (seed.kind == .date) return @splat(1);
        const current = @mod(period_start, day);
        const hourly = @backingInt(self.frequency) <= @backingInt(Frequency.hourly);
        const minutely = @backingInt(self.frequency) <= @backingInt(Frequency.minutely);
        return .{
            selectTime(self.hours, @divFloor(if (hourly) current else seed.seconds, 3600), hourly),
            selectTime(self.minutes, @mod(@divFloor(if (minutely) current else seed.seconds, 60), 60), minutely),
            selectTime(self.seconds, @mod(if (self.frequency == .secondly) current else seed.seconds, 60), self.frequency == .secondly),
        };
    }
};

fn timeMask(text: []const u8, maximum: u8) !u64 {
    var result: u64 = 0;
    var parts = std.mem.splitScalar(u8, text, ',');
    while (parts.next()) |part| {
        if (part.len == 0 or part.len > 2) return error.InvalidCalendar;
        for (part) |char| if (!std.ascii.isDigit(char)) return error.InvalidCalendar;
        const value = std.fmt.parseInt(u8, part, 10) catch return error.InvalidCalendar;
        if (value > maximum) return error.InvalidCalendar;
        result |= @as(u64, 1) << @intCast(@min(value, 59));
    }
    return result;
}

fn selectTime(mask: u64, value: i64, limit: bool) u64 {
    const bit = @as(u64, 1) << @intCast(value);
    return if (mask == 0) bit else if (limit) mask & bit else mask;
}

fn int(comptime T: type, text: []const u8, minimum: T, maximum: T) !T {
    const value = std.fmt.parseInt(T, text, 10) catch return error.InvalidCalendar;
    if (value < minimum or value > maximum or value == 0) return error.InvalidCalendar;
    return value;
}

fn intList(comptime T: type, a: Allocator, text: []const u8, maximum: T) ![]T {
    var result: std.ArrayList(T) = .empty;
    var parts = std.mem.splitScalar(u8, text, ',');
    while (parts.next()) |part| try result.append(a, try int(T, part, -maximum, maximum));
    return result.items;
}

fn weekday(value: []const u8) ?i64 {
    for ([_][]const u8{ "SU", "MO", "TU", "WE", "TH", "FR", "SA" }, 0..) |name, index| {
        if (std.ascii.eqlIgnoreCase(name, value)) return @intCast(index);
    }
    return null;
}

fn dayOfWeek(value: i64) i64 {
    return @mod(@divFloor(value, day) + 4, 7);
}

fn dayStart(date: Date) i64 {
    return date.epoch() - date.seconds;
}

fn monthStart(year: i64, offset: i64) i64 {
    return (Date{ .year = year + @divFloor(offset, 12), .month = @intCast(@mod(offset, 12) + 1), .day = 1, .seconds = 0, .kind = .date }).epoch();
}

fn matchesOrdinal(comptime T: type, choices: []const T, index: i64, length: i64) bool {
    for (choices) |choice| if (choice == index or choice == index - length - 1) return true;
    return false;
}

const Expansion = struct {
    output: OccurrenceOutput,
    seed: Moment,
    length: Length,
    kind: ?BusyType,
    ranges: []const RangeEdit,
    exclude: *const std.AutoHashMapUnmanaged(i64, void),
    budget: *usize,
    nominal: ?*NominalSearch = null,

    fn add(self: *Expansion, candidate: Moment, length: Length) !void {
        const key = candidate.stamp();
        if (self.exclude.contains(key)) return;
        const next = std.sort.upperBound(RangeEdit, self.ranges, key, RangeEdit.anchorOrder);
        if (next != 0) {
            const replacement = self.ranges[next - 1].replacement orelse return;
            const date = Date.fromEpoch(candidate.date.epoch() + replacement.shift, replacement.anchor.date.kind);
            const moved = replacement.anchor.withDate(date);
            try self.output.addEvent(candidate, moved, (replacement.length orelse length).end(moved), replacement.kind, replacement.component);
        } else if (self.kind) |kind| {
            try self.output.addEvent(candidate, candidate, length.end(candidate), kind, null);
        }
    }

    fn append(self: *Expansion, candidate: Moment) !void {
        try self.add(candidate, self.length);
    }

    fn spend(self: *Expansion) !void {
        if (self.budget.* == 0) return error.AvailabilityLimit;
        self.budget.* -= 1;
    }

    fn lastWallTime(self: *Expansion, until: ?Date) i64 {
        // An override can move a later nominal key into the current window.
        // Bound the scan using the largest possible UTC offset for each shift.
        var offset = latestOffset(self.seed.zone);
        if (self.output.instance == null) {
            for (self.ranges) |range| {
                if (range.replacement) |replacement|
                    offset = @max(offset, latestOffset(replacement.anchor.zone) - replacement.shift);
            }
        }
        const last = self.output.window.end + offset - 1;
        if (until) |date| return @min(last, date.epoch() + if (date.kind == .utc) latestOffset(self.seed.zone) else 0);
        return last;
    }

    fn firstPeriod(self: *Expansion, recur: Rule) i64 {
        const first = recur.firstPeriod(self.seed.date);
        const after = if (self.nominal) |search| search.after else if (self.output.instance) |selection| selection.stamp - 1 else null;
        if (recur.count != null) return first;
        if (after) |stamp| return self.periodAt(recur, first, stamp + earliestOffset(self.seed.zone));

        // With no COUNT to preserve, skip periods whose latest possible end
        // precedes the window. Keep the occurrence grid anchored to DTSTART.
        var end_shift = self.length.wallSeconds() - earliestOffset(self.seed.zone);
        for (self.ranges) |range| {
            if (range.replacement) |replacement| {
                end_shift = @max(end_shift, replacement.shift +
                    (replacement.length orelse self.length).wallSeconds() - earliestOffset(replacement.anchor.zone));
            }
        }
        return self.periodAt(recur, first, self.output.window.start - end_shift);
    }

    /// The last period of the rule that begins no later than `wall`.
    fn periodAt(self: *Expansion, recur: Rule, first: i64, wall: i64) i64 {
        if (wall <= first) return first;
        const threshold = Date.fromEpoch(wall, self.seed.date.kind);
        const periods = if (recur.fixedPeriod()) |seconds|
            @divFloor(recur.firstPeriod(threshold) - first, seconds)
        else blk: {
            const seed_period = Date.fromEpoch(first, .date);
            const months = (threshold.year - seed_period.year) * 12 + @as(i64, threshold.month) - @as(i64, seed_period.month);
            break :blk if (recur.frequency == .yearly) @divFloor(months, 12) else months;
        };
        return recur.advance(first, @divFloor(@max(0, periods), recur.interval) * recur.interval);
    }

    fn rule(self: *Expansion, a: Allocator, recur: Rule) !void {
        const seed = self.seed.date;
        if (seed.kind == .date and @backingInt(recur.frequency) < @backingInt(Frequency.daily))
            return error.InvalidCalendar;
        var remaining = if (recur.count) |count| count - 1 else std.math.maxInt(i64);
        const through = self.lastWallTime(recur.until);
        var selected: std.ArrayList(i64) = .empty;
        defer selected.deinit(a);
        var current = self.firstPeriod(recur);
        while (current <= through and remaining > 0) : (current = recur.advance(current, recur.interval)) {
            selected.clearRetainingCapacity();
            const stop = recur.advance(current, 1);
            const clocks = recur.clocks(seed, current);
            var start_of_day = current - @mod(current, day);
            while (start_of_day < stop) : (start_of_day += day) {
                try self.spend();
                if (!recur.matches(seed, Date.fromEpoch(start_of_day, seed.kind))) continue;
                var hours = clocks[0];
                while (takeTime(&hours)) |hour| {
                    var minutes = clocks[1];
                    while (takeTime(&minutes)) |minute| {
                        var seconds = clocks[2];
                        while (takeTime(&seconds)) |second| {
                            try self.spend();
                            const wall = start_of_day + hour * 3600 + minute * 60 + second;
                            const candidate = self.seed.withDate(Date.fromEpoch(wall, seed.kind));
                            if (self.seed.zone) |zone| {
                                if (zone.isGap(candidate.date)) continue;
                            }
                            if (recur.positions.len != 0) {
                                try selected.append(a, wall);
                            } else if (try self.emit(candidate, through, recur.until, &remaining)) {
                                return;
                            }
                        }
                    }
                }
            }
            for (selected.items, 1..) |wall, index| {
                if (!matchesOrdinal(i16, recur.positions, @intCast(index), @intCast(selected.items.len))) continue;
                const candidate = self.seed.withDate(Date.fromEpoch(wall, seed.kind));
                if (try self.emit(candidate, through, recur.until, &remaining)) return;
            }
        }
    }

    fn emit(self: *Expansion, candidate: Moment, through: i64, until: ?Date, remaining: *i64) !bool {
        const wall = candidate.date.epoch();
        if (wall <= self.seed.date.epoch()) return false;
        if (wall > through) return true;
        if (until) |date| {
            const value = if (date.kind == .utc) candidate.stamp() else wall;
            if (value > date.epoch()) return true;
        }
        if (self.nominal) |search| {
            if (search.consider(candidate, null, self.exclude)) return true;
        } else {
            try self.append(candidate);
        }
        // COUNT counts RRULE instances, including those suppressed by EXDATE.
        remaining.* -= 1;
        return remaining.* == 0;
    }
};

fn latestOffset(zone: ?clock.Zone) i64 {
    return if (zone) |value| value.offsetLimit(.latest) else 0;
}

fn earliestOffset(zone: ?clock.Zone) i64 {
    return if (zone) |value| value.offsetLimit(.earliest) else 0;
}

fn takeTime(bits: *u64) ?i64 {
    if (bits.* == 0) return null;
    const next: i64 = @ctz(bits.*);
    bits.* &= bits.* - 1;
    return next;
}
