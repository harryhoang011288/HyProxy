using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public sealed class TrafficLogTests : IDisposable
{
    private readonly TestFolder _folder = new();
    private readonly ManualTime _time = new("2026-03-10T12:00:00Z");
    private readonly ConfigStore _store;

    public TrafficLogTests() => _store = new ConfigStore(_folder.Paths, NullLogger<ConfigStore>.Instance);

    public void Dispose()
    {
        _store.Dispose();
        _folder.Dispose();
    }

    private TrafficLog Open(long maxFileBytes = 1_000_000) => new(_folder.Paths, _store, _time, NullLogger<TrafficLog>.Instance, maxFileBytes);

    private TrafficRecord Record(string path = "/") => new()
    {
        Time = _time.Now, Client = "10.0.0.5", Method = "GET", Scheme = "https", Host = "intranet.example.com", Path = path, Status = 200,
        Result = TrafficResult.Forwarded, Site = "Intranet", Server = "http://10.0.0.11", Received = 12, Sent = 3456, Milliseconds = 7.89,
    };

    private string[] Files() => [.. new DirectoryInfo(_folder.Paths.TrafficLogs).GetFiles().Select(file => file.Name).Order()];

    /// <summary>On Windows, File.ReadAllText refuses a file that is still being written to.</summary>
    private static string ReadWhileOpen(string file)
    {
        using var reader = new StreamReader(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
        return reader.ReadToEnd();
    }

    private string FileWith(string name, DateTime written, int megabytes = 0)
    {
        Directory.CreateDirectory(_folder.Paths.TrafficLogs);
        var file = Path.Combine(_folder.Paths.TrafficLogs, name);
        using (var stream = File.Create(file))
        {
            stream.SetLength(megabytes * 1024L * 1024L);
        }

        File.SetLastWriteTimeUtc(file, written);
        return file;
    }

    // Trigger the writer's periodic timer without waiting ten real minutes.
    private sealed class RetentionClock(ManualTime time) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => time.Now;
        public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.Utc;
        public Action Tick { get; private set; } = null!;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Tick = () => callback(state);
            return base.CreateTimer(callback, state, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
    }

    [Theory]
    [InlineData("delete")]
    [InlineData("move")]
    [InlineData("replace")]
    [InlineData("link")]
    public async Task Later_batches_never_disappear_into_a_removed_or_replaced_part(string operation)
    {
        var path = Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-10.csv");
        var away = Path.Combine(_folder.Path, "away.csv");
        var first = Record("/first");
        var next = Record("/next");
        await using var log = Open();
        log.Add(first);
        await Eventually.TrueAsync(() => File.Exists(path) && ReadWhileOpen(path).Contains("/first,"));

        var original = ReadWhileOpen(path);
        var replacement = original.Replace("time,", "fake,");
        if (operation == "replace")
        {
            // An equal-length replacement still needs the header check.
            File.WriteAllText(away, replacement, System.Text.Encoding.UTF8);
            Assert.Equal(original.Length, replacement.Length);
        }
        void ChangePart()
        {
            switch (operation)
            {
                case "delete": File.Delete(path); break;
                case "move": File.Move(path, away); break;
                case "replace": File.Move(away, path, overwrite: true); break;
                case "link":
                    File.Move(path, away);
                    CreateLink(path, away);
                    break;
            }
        }

        if (OperatingSystem.IsWindows())
        {
            // The writer denies delete sharing, including rename and replace.
            var error = Xunit.Record.Exception(ChangePart);
            Assert.True(error is IOException or UnauthorizedAccessException);
        }
        else
        {
            ChangePart();
        }

        log.Add(next);
        await log.StopAsync(TestContext.Current.CancellationToken);
        Assert.Null(log.Problem);
        Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal([TrafficLog.Header, TrafficLog.Format(first), TrafficLog.Format(next)], File.ReadAllLines(path));
            return;
        }

        if (operation is "move" or "link") Assert.Equal(original, File.ReadAllText(away));
        if (operation == "replace") Assert.Equal(replacement, File.ReadAllText(path));
        var current = operation is "replace" or "link"
            ? Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-10-2.csv") : path;
        Assert.Equal([TrafficLog.Header, TrafficLog.Format(next)], File.ReadAllLines(current));
    }

    [Fact]
    public async Task Each_day_gets_a_file_with_one_line_per_request()
    {
        await using (var log = Open())
        {
            log.Add(Record("/a"));
            _time.Now = _time.Now.AddDays(1);
            log.Add(Record("/b"));
            log.Add(Record("/c"));
        }

        Assert.Equal(["traffic-2026-03-10.csv", "traffic-2026-03-11.csv"], Files());
        Assert.Equal(
        [
            "time,utc_offset,client,method,scheme,host,path,status,result,site,server,bytes_received,bytes_sent,duration_ms,detail,country,denial_reason",
            "2026-03-10 12:00:00.000,+00:00,10.0.0.5,GET,https,intranet.example.com,/a,200,forwarded,Intranet,http://10.0.0.11,12,3456,7.9,,,",
        ], File.ReadAllLines(Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-10.csv")));
        Assert.Equal(3, File.ReadAllLines(Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-11.csv")).Length);
    }

    [Fact]
    public async Task Existing_logs_keep_their_header_and_rows_when_country_columns_are_added()
    {
        const string old = "time,utc_offset,client,method,scheme,host,path,status,result,site,server,bytes_received,bytes_sent,duration_ms,detail";
        var path = FileWith("traffic-2026-03-10.csv", _time.Now.UtcDateTime);
        var original = old + "\r\n2026-03-10 11:59:00.000,+00:00,10.0.0.5,GET,https,example.com,/,403,blocked,Site,,0,0,1.0,Private\r\n";
        await File.WriteAllTextAsync(path, original, TestContext.Current.CancellationToken);
        await using (var log = Open())
        {
            log.Add(Record() with
            {
                Client = "1.0.0.1", Country = "AU", Result = TrafficResult.Blocked, Status = 403, Server = "",
                Detail = "Country AU is outside the trusted list.", DenialReason = TrafficDenial.SiteCountry,
            });
        }

        await using (var log = Open())
        {
            log.Add(Record() with { Result = TrafficResult.Blocked, Status = 429, DenialReason = TrafficDenial.RateLimit });
        }

        Assert.Equal(original, File.ReadAllText(path));
        var rows = File.ReadAllLines(Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-10-2.csv"));
        Assert.Equal(3, rows.Length);
        Assert.Equal(old + ",country,denial_reason", rows[0]);
        Assert.EndsWith(",Country AU is outside the trusted list.,AU,siteCountry", rows[1]);
        Assert.EndsWith(",,,rateLimit", rows[2]);
    }

    [Fact]
    public async Task Continues_the_file_after_a_restart_without_a_second_header()
    {
        await using (var log = Open())
        {
            log.Add(Record("/a"));
        }

        await using (var log = Open())
        {
            log.Add(Record("/b"));
        }

        var file = Path.Combine(_folder.Paths.TrafficLogs, Assert.Single(Files()));
        Assert.Equal(3, File.ReadAllLines(file).Length);
        Assert.Equal(1, File.ReadAllText(file).Count(c => c == '\uFEFF') + (File.ReadAllBytes(file)[0] == 0xEF ? 1 : 0));
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public async Task Complete_rows_can_be_extended_after_either_line_ending(string newline)
    {
        var file = FileWith("traffic-2026-03-10.csv", _time.Now.UtcDateTime);
        var first = TrafficLog.Format(Record("/first"));
        File.WriteAllText(file, TrafficLog.Header + newline + first + newline);
        await using (var log = Open())
        {
            log.Add(Record("/next"));
        }

        Assert.Single(Files());
        Assert.Equal([TrafficLog.Header, first, TrafficLog.Format(Record("/next"))], File.ReadAllLines(file));
    }

    [Theory]
    [InlineData("")]
    [InlineData("\r")]
    public async Task An_interrupted_row_is_preserved_and_the_next_entry_starts_a_new_part(string ending)
    {
        var path = FileWith("traffic-2026-03-10.csv", _time.Now.UtcDateTime);
        var original = TrafficLog.Header + "\r\n" + TrafficLog.Format(Record("/first")) + "\r\nprivate fragment" + ending;
        File.WriteAllText(path, original);
        using var events = new EventBuffer(_time);
        using var loggers = LoggerFactory.Create(builder => builder.AddProvider(events));
        await using (var log = new TrafficLog(_folder.Paths, _store, _time, loggers.CreateLogger<TrafficLog>()))
        {
            log.Add(Record("/next"));
            await log.StopAsync(TestContext.Current.CancellationToken);
            Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
        }

        var warning = Assert.Single(events.Latest, item => item.Id == AppEvents.TrafficLogFailed.Id);
        Assert.Equal("warning", warning.Level);
        Assert.Contains(Path.GetFileName(path), warning.Message);
        Assert.DoesNotContain("private fragment", warning.Message);
        await using (var restarted = Open())
        {
            restarted.Add(Record("/again"));
        }

        Assert.Equal(original, File.ReadAllText(path));
        var next = Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-10-2.csv");
        Assert.Equal([TrafficLog.Header, TrafficLog.Format(Record("/next")), TrafficLog.Format(Record("/again"))], File.ReadAllLines(next));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Foreign_encodings_and_malformed_header_endings_are_left_untouched(bool foreignEncoding)
    {
        var path = FileWith("traffic-2026-03-10.csv", _time.Now.UtcDateTime);
        File.WriteAllText(path, TrafficLog.Header + (foreignEncoding ? "\n" : "\rtruncated\n"),
            foreignEncoding ? System.Text.Encoding.BigEndianUnicode : System.Text.Encoding.UTF8);
        var before = File.ReadAllBytes(path);
        var row = Record("/new");
        await using (var log = Open()) { log.Add(row); }
        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.Equal([TrafficLog.Header, TrafficLog.Format(row)],
            File.ReadAllLines(Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-10-2.csv")));
    }

    [Fact]
    public async Task The_last_possible_part_number_cannot_overwrite_an_earlier_part_or_overflow()
    {
        var first = FileWith("traffic-2026-03-10.csv", _time.Now.UtcDateTime);
        File.WriteAllText(first, TrafficLog.Header + "\n");
        var last = FileWith("traffic-2026-03-10-2147483647.csv", _time.Now.UtcDateTime);
        File.WriteAllText(last, "interrupted");
        var row = Record("/new");
        await using (var log = Open()) { log.Add(row); }
        Assert.Equal(TrafficLog.Header + "\n", File.ReadAllText(first));
        Assert.Equal("interrupted", File.ReadAllText(last));
        Assert.Equal([TrafficLog.Header, TrafficLog.Format(row)],
            File.ReadAllLines(Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-10-2.csv")));
    }

    private async Task<IReadOnlyList<LoggedEvent>> WriteWithLockedPartAsync(string path, TrafficRecord[] records)
    {
        using var locked = File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        using var events = new EventBuffer(_time);
        using var loggers = LoggerFactory.Create(builder => builder.AddProvider(events));
        await using var log = new TrafficLog(_folder.Paths, _store, _time, loggers.CreateLogger<TrafficLog>());
        foreach (var record in records) log.Add(record);
        await log.StopAsync(TestContext.Current.CancellationToken);
        Assert.Null(log.Problem);
        Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
        return events.Latest;
    }

    [Fact]
    public async Task A_locked_current_part_preserves_every_batch_in_one_new_part_and_warns_once()
    {
        var current = FileWith("traffic-2026-03-10.csv", _time.Now.UtcDateTime);
        var original = TrafficLog.Header + "\r\n" + TrafficLog.Format(Record("/private-original")) + "\r\n";
        File.WriteAllText(current, original);
        var next = Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-10-2.csv");
        var records = Enumerable.Range(0, 2049).Select(i => Record($"/new/{i}")).ToArray();
        var events = await WriteWithLockedPartAsync(current, records);

        Assert.Equal(["traffic-2026-03-10-2.csv", "traffic-2026-03-10.csv"], Files());
        Assert.Equal(original, File.ReadAllText(current));
        Assert.Equal(records.Select(TrafficLog.Format).Prepend(TrafficLog.Header), File.ReadAllLines(next));
        var warning = Assert.Single(events, item => item.Id == AppEvents.TrafficLogFailed.Id);
        Assert.Equal("warning", warning.Level);
        Assert.Contains(Path.GetFileName(current), warning.Message);
        Assert.DoesNotContain("private-original", warning.Message);
    }

    [Fact]
    public async Task Restart_appends_to_the_highest_daily_part_without_reopening_earlier_parts_or_filling_gaps()
    {
        var folder = _folder.Paths.TrafficLogs;
        var seed = Record("/seed");
        await using (var log = Open()) { log.Add(seed); }
        var latest = Path.Combine(folder, "traffic-2026-03-10-10.csv");
        File.Move(Path.Combine(folder, "traffic-2026-03-10.csv"), latest);
        var earlier = Path.Combine(folder, "traffic-2026-03-10-2.csv");
        File.Copy(latest, earlier);
        string[] unrelated =
        [
            "traffic-2026-03-10-011.csv", "traffic-2026-03-10-20-export.csv", "traffic-2026-03-10-2147483648.csv",
            "Traffic-2026-03-10-30.CSV", "traffic-2026-03-09-40.csv",
        ];
        foreach (var name in unrelated)
        {
            File.Copy(latest, Path.Combine(folder, name));
        }

        var existing = Files();
        var original = File.ReadAllBytes(latest);
        var records = Enumerable.Range(0, 2049).Select(i => Record($"/continued/{i}")).ToArray();
        var events = await WriteWithLockedPartAsync(earlier, records);
        Assert.DoesNotContain(events, item => item.Id == AppEvents.TrafficLogFailed.Id);

        // Releasing the earlier part does not make it the current one again.
        var last = Record("/after-restart");
        await using (var restarted = Open()) { restarted.Add(last); }
        Assert.Equal(existing, Files());
        foreach (var name in existing.Where(name => name != Path.GetFileName(latest)))
        {
            Assert.Equal(original, File.ReadAllBytes(Path.Combine(folder, name)));
        }
        Assert.Equal(records.Prepend(seed).Append(last).Select(TrafficLog.Format).Prepend(TrafficLog.Header),
            File.ReadAllLines(latest));
    }

    [Fact]
    public async Task A_full_file_is_followed_by_the_next_one()
    {
        await using (var log = Open(maxFileBytes: 200))
        {
            for (var i = 0; i < 3; i++)
            {
                log.Add(Record("/" + i));
                await Eventually.TrueAsync(() => Directory.Exists(_folder.Paths.TrafficLogs) && Directory.GetFiles(_folder.Paths.TrafficLogs).Any(file => ReadWhileOpen(file).Contains($"/{i},")));
            }
        }

        Assert.Equal(["traffic-2026-03-10-2.csv", "traffic-2026-03-10-3.csv", "traffic-2026-03-10.csv"], Files());
    }

    [Theory]
    [InlineData("""/a,"b"&c""", "\"/a,\"\"b\"\"&c\"")]
    [InlineData("=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0")]
    [InlineData("+1", "'+1")]
    [InlineData("a\r\nb", "\"a  b\"")]
    public void Text_from_visitors_can_not_break_out_of_its_cell(string path, string cell) =>
        Assert.Contains($",intranet.example.com,{cell},200,", TrafficLog.Format(Record(path)));

    [Fact]
    public async Task Old_files_are_deleted()
    {
        FileWith("traffic-2026-02-07.csv", new DateTime(2026, 2, 7, 23, 0, 0, DateTimeKind.Utc));
        FileWith("traffic-2026-02-09.csv", new DateTime(2026, 2, 9, 23, 0, 0, DateTimeKind.Utc));
        FileWith("notes.txt", new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        await using (var log = Open())
        {
            log.Add(Record());
        }

        Assert.Equal(["notes.txt", "traffic-2026-02-09.csv", "traffic-2026-03-10.csv"], Files());
    }

    [Fact]
    public async Task Retention_counts_and_expires_only_daily_logs_and_valid_numbered_parts()
    {
        UseSmallBudget();
        var now = _time.Now.UtcDateTime;
        var old = now.AddDays(-60);
        string[] unrelated =
        [
            "traffic-summary.csv", "traffic-2026-01-01-export.csv", "traffic-2026-02-29.csv",
            "traffic-2026-01-01-0.csv", "traffic-2026-01-01-1.csv", "traffic-2026-01-01-02.csv",
            "traffic-2026-01-01-2147483648.csv", "Traffic-2026-01-02.CSV",
        ];
        foreach (var name in unrelated) FileWith(name, old);
        var export = FileWith("traffic-recent.csv", now, megabytes: 12);
        var expired = FileWith("traffic-2024-02-29-2.csv", old);
        var excess = FileWith("traffic-2026-03-08-10.csv", now.AddDays(-2), megabytes: 6);
        var kept = FileWith("traffic-2026-03-09-11.csv", now.AddDays(-1), megabytes: 6);

        await using (var log = Open()) { }

        var files = Files();
        Assert.All(unrelated, name => Assert.Contains(name, files));
        Assert.True(File.Exists(export));
        Assert.True(File.Exists(kept));
        Assert.False(File.Exists(excess));
        Assert.False(File.Exists(expired));
    }

    private static void CreateLink(string link, string target, bool directory = false)
    {
        try
        {
            if (directory) Directory.CreateSymbolicLink(link, target);
            else File.CreateSymbolicLink(link, target);
        }
        // Windows ERROR_PRIVILEGE_NOT_HELD (1314). Surface other file and access errors.
        catch (Exception ex) when (OperatingSystem.IsWindows() && ex.HResult == unchecked((int)0x80070522))
        {
            Assert.Skip("Creating symbolic links requires Windows Developer Mode or the symbolic link privilege.");
        }
    }

    [Fact]
    public async Task Rotation_and_retention_skip_linked_parts_including_dangling_links()
    {
        var folder = Directory.CreateDirectory(_folder.Paths.TrafficLogs);
        var target = Path.Combine(_folder.Path, "outside.csv");
        var original = TrafficLog.Header + "\n";
        File.WriteAllText(target, original);
        var missing = Path.Combine(_folder.Path, "missing.csv");
        var linked = Path.Combine(folder.FullName, "traffic-2026-03-10.csv");
        var dangling = Path.Combine(folder.FullName, "traffic-2026-03-10-2.csv");
        CreateLink(linked, target);
        CreateLink(dangling, missing);
        var request = Record("/next");
        _time.Now = DateTimeOffset.UtcNow.AddDays(40); // The link entries themselves are now old enough to expire.
        await using (var log = Open())
        {
            log.Add(request);
        }

        Assert.NotNull(new FileInfo(linked).LinkTarget);
        Assert.NotNull(new FileInfo(dangling).LinkTarget);
        Assert.Equal(original, File.ReadAllText(target));
        Assert.False(File.Exists(missing));
        var next = Path.Combine(folder.FullName, "traffic-2026-03-10-3.csv");
        Assert.Equal([TrafficLog.Header, TrafficLog.Format(request)], File.ReadAllLines(next));
    }

    [Fact]
    public async Task A_linked_log_folder_is_never_cleaned_or_written()
    {
        var outside = Directory.CreateDirectory(Path.Combine(_folder.Path, "outside"));
        var old = Path.Combine(outside.FullName, "traffic-2026-01-01.csv");
        File.WriteAllText(old, "outside");
        File.SetLastWriteTimeUtc(old, _time.Now.AddDays(-60).UtcDateTime);
        CreateLink(_folder.Paths.TrafficLogs, outside.FullName, directory: true);
        await using var log = Open();
        log.Add(Record());
        await log.StopAsync(TestContext.Current.CancellationToken);
        Assert.NotNull(log.Problem);
        Assert.True(log.Retention.ScanFailed);
        Assert.Null(log.Retention.LastSuccess);
        Assert.Equal(1, log.WriteFailures);
        Assert.Equal(old, Assert.Single(Directory.GetFiles(outside.FullName)));
        Assert.Equal("outside", File.ReadAllText(old));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Startup_and_periodic_cleanup_enforce_retention_without_any_traffic(bool enabled)
    {
        var settings = new LogSettings { Enabled = enabled, MaxTotalMegabytes = 10 };
        Assert.Empty(_store.Save(_store.Current.Config with { Log = settings }, _store.Current.Version).Problems);
        var now = _time.Now.UtcDateTime;
        var expired = FileWith("traffic-2026-01-01.csv", now.AddDays(-68));
        var excess = FileWith("traffic-2026-03-07.csv", now.AddDays(-3), megabytes: 6);
        var recent = FileWith("traffic-2026-03-08.csv", now.AddDays(-2), megabytes: 6);
        FileWith("notes.txt", now.AddDays(-60));

        var clock = new RetentionClock(_time);
        await using var log = new TrafficLog(_folder.Paths, _store, clock, NullLogger<TrafficLog>.Instance);
        await Eventually.TrueAsync(() => !File.Exists(expired) && !File.Exists(excess));
        Assert.True(File.Exists(recent));
        Assert.Empty(_store.Save(_store.Current.Config with { Log = settings with { KeepDays = 1 } }, _store.Current.Version).Problems);
        _time.Now = _time.Now.AddMinutes(10);
        clock.Tick();
        await Eventually.TrueAsync(() => !File.Exists(recent));
        Assert.Equal(["notes.txt"], Files());
        Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
    }

    [Fact]
    public async Task Blocked_retention_is_reported_once_while_writes_continue_and_recovers_in_idle_steps()
    {
        UseSmallBudget();
        var now = _time.Now.UtcDateTime;
        var expired = FileWith("traffic-2026-01-01-2.csv", now.AddDays(-68), megabytes: 1);
        var excess = FileWith("traffic-2026-03-07.csv", now.AddDays(-3), megabytes: 6);
        var recent = FileWith("traffic-2026-03-08.csv", now.AddDays(-2), megabytes: 6);
        var current = Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-10.csv");
        var attempts = 0;
        var blocked = 2;
        void Delete(FileInfo file)
        {
            Interlocked.Increment(ref attempts);
            if (file.FullName == expired && Volatile.Read(ref blocked) == 2)
                throw new UnauthorizedAccessException($"private visitor 10.0.0.5 in {file.FullName}");
            if (file.FullName == excess && Volatile.Read(ref blocked) >= 1)
                throw new IOException($"private visitor 10.0.0.5 in {file.FullName}");
            file.Delete();
        }

        using var events = new EventBuffer(_time);
        using var loggers = LoggerFactory.Create(builder => builder.AddProvider(events));
        var clock = new RetentionClock(_time);
        await using var log = new TrafficLog(_folder.Paths, _store, clock, loggers.CreateLogger<TrafficLog>(), Delete);
        await Eventually.TrueAsync(() => log.Retention.BlockedFiles == 2);
        Assert.True(log.Retention.Problem);
        Assert.False(log.Retention.ScanFailed);
        Assert.Null(log.Retention.LastSuccess);
        Assert.Equal(7 * 1024 * 1024, log.Retention.BlockedBytes);

        for (var i = 0; i < 2049; i++) log.Add(Record($"/row/{i}"));
        await Eventually.TrueAsync(() => File.Exists(current) && ReadWhileOpen(current).Contains("/row/2048,"));
        // The blocked files put the total over budget. Only startup and opening the active file need scans.
        Assert.InRange(Volatile.Read(ref attempts), 2, 4);
        Assert.True(File.Exists(expired));
        Assert.True(File.Exists(excess));
        Assert.Null(log.Problem);

        Volatile.Write(ref blocked, 1);
        _time.Now = _time.Now.AddMinutes(10);
        clock.Tick();
        await Eventually.TrueAsync(() => log.Retention.BlockedFiles == 1);
        Assert.Equal(6 * 1024 * 1024, log.Retention.BlockedBytes);
        Assert.True(log.Retention.Problem);
        Assert.Null(log.Retention.LastSuccess);
        Assert.False(File.Exists(expired));
        Assert.True(File.Exists(excess));

        Volatile.Write(ref blocked, 0);
        _time.Now = _time.Now.AddMinutes(10);
        clock.Tick();
        await Eventually.TrueAsync(() => !log.Retention.Problem);
        await log.StopAsync(TestContext.Current.CancellationToken);
        Assert.Equal(_time.Now, log.Retention.LastSuccess);
        Assert.Equal(0, log.Retention.BlockedFiles);
        Assert.Equal(0, log.Retention.BlockedBytes);
        Assert.False(File.Exists(excess));
        Assert.True(File.Exists(recent));
        Assert.Equal(2050, File.ReadLines(current).Count());
        Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
        Assert.Equal("warning", Assert.Single(events.Latest, item => item.Id == AppEvents.RetentionFailed.Id).Level);
        Assert.Single(events.Latest, item => item.Id == AppEvents.RetentionRecovered.Id);
        Assert.All(events.Latest, item =>
        {
            Assert.DoesNotContain("private visitor", item.Message);
            Assert.DoesNotContain("10.0.0.5", item.Message);
            Assert.DoesNotContain(_folder.Path, item.Message);
            Assert.DoesNotContain(Path.GetFileName(expired), item.Message);
            Assert.DoesNotContain(Path.GetFileName(excess), item.Message);
        });
    }

    [Fact]
    public async Task An_open_reader_only_blocks_retention_where_the_filesystem_requires_delete_sharing()
    {
        var settings = new LogSettings { Enabled = false };
        Assert.Empty(_store.Save(_store.Current.Config with { Log = settings }, _store.Current.Version).Problems);
        var start = _time.Now;
        var path = FileWith("traffic-2026-02-09.csv", start.AddDays(-29).UtcDateTime, megabytes: 1);
        var clock = new RetentionClock(_time);
        await using var log = new TrafficLog(_folder.Paths, _store, clock, NullLogger<TrafficLog>.Instance);
        await Eventually.TrueAsync(() => log.Retention.LastSuccess == start);
        using (var reader = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            _time.Now = start.AddDays(2);
            clock.Tick();
            if (OperatingSystem.IsWindows())
            {
                await Eventually.TrueAsync(() => log.Retention.Problem);
                Assert.True(File.Exists(path));
                Assert.Equal(1, log.Retention.BlockedFiles);
                Assert.Equal(1024 * 1024, log.Retention.BlockedBytes);
                Assert.Equal(start, log.Retention.LastSuccess);
            }
            else
            {
                await Eventually.TrueAsync(() => log.Retention.LastSuccess == _time.Now);
                Assert.False(File.Exists(path));
                Assert.False(log.Retention.Problem);
            }
        }

        _time.Now = _time.Now.AddMinutes(10);
        clock.Tick();
        await Eventually.TrueAsync(() => log.Retention.LastSuccess == _time.Now);
        Assert.False(log.Retention.Problem);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public async Task Idle_writer_releases_expired_file_and_resumes_on_a_later_request()
    {
        _time.Now = DateTimeOffset.UtcNow;
        var clock = new RetentionClock(_time);
        await using var log = new TrafficLog(_folder.Paths, _store, clock, NullLogger<TrafficLog>.Instance);
        var old = Path.Combine(_folder.Paths.TrafficLogs, $"traffic-{_time.Now:yyyy-MM-dd}.csv");
        log.Add(Record("/old"));
        await Eventually.TrueAsync(() => File.Exists(old) && ReadWhileOpen(old).Contains("/old,"));

        _time.Now = _time.Now.AddDays(31);
        clock.Tick();
        await Eventually.TrueAsync(() => !File.Exists(old));
        var current = Path.Combine(_folder.Paths.TrafficLogs, $"traffic-{_time.Now:yyyy-MM-dd}.csv");
        log.Add(Record("/new"));
        await Eventually.TrueAsync(() => File.Exists(current) && ReadWhileOpen(current).Contains("/new,"));
        Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
    }

    [Fact]
    public async Task The_oldest_files_go_when_all_together_are_too_big()
    {
        _store.Save(_store.Current.Config with { Log = new() { MaxTotalMegabytes = 10 } }, _store.Current.Version);
        FileWith("traffic-2026-03-07.csv", new DateTime(2026, 3, 7, 23, 0, 0, DateTimeKind.Utc), megabytes: 4);
        FileWith("traffic-2026-03-08.csv", new DateTime(2026, 3, 8, 23, 0, 0, DateTimeKind.Utc), megabytes: 4);
        FileWith("traffic-2026-03-09.csv", new DateTime(2026, 3, 9, 23, 0, 0, DateTimeKind.Utc), megabytes: 4);
        await using (var log = Open())
        {
            log.Add(Record());
        }

        Assert.Equal(["traffic-2026-03-08.csv", "traffic-2026-03-09.csv", "traffic-2026-03-10.csv"], Files());
    }

    private void UseSmallBudget()
    {
        var current = _store.Current;
        var result = _store.Save(current.Config with { Log = new() { MaxTotalMegabytes = 10 } }, current.Version);
        Assert.Empty(result.Problems);
        Assert.False(result.Outdated);
    }

    [Fact]
    public async Task Growth_between_rotations_reclaims_space_without_a_timer_tick()
    {
        UseSmallBudget();
        var older = FileWith("traffic-2026-03-09.csv", _time.Now.AddDays(-1).UtcDateTime, megabytes: 8);
        await using var log = Open(maxFileBytes: 50 * 1024 * 1024);
        var row = Record("/" + new string('€', 800));
        for (var i = 0; i < 1300; i++) log.Add(row);

        await Eventually.TrueAsync(() => !File.Exists(older));
        await log.StopAsync(TestContext.Current.CancellationToken);
        Assert.Equal(1301, File.ReadLines(Path.Combine(_folder.Paths.TrafficLogs, Assert.Single(Files()))).Count());
        Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
    }

    [Fact]
    public async Task Continuous_writes_rotate_within_a_budget_smaller_than_one_default_part()
    {
        const long mib = 1024 * 1024;
        UseSmallBudget();
        await using var log = Open(maxFileBytes: 50 * mib);
        var row = Record("/" + new string('€', 3600));
        for (var i = 0; i < 1100; i++) log.Add(row);
        log.Add(Record("/latest"));
        await log.StopAsync(TestContext.Current.CancellationToken);

        var parts = new DirectoryInfo(_folder.Paths.TrafficLogs).GetFiles("traffic-*.csv");
        Assert.All(parts, part => Assert.InRange(part.Length, 1L, 5 * mib));
        Assert.InRange(parts.Sum(part => part.Length), 5 * mib, 10 * mib);
        Assert.Contains(parts, part => File.ReadLines(part.FullName).Last().Contains("/latest,"));
        Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Lowering_the_budget_releases_an_oversized_active_file_on_the_next_write_or_idle_tick(bool idle)
    {
        var old = FileWith("traffic-2026-03-10.csv", _time.Now.UtcDateTime, megabytes: 12);
        using (var seed = File.OpenWrite(old))
        {
            seed.Write(System.Text.Encoding.UTF8.GetBytes(TrafficLog.Header + "\r\n"));
            seed.Seek(-1, SeekOrigin.End);
            seed.WriteByte((byte)'\n');
        }

        var clock = new RetentionClock(_time);
        await using var log = new TrafficLog(_folder.Paths, _store, clock, NullLogger<TrafficLog>.Instance);
        log.Add(Record("/before"));
        await Eventually.TrueAsync(() =>
        {
            using var reader = File.Open(old, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return reader.Length > 12 * 1024 * 1024;
        });

        UseSmallBudget();
        if (idle) clock.Tick();
        else log.Add(Record("/after"));
        await Eventually.TrueAsync(() => !File.Exists(old));
        if (idle) log.Add(Record("/after"));
        await log.StopAsync(TestContext.Current.CancellationToken);
        var file = Path.Combine(_folder.Paths.TrafficLogs, Assert.Single(Files()));
        Assert.Contains("/after,", File.ReadAllText(file));
        Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
    }

    [Fact]
    public async Task Nothing_is_written_while_the_log_is_off()
    {
        _store.Save(_store.Current.Config with { Log = new() { Enabled = false } }, _store.Current.Version);
        await using (var log = Open())
        {
            log.Add(Record());
        }

        Assert.False(Directory.Exists(_folder.Paths.TrafficLogs));
    }

    [Fact]
    public async Task A_full_queue_reports_dropped_records_once_when_stopped_before_the_first_minute()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(), prepare: folder =>
            File.WriteAllText(Path.Combine(folder.FullName, "logs"), "simulated unavailable folder"));
        var row = new TrafficRecord { Time = DateTimeOffset.UtcNow, Client = "127.0.0.1", Result = TrafficResult.Forwarded };
        for (var i = 0; i < 51_000; i++) { proxy.Server.TrafficLog.Add(row); }
        Assert.True(proxy.Server.TrafficLog.Dropped > 0);
        await proxy.StopAsync();
        var events = proxy.Server.Events.Latest;
        Assert.Contains(events, item => item.Id == AppEvents.TrafficLogFailed.Id);
        Assert.Single(events, item => item.Id == AppEvents.TrafficDropped.Id);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_failing_event_provider_cannot_interrupt_csv_retries_or_shutdown(bool recover)
    {
        File.WriteAllText(_folder.Paths.TrafficLogs, "temporarily unavailable");
        var failed = EventObserver.Failing(AppEvents.TrafficLogFailed);
        using var loggers = LoggerFactory.Create(logging => logging.AddProvider(failed));
        await using var log = new TrafficLog(_folder.Paths, _store, _time, loggers.CreateLogger<TrafficLog>());
        var held = Record("/held");
        var next = Record("/next");
        log.Add(held);
        log.Add(next);
        await Eventually.TrueAsync(() => failed.Count == 1 && log.Problem is not null, 3);
        if (recover)
        {
            File.Delete(_folder.Paths.TrafficLogs);
            // The open retry must happen without a new record or a shutdown signal.
            await Eventually.TrueAsync(() => log.Problem is null);
        }

        await log.StopAsync(TestContext.Current.CancellationToken);
        Assert.Equal(0, log.Dropped);
        if (recover)
        {
            Assert.Equal(0, log.WriteFailures + log.Discarded);
            Assert.Equal([TrafficLog.Header, TrafficLog.Format(held), TrafficLog.Format(next)],
                File.ReadAllLines(Path.Combine(_folder.Paths.TrafficLogs, Assert.Single(Files()))));
        }
        else
        {
            Assert.Equal(2, failed.Count); // Initial failure and shutdown discard warning.
            Assert.Equal(1, log.WriteFailures);
            Assert.Equal(1, log.Discarded);
        }
    }

    [Fact]
    public async Task Shutdown_does_not_retry_each_record_when_the_log_is_unavailable()
    {
        File.WriteAllText(_folder.Paths.TrafficLogs, "a file where the folder should be");
        await using var log = Open();
        for (var i = 0; i < 120; i++)
        {
            log.Add(Record());
        }

        await Eventually.TrueAsync(() => log.Problem is not null);
        await log.StopAsync(TestContext.Current.CancellationToken).WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        Assert.Equal(0, log.Dropped);
        Assert.True(log.WriteFailures > 0);
        Assert.True(log.Discarded > 0);
        Assert.Equal(120, log.WriteFailures + log.Discarded);
    }

    [Fact]
    public async Task A_normal_shutdown_flushes_multiple_batches_and_can_be_called_twice()
    {
        await using var log = Open();
        for (var i = 0; i < 2500; i++)
        {
            log.Add(Record());
        }

        await Task.WhenAll(log.StopAsync(TestContext.Current.CancellationToken), log.StopAsync(TestContext.Current.CancellationToken));
        Assert.Equal(2501, File.ReadLines(Path.Combine(_folder.Paths.TrafficLogs, Assert.Single(Files()))).Count());
        Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
    }

    [Fact]
    public async Task Recovers_when_the_log_can_be_written_again()
    {
        File.WriteAllText(_folder.Paths.TrafficLogs, "a file where the folder should be");
        await using var log = Open();
        var held = Record("/held");
        log.Add(held);
        await Eventually.TrueAsync(() => log.Problem is not null);
        Assert.Equal(0, log.WriteFailures);

        File.Delete(_folder.Paths.TrafficLogs);
        // No new traffic or shutdown signal should be needed to retry the unopened file.
        var file = Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-03-10.csv");
        await Eventually.TrueAsync(() => log.Problem is null && File.Exists(file) && ReadWhileOpen(file).Contains("/held,"));

        var next = Record("/next");
        var last = Record("/last");
        log.Add(next);
        log.Add(last);
        await log.StopAsync(TestContext.Current.CancellationToken);
        Assert.Equal(0, log.Dropped + log.WriteFailures + log.Discarded);
        Assert.Equal([TrafficLog.Header, TrafficLog.Format(held), TrafficLog.Format(next), TrafficLog.Format(last)],
            File.ReadAllLines(file));
    }
}
