using System.Globalization;
using System.Text;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Traffic;

internal sealed record RetentionStatus(int BlockedFiles, long BlockedBytes, bool ScanFailed, DateTimeOffset? LastSuccess)
{
    public bool Problem => ScanFailed || BlockedFiles > 0;
}

/// <summary>
/// Writes every request to a CSV file per day: logs\traffic-2026-12-29.csv. Requests never wait for the
/// disk. If it can't keep up, lines are left out and counted.
/// </summary>
public sealed class TrafficLog : IAsyncDisposable
{
    internal const string Header = "time,utc_offset,client,method,scheme,host,path,status,result,site,server,bytes_received,bytes_sent,duration_ms,detail,country,denial_reason";
    private const int QueueLength = 50_000;

    private readonly AppPaths _paths;
    private readonly ConfigStore _store;
    private readonly TimeProvider _time;
    private readonly ILogger _log;
    private readonly long _maxFileBytes;
    private readonly Action<FileInfo> _deleteFile;
    private volatile RetentionStatus _retention = new(0, 0, false, null);
    private readonly Channel<TrafficRecord> _queue;
    private readonly Task _writing;
    private readonly TaskCompletionSource _closing = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _deadline = new();
    private readonly Lock _stopLock = new();
    private Task? _shutdown;

    private StreamWriter? _file;
    private DateOnly _fileDay;
    private int _filePart;
    private long _fileBytes;
    private long _retainedBytes;
    private long _dropped;
    private long _writeFailures;
    private long _discarded;

    public TrafficLog(AppPaths paths, ConfigStore store, TimeProvider time, ILogger<TrafficLog> log, long maxFileBytes = 50 * 1024 * 1024)
        : this(paths, store, time, log, static file => file.Delete(), maxFileBytes)
    {
    }

    internal TrafficLog(AppPaths paths, ConfigStore store, TimeProvider time, ILogger<TrafficLog> log,
        Action<FileInfo> deleteFile, long maxFileBytes = 50 * 1024 * 1024)
    {
        _deleteFile = deleteFile;
        (_paths, _store, _time, _log, _maxFileBytes) = (paths, store, time, log, maxFileBytes);
        _queue = Channel.CreateBounded<TrafficRecord>(
            new BoundedChannelOptions(QueueLength) { SingleReader = true, FullMode = BoundedChannelFullMode.DropWrite },
            _ => Interlocked.Increment(ref _dropped));
        _writing = Task.Run(WriteAsync);
    }

    internal RetentionStatus Retention => _retention;

    /// <summary>Why the log can't be written right now, or null.</summary>
    public string? Problem { get => Volatile.Read(ref field); private set => Volatile.Write(ref field, value); }

    /// <summary>Lines left out since the start because the disk could not keep up.</summary>
    public long Dropped => Interlocked.Read(ref _dropped);

    /// <summary>Records from batches that failed before the writer confirmed a successful flush.</summary>
    public long WriteFailures => Interlocked.Read(ref _writeFailures);

    /// <summary>Records abandoned at shutdown when the log was unavailable or the deadline elapsed.</summary>
    public long Discarded => Interlocked.Read(ref _discarded);

    public void Add(TrafficRecord record) => Add(record, _store.Current.Config.Log.Enabled);

    internal void Add(TrafficRecord record, bool enabled)
    {
        if (enabled && !_queue.Writer.TryWrite(record))
        {
            Interlocked.Increment(ref _discarded);
        }
    }

    public ValueTask DisposeAsync() => new(StopAsync(CancellationToken.None));

    /// <summary>Drain healthy disks. A stalled writer must not keep a Windows service alive indefinitely.</summary>
    internal Task StopAsync(CancellationToken cancellationToken)
    {
        lock (_stopLock)
        {
            return _shutdown ??= FinishAsync(cancellationToken);
        }
    }

    private async Task FinishAsync(CancellationToken cancellationToken)
    {
        _queue.Writer.TryComplete();
        _closing.TrySetResult();
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            await _writing.WaitAsync(budget.Token);
        }
        catch (OperationCanceledException) when (budget.IsCancellationRequested)
        {
            // The writer owns the file. It closes it once any outstanding OS operation returns.
            await _deadline.CancelAsync();
            AppEvents.TryWrite(() => _log.LogWarning(AppEvents.TrafficLogFailed,
                "Traffic log shutdown timed out. Pending records may be missing."));
        }

        if (Discarded > 0)
        {
            AppEvents.TryWrite(() => _log.LogWarning(AppEvents.TrafficLogFailed,
                "{Discarded} traffic records discarded during shutdown.", Discarded));
        }
    }

    internal static string Format(TrafficRecord record)
    {
        var line = new StringBuilder(256);
        line.Append(record.Time.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture));
        Field(record.Time.ToString("zzz", CultureInfo.InvariantCulture));
        Field(record.Client);
        FieldFromVisitor(record.Method);
        Field(record.Scheme);
        FieldFromVisitor(record.Host);
        FieldFromVisitor(record.Path);
        Field(record.Status == 0 ? "" : record.Status.ToString(CultureInfo.InvariantCulture));
        Field(System.Text.Json.JsonNamingPolicy.CamelCase.ConvertName(record.Result.ToString()));
        Field(record.Site);
        Field(record.Server);
        Field(record.Received.ToString(CultureInfo.InvariantCulture));
        Field(record.Sent.ToString(CultureInfo.InvariantCulture));
        Field(record.Milliseconds.ToString("0.0", CultureInfo.InvariantCulture));
        // Keep the CSV schema. A detection can accompany any forwarding outcome, including a backend error.
        var action = record.DenialReason == TrafficDenial.Waf ? "block" : "detect";
        var score = record.WafScore is int points ? $" score {points}" : "";
        Field(record.WafRule is { } rule ? $"WAF {action} {rule}{score}" : record.Detail);
        Field(record.Country ?? "");
        Field(record.DenialReason is { } reason ? System.Text.Json.JsonNamingPolicy.CamelCase.ConvertName(reason.ToString()) : "");
        return line.ToString();

        // Excel treats a cell that starts with one of these as a formula, which could run a command.
        void FieldFromVisitor(string value) =>
            Field(value.Length > 0 && "=+-@\t\r".Contains(value[0]) ? "'" + value : value);

        void Field(string value)
        {
            line.Append(',');
            if (value.AsSpan().IndexOfAny(",\"\r\n") < 0)
            {
                line.Append(value);
                return;
            }

            line.Append('"').Append(value.Replace("\"", "\"\"").Replace('\r', ' ').Replace('\n', ' ')).Append('"');
        }
    }

    private async Task WriteAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(10), _time);
        try
        {
            CleanUp();
            var tick = timer.WaitForNextTickAsync().AsTask();
            while (true)
            {
                // The writer owns the file even while idle. Keep one outstanding wait per source.
                var ready = _queue.Reader.WaitToReadAsync(_deadline.Token).AsTask();
                while (await Task.WhenAny(tick, ready) == tick)
                {
                    _deadline.Token.ThrowIfCancellationRequested();
                    var today = DateOnly.FromDateTime(_time.GetLocalNow().DateTime);
                    var settings = _store.Current.Config.Log;
                    if (_file is not null && (!settings.Enabled || _fileDay < today || _fileBytes > Budget(settings)))
                    {
                        await CloseAsync();
                    }

                    CleanUp();
                    tick = timer.WaitForNextTickAsync().AsTask();
                    if (ready.IsCompleted)
                    {
                        break;
                    }
                }

                if (!await ready)
                {
                    break;
                }

                var pending = 0;
                try
                {
                    var changedPart = false;
                    var budget = Budget(_store.Current.Config.Log);
                    // Leave room for at least one previous part even with a small retention budget.
                    var partLimit = Math.Min(_maxFileBytes, budget / 2);
                    // Bound each batch so a steady stream still gets flushed and accounted for.
                    while (pending < 1024 && !_deadline.IsCancellationRequested && _queue.Reader.TryPeek(out var record))
                    {
                        var line = Format(record);
                        // StreamWriter buffers characters. Count encoded bytes even before the next flush.
                        var bytes = Encoding.UTF8.GetByteCount(line) + Environment.NewLine.Length;
                        var day = DateOnly.FromDateTime(record.Time.DateTime);
                        if (_file is null || day > _fileDay || _fileBytes + bytes > partLimit)
                        {
                            // Confirm this part before opening the next, so an open failure affects only the new row.
                            if (pending > 0) break;
                            OpenFileFor(day, bytes, partLimit);
                            changedPart = true;
                        }
                        else if (pending == 0 && !OperatingSystem.IsWindows())
                        {
                            // Unix allows an open file to be unlinked or replaced, even by one of the
                            // same length. Reopen the selected name before dequeuing the next batch.
                            var part = _filePart;
                            var length = _fileBytes;
                            OpenFileFor(_fileDay, bytes, partLimit, recheck: true);
                            changedPart = part != _filePart || length != _fileBytes;
                        }

                        // Single reader, DropWrite. The head is stable until removed. Never replay a possible partial write.
                        _queue.Reader.TryRead(out _);
                        pending++;
                        await _file!.WriteLineAsync(line.AsMemory(), _deadline.Token);
                        _fileBytes += bytes;
                        if (changedPart || _fileBytes + _retainedBytes > budget)
                        {
                            break;
                        }
                    }

                    _deadline.Token.ThrowIfCancellationRequested();
                    await _file!.FlushAsync(_deadline.Token);
                    pending = 0;
                    if (changedPart || _fileBytes + _retainedBytes > budget)
                    {
                        CleanUp();
                    }

                    Problem = null;
                }
                catch (OperationCanceledException) when (_deadline.IsCancellationRequested)
                {
                    Interlocked.Add(ref _discarded, pending);
                    break;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Interlocked.Add(ref _writeFailures, pending);
                    await CloseAsync();
                    var firstFailure = Problem is null;
                    Problem = ex.Message;
                    if (firstFailure)
                    {
                        AppEvents.TryWrite(() => _log.LogError(AppEvents.TrafficLogFailed,
                            "The traffic log can't be written: {Problem}", ex.Message));
                    }

                    if (_closing.Task.IsCompleted)
                    {
                        // An open failure left the first record queued. Count it once, then discard the rest.
                        if (pending == 0 && _queue.Reader.TryRead(out _))
                        {
                            Interlocked.Increment(ref _writeFailures);
                        }
                        break;
                    }

                    await Task.WhenAny(Task.Delay(TimeSpan.FromSeconds(1)), _closing.Task);
                    continue;
                }

                if (!_queue.Reader.TryPeek(out _) && !_closing.Task.IsCompleted)
                {
                    await Task.WhenAny(Task.Delay(250), _closing.Task);
                }
            }
        }
        catch (OperationCanceledException) when (_deadline.IsCancellationRequested)
        {
            // No batch in progress.
        }
        finally
        {
            while (_queue.Reader.TryRead(out _))
            {
                Interlocked.Increment(ref _discarded);
            }

            await CloseAsync();
        }
    }

    private void OpenFileFor(DateOnly day, int bytes, long partLimit, bool recheck = false)
    {
        var rotating = !recheck && _file is not null && day == _fileDay;
        _file?.Dispose();
        _file = null;
        var folder = Directory.CreateDirectory(_paths.TrafficLogs);
        if ((folder.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("The traffic log folder cannot be a link.");
        }

        // Retention may leave gaps. Resume the last part on restart and advance directly on rotation.
        var prefix = "traffic-" + day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        // Recheck the active part directly. Only a fresh start or a day change needs a directory scan.
        var resume = recheck ? _filePart : rotating ? 0 : LastPart(folder, prefix);
        var first = rotating ? NextPart(_filePart) : Math.Max(1, resume);
        for (var part = first; ; part = NextPart(part))
        {
            _deadline.Token.ThrowIfCancellationRequested();
            var name = part == 1 ? prefix + ".csv" : $"{prefix}-{part.ToString(CultureInfo.InvariantCulture)}.csv";
            var path = Path.Combine(folder.FullName, name);
            var mode = FileMode.Open;
            try
            {
                var attributes = File.GetAttributes(path);
                // Only the exact name found during enumeration is eligible for append. Other slots may
                // contain links, case aliases, or earlier files after the highest possible part number.
                if (part != resume || (attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0) continue;
            }
            catch (FileNotFoundException)
            {
                // Do not follow a link that appears in place of a missing part.
                mode = FileMode.CreateNew;
            }

            FileStream stream;
            try
            {
                // On Windows allow readers but prevent moving, replacing or deleting the open part.
                stream = new FileStream(path, mode, FileAccess.ReadWrite, FileShare.Read);
            }
            catch (Exception ex) when (mode == FileMode.Open && ex is IOException or UnauthorizedAccessException)
            {
                // A locked or read-only part need not stop the entire log. Creation errors must reach the retry loop.
                AppEvents.TryWrite(() => _log.LogWarning(AppEvents.TrafficLogFailed,
                    "Cannot open traffic log {File}. Continuing in another part.", name));
                continue;
            }

            try
            {
                if (stream.Length > 0 && !CanAppend(stream, name, bytes, partLimit))
                {
                    stream.Dispose();
                    continue;
                }

                stream.Seek(0, SeekOrigin.End);
                // The byte order mark tells Excel and Windows PowerShell that the file is UTF-8.
                // Keep per-batch Unix buffers off the large object heap.
                var bufferSize = OperatingSystem.IsWindows() ? 64 * 1024 : 4096;
                _file = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: stream.Length == 0), bufferSize);
                _fileBytes = stream.Length;
                if (_fileBytes == 0)
                {
                    _file.WriteLine(Header);
                    _fileBytes = Encoding.UTF8.Preamble.Length + Header.Length + Environment.NewLine.Length;
                }
            }
            catch
            {
                stream.Dispose();
                throw;
            }

            _fileDay = day;
            _filePart = part;
            return;
        }
    }

    private static int NextPart(int part) => part == int.MaxValue ? 1 : part + 1;

    private int LastPart(DirectoryInfo folder, string prefix)
    {
        var last = 0;
        foreach (var file in folder.EnumerateFiles(prefix + "*.csv"))
        {
            _deadline.Token.ThrowIfCancellationRequested();
            if (TryGetPart(file.Name, out var part) && (file.Attributes & FileAttributes.ReparsePoint) == 0)
            {
                last = Math.Max(last, part);
            }
        }
        return last;
    }

    private bool CanAppend(Stream stream, string name, int bytes, long partLimit)
    {
        // Preserve an interrupted last row exactly as found. Both LF and CRLF end with LF.
        stream.Seek(-1, SeekOrigin.End);
        if (stream.ReadByte() != '\n')
        {
            AppEvents.TryWrite(() => _log.LogWarning(AppEvents.TrafficLogFailed,
                "Traffic log {File} ends with an incomplete line. Continuing in another part.", name));
            return false;
        }

        if (stream.Length + bytes > partLimit) return false;

        // Never append new columns under an old header.
        stream.Seek(0, SeekOrigin.Begin);
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        Span<char> header = stackalloc char[Header.Length];
        if (reader.ReadBlock(header) != header.Length || !header.SequenceEqual(Header)) return false;
        var end = reader.Read();
        return end == '\n' || (end == '\r' && reader.Read() == '\n');
    }

    private async Task CloseAsync()
    {
        try
        {
            if (_file is not null)
            {
                await _file.DisposeAsync();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The disk is full; the lines in the buffer are lost either way.
        }

        _file = null;
    }

    /// <summary>Deletes files that are too old, and the oldest ones when all files together are too big.</summary>
    private void CleanUp()
    {
        var previous = _retention;
        RetentionStatus next;
        // Only the writer updates these totals. A blocked file must not trigger another scan on every row.
        _retainedBytes = 0;
        try
        {
            var (files, bytes) = CheckRetention();
            next = new(files, bytes, false, files == 0 ? _time.GetUtcNow() : previous.LastSuccess);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Incomplete enumeration cannot prove that a previous backlog was removed.
            _retainedBytes = 0;
            next = previous with { ScanFailed = true };
        }

        _retention = next;
        if (previous.Problem == next.Problem) return;
        AppEvents.TryWrite(() =>
        {
            if (!next.Problem)
            {
                _log.LogInformation(AppEvents.RetentionRecovered, "Traffic log retention is working again.");
            }
            else if (next.ScanFailed)
            {
                _log.LogWarning(AppEvents.RetentionFailed, "Could not check traffic log retention. Check the log folder and permissions.");
            }
            else
            {
                _log.LogWarning(AppEvents.RetentionFailed, "Could not remove {Count} traffic log files ({Bytes} bytes). Check locks and permissions.",
                    next.BlockedFiles, next.BlockedBytes);
            }
        });
    }

    private (int Files, long Bytes) CheckRetention()
    {
        FileAttributes attributes;
        try
        {
            attributes = File.GetAttributes(_paths.TrafficLogs);
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or FileNotFoundException)
        {
            // A new installation may never have written a log.
            return (0, 0);
        }

        if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
        {
            throw new IOException("Expected a local traffic log directory.");
        }

        var files = new DirectoryInfo(_paths.TrafficLogs).EnumerateFiles("traffic-*.csv").Where(file =>
            TryGetPart(file.Name, out _) && (file.Attributes & FileAttributes.ReparsePoint) == 0);
        return DeleteOldFiles(files, _store.Current.Config.Log);
    }

    // Keep the same selection as scripts/review-traffic-logs.ps1, including on case-insensitive filesystems.
    internal static bool TryGetPart(string name, out int part)
    {
        part = 1;
        const string prefix = "traffic-", extension = ".csv", date = "yyyy-MM-dd";
        if (!name.StartsWith(prefix, StringComparison.Ordinal) || !name.EndsWith(extension, StringComparison.Ordinal))
        {
            return false;
        }

        var stem = name.AsSpan(prefix.Length, name.Length - prefix.Length - extension.Length);
        if (stem.Length < date.Length || !DateOnly.TryParseExact(stem[..date.Length], date, CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
        {
            return false;
        }

        var suffix = stem[date.Length..];
        return suffix.IsEmpty || (suffix.Length >= 2 && suffix[0] == '-' && suffix[1] != '0'
            && int.TryParse(suffix[1..], NumberStyles.None, CultureInfo.InvariantCulture, out part) && part >= 2);
    }

    private static long Budget(LogSettings settings) => settings.MaxTotalMegabytes * 1024L * 1024L;

    private (int Files, long Bytes) DeleteOldFiles(IEnumerable<FileInfo> files, LogSettings settings)
    {
        var oldest = _time.GetUtcNow() - TimeSpan.FromDays(settings.KeepDays);
        // Reserve the open file first. Its last-write timestamp can lag on Windows.
        var roomLeft = Budget(settings) - (_file is null ? 0 : _fileBytes);
        var blocked = 0;
        long bytes = 0;
        foreach (var file in files.OrderByDescending(file => file.LastWriteTimeUtc))
        {
            _deadline.Token.ThrowIfCancellationRequested();
            if (_file?.BaseStream is FileStream open && open.Name.Equals(file.FullName,
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)) continue;
            var length = file.Length;
            roomLeft -= length;
            if (roomLeft >= 0 && file.LastWriteTimeUtc >= oldest.UtcDateTime)
            {
                _retainedBytes += length;
            }
            else
            {
                try
                {
                    _deleteFile(file);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    blocked++;
                    bytes += length;
                }
            }
        }

        return (blocked, bytes);
    }
}
