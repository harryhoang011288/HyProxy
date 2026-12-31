using System.Globalization;
using System.Text;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Traffic;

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
    private readonly Channel<TrafficRecord> _queue;
    private readonly Task _writing;
    private readonly TaskCompletionSource _closing = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _deadline = new();
    private readonly Lock _stopLock = new();
    private Task? _shutdown;

    private StreamWriter? _file;
    private DateOnly _fileDay;
    private long _fileBytes;
    private long _retainedBytes;
    private long _dropped;
    private long _writeFailures;
    private long _discarded;

    public TrafficLog(AppPaths paths, ConfigStore store, TimeProvider time, ILogger<TrafficLog> log, long maxFileBytes = 50 * 1024 * 1024)
    {
        (_paths, _store, _time, _log, _maxFileBytes) = (paths, store, time, log, maxFileBytes);
        _queue = Channel.CreateBounded<TrafficRecord>(
            new BoundedChannelOptions(QueueLength) { SingleReader = true, FullMode = BoundedChannelFullMode.DropWrite },
            _ => Interlocked.Increment(ref _dropped));
        _writing = Task.Run(WriteAsync);
    }

    /// <summary>Why the log can't be written right now, or null.</summary>
    public string? Problem { get; private set; }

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
            _log.LogWarning(AppEvents.TrafficLogFailed, "Traffic log shutdown timed out. Pending records may be missing.");
        }

        if (Discarded > 0)
        {
            _log.LogWarning(AppEvents.TrafficLogFailed, "{Discarded} traffic records discarded during shutdown.", Discarded);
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
                    var previousFile = _file;
                    var budget = Budget(_store.Current.Config.Log);
                    // Leave room for at least one previous part even with a small retention budget.
                    var partLimit = Math.Min(_maxFileBytes, budget / 2);
                    // Bound each batch so a steady stream still gets flushed and accounted for.
                    while (pending < 1024 && !_deadline.IsCancellationRequested && _queue.Reader.TryRead(out var record))
                    {
                        pending++;
                        var line = Format(record);
                        // StreamWriter buffers characters. Count encoded bytes even before the next flush.
                        var bytes = Encoding.UTF8.GetByteCount(line) + Environment.NewLine.Length;
                        OpenFileFor(record, bytes, partLimit);
                        await _file!.WriteLineAsync(line.AsMemory(), _deadline.Token);
                        _fileBytes += bytes;
                        if (_file != previousFile || _fileBytes + _retainedBytes > budget)
                        {
                            break;
                        }
                    }

                    _deadline.Token.ThrowIfCancellationRequested();
                    await _file!.FlushAsync(_deadline.Token);
                    pending = 0;
                    if (_file != previousFile || _fileBytes + _retainedBytes > budget)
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
                    if (Problem is null)
                    {
                        _log.LogError(AppEvents.TrafficLogFailed, "The traffic log can't be written: {Problem}", ex.Message);
                    }

                    Problem = ex.Message;
                    if (_closing.Task.IsCompleted)
                    {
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

    private void OpenFileFor(TrafficRecord record, int bytes, long partLimit)
    {
        var day = DateOnly.FromDateTime(record.Time.DateTime);
        if (_file is not null && day <= _fileDay && _fileBytes + bytes <= partLimit)
        {
            return;
        }

        _file?.Dispose();
        _file = null;
        var folder = Directory.CreateDirectory(_paths.TrafficLogs);
        if ((folder.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("The traffic log folder cannot be a link.");
        }

        // The first file of a day has no number; when it is full, -2 follows, then -3.
        for (var part = 1; ; part++)
        {
            var name = $"traffic-{day:yyyy-MM-dd}{(part == 1 ? "" : $"-{part}")}.csv";
            var path = Path.Combine(folder.FullName, name);
            var mode = FileMode.Open;
            try
            {
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) continue;
            }
            catch (FileNotFoundException)
            {
                // Do not follow a link that appears in place of a missing part.
                mode = FileMode.CreateNew;
            }

            var stream = new FileStream(path, mode, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
            try
            {
                if (stream.Length > 0 && !CanAppend(stream, name, bytes, partLimit))
                {
                    stream.Dispose();
                    continue;
                }

                stream.Seek(0, SeekOrigin.End);
                // The byte order mark tells Excel and Windows PowerShell that the file is UTF-8.
                _file = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: stream.Length == 0), bufferSize: 64 * 1024);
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
            return;
        }
    }

    private bool CanAppend(Stream stream, string name, int bytes, long partLimit)
    {
        // Preserve an interrupted last row exactly as found. Both LF and CRLF end with LF.
        stream.Seek(-1, SeekOrigin.End);
        if (stream.ReadByte() != '\n')
        {
            _log.LogWarning(AppEvents.TrafficLogFailed, "Traffic log {File} ends with an incomplete line. Continuing in another part.", name);
            return false;
        }

        if (stream.Length + bytes > partLimit) return false;

        // Never append new columns under an old header.
        stream.Seek(0, SeekOrigin.Begin);
        using var reader = new StreamReader(stream, leaveOpen: true);
        Span<char> header = stackalloc char[Header.Length];
        return reader.ReadBlock(header) == header.Length && header.SequenceEqual(Header) && reader.Read() is '\r' or '\n';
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
        try
        {
            var folder = new DirectoryInfo(_paths.TrafficLogs);
            if (!folder.Exists || (folder.Attributes & FileAttributes.ReparsePoint) != 0) return;
            var files = folder.EnumerateFiles("traffic-*.csv").Where(file =>
                IsLogName(file.Name) && (file.Attributes & FileAttributes.ReparsePoint) == 0);
            DeleteOldFiles(files, _store.Current.Config.Log);
        }
        catch (DirectoryNotFoundException)
        {
            // A new installation may never have written a log.
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log.LogWarning(AppEvents.TrafficLogFailed, "Could not check traffic log retention: {Problem}", ex.Message);
        }
    }

    // Keep the same selection as scripts/review-traffic-logs.ps1, including on case-insensitive filesystems.
    private static bool IsLogName(string name)
    {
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
            && int.TryParse(suffix[1..], NumberStyles.None, CultureInfo.InvariantCulture, out var part) && part >= 2);
    }

    private static long Budget(LogSettings settings) => settings.MaxTotalMegabytes * 1024L * 1024L;

    private void DeleteOldFiles(IEnumerable<FileInfo> files, LogSettings settings)
    {
        var oldest = _time.GetUtcNow() - TimeSpan.FromDays(settings.KeepDays);
        // Reserve the open file first. Its last-write timestamp can lag on Windows.
        var roomLeft = Budget(settings) - (_file is null ? 0 : _fileBytes);
        _retainedBytes = 0;
        foreach (var file in files.OrderByDescending(file => file.LastWriteTimeUtc))
        {
            _deadline.Token.ThrowIfCancellationRequested();
            if (_file?.BaseStream is FileStream open && open.Name.Equals(file.FullName,
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)) continue;
            roomLeft -= file.Length;
            if (roomLeft >= 0 && file.LastWriteTimeUtc >= oldest.UtcDateTime)
            {
                _retainedBytes += file.Length;
            }
            else
            {
                try
                {
                    file.Delete();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Open in another program; the next round tries again.
                }
            }
        }
    }
}
