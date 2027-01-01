using System.Buffers;
using System.Numerics;
using Microsoft.AspNetCore.Http;

namespace ReverseProxy.Waf;

internal sealed record BodyInspection(IReadOnlyList<KeyValuePair<string, string>> Fields, WafMatch? Failure = null);

/// <summary>Blocking inspects before dispatch. Detection observes only what the forwarder reads.</summary>
internal static partial class BodyInspector
{
    private static readonly BodyInspection Empty = new([]);
    private static readonly BodyInspection TooLarge = new([], WafMatch.BodySize);
    private static readonly BodyInspection Limit = new([], new("inspectionLimit", 413));
    private static readonly BodyInspection Invalid = new([], new("invalidBody", 400));
    private static readonly BodyInspection Unsupported = new([], new("unsupportedBody", 415));
    private static readonly BodyInspection Incomplete = new([], new("incompleteBody", 400));

    private static BodyInspection? CheckSize(long length, int budget, int maxBody) =>
        maxBody > 0 && length > maxBody ? TooLarge : length > budget ? Limit : null;

    // Called only after CheckSize. Doubling a 56 KiB buffer for the final 8 KiB would
    // otherwise put a 64 KiB upload on the large object heap. Reserve a declared length
    // only once a quarter has arrived. A header alone must never allocate the body.
    private static void Append(MemoryStream copy, ReadOnlySpan<byte> bytes, int limit, long? declared)
    {
        int needed = (int)copy.Length + bytes.Length;
        if (needed > copy.Capacity)
        {
            var capacity = Math.Max(256, (int)BitOperations.RoundUpToPowerOf2((uint)needed));
            if (declared is { } length && length >= needed && length <= limit)
            {
                limit = (int)length;
                if (limit <= 4 * needed) capacity = limit;
            }
            copy.Capacity = Math.Min(limit, capacity);
        }
        copy.Write(bytes);
    }

    public static async ValueTask<BodyInspection> ReadAsync(HttpContext context, int budget, int maxBody, int timeoutSeconds)
    {
        var request = context.Request;
        var aborted = context.RequestAborted;
        aborted.ThrowIfCancellationRequested();
        var declared = request.ContentLength;
        if (declared is { } length && CheckSize(length, budget, maxBody) is { } failure)
        {
            return failure;
        }

        // The configured inspection budget is at most 256 KiB. Read one more byte to distinguish
        // a complete body at the boundary from a larger body with no declared length.
        var limit = maxBody > 0 ? Math.Min(budget, maxBody) : budget;
        var body = new MemoryStream();
        int chunk = Math.Min(16 * 1024, limit + 1);
        if (declared is > 0 && declared < chunk) chunk = (int)declared;
        var buffer = ArrayPool<byte>.Shared.Rent(chunk);
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(aborted);
        try
        {
            int pending = 0;
            while (true)
            {
                idle.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
                var size = Math.Min(buffer.Length, limit + 1 - (int)body.Length) - pending;
                var read = await request.Body.ReadAsync(buffer.AsMemory(pending, size), idle.Token);
                pending += read;
                if (CheckSize(body.Length + pending, budget, maxBody) is { } exceeded)
                {
                    return exceeded;
                }

                // Combine short initial reads before growing the replay stream. Once it has
                // storage, give each read the full scratch space again. Flush short bodies at EOF.
                if (read != 0 && body.Length == 0 && pending < chunk)
                {
                    continue;
                }
                if (pending > 0)
                {
                    Append(body, buffer.AsSpan(0, pending), limit, declared);
                    pending = 0;
                }
                if (read == 0)
                {
                    break;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }

        aborted.ThrowIfCancellationRequested();
        if (request.ContentLength is { } expected && expected != body.Length)
        {
            return Invalid;
        }

        var result = await ParseAsync(request, body, aborted);
        aborted.ThrowIfCancellationRequested();
        // Replay above ByteCounter. Leave framing, headers and the exact bytes intact for YARP.
        body.Position = 0;
        request.Body = body;
        return result;
    }

    public static Capture StartDetection(HttpContext context, int budget, int maxBody) => new(context, budget, maxBody);

    /// <summary>A read-through stream. Exceeding either limit stops copying, never forwarding.</summary>
    internal sealed class Capture : Stream
    {
        private readonly HttpRequest _request;
        private readonly Stream _source;
        private readonly int _budget;
        private readonly int _maxBody;
        private readonly long? _declared;
        private readonly int _limit;
        private readonly MemoryStream _copy = new();
        private readonly Lock _gate = new();
        private long _received;
        private bool _eof;
        private bool _finished;

        public Capture(HttpContext context, int budget, int maxBody)
        {
            _budget = budget;
            _maxBody = maxBody;
            _request = context.Request;
            _declared = _request.ContentLength;
            _limit = maxBody > 0 ? Math.Min(budget, maxBody) : budget;
            _source = _request.Body;
            _request.Body = this;
        }

        private void Observe(ReadOnlySpan<byte> bytes, int requested)
        {
            if (requested == 0)
            {
                return;
            }

            lock (_gate)
            {
                // A backend may respond while a read is still pending.
                if (_finished)
                {
                    return;
                }

                _received += bytes.Length;
                _eof = bytes.IsEmpty;
                if (_received <= _limit && _declared.GetValueOrDefault() <= _limit)
                {
                    Append(_copy, bytes, _limit, _declared);
                }
                else if (_copy.Length != 0)
                {
                    // Stop retaining an uninspectable prefix. Continue counting the full stream
                    // because the body size limit can still take precedence over the budget.
                    _copy.SetLength(0);
                    _copy.Capacity = 0;
                }
            }
        }

        public async ValueTask<BodyInspection> CompleteAsync()
        {
            lock (_gate)
            {
                _finished = true;
                if (CheckSize(Math.Max(_declared ?? 0, _received), _budget, _maxBody) is { } failure)
                {
                    return failure;
                }

                if (_declared is null ? !_eof : _declared != _received)
                {
                    return Incomplete;
                }
            }

            var aborted = _request.HttpContext.RequestAborted;
            try
            {
                return await ParseAsync(_request, _copy, aborted);
            }
            catch (OperationCanceledException) when (aborted.IsCancellationRequested)
            {
                return Incomplete;
            }
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var count = await _source.ReadAsync(buffer, cancellationToken);
            Observe(buffer.Span[..count], buffer.Length);
            return count;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count)
        {
            var read = _source.Read(buffer, offset, count);
            Observe(buffer.AsSpan(offset, read), count);
            return read;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                lock (_gate)
                {
                    _finished = true;
                    _copy.Dispose();
                }

                if (ReferenceEquals(_request.Body, this))
                {
                    _request.Body = _source;
                }
            }

            base.Dispose(disposing);
        }

        public override bool CanRead => _source.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => _source.Flush();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
