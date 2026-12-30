using System.Buffers;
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

    public static async ValueTask<BodyInspection> ReadAsync(HttpContext context, int budget, int maxBody, int timeoutSeconds)
    {
        var request = context.Request;
        var aborted = context.RequestAborted;
        aborted.ThrowIfCancellationRequested();
        if (request.ContentLength is { } length && CheckSize(length, budget, maxBody) is { } failure)
        {
            return failure;
        }

        // The configured inspection budget is at most 256 KiB. Read one more byte to distinguish
        // a complete body at the boundary from a larger body with no declared length.
        var limit = maxBody > 0 ? Math.Min(budget, maxBody) : budget;
        var body = new MemoryStream();
        var buffer = ArrayPool<byte>.Shared.Rent(Math.Min(16 * 1024, limit + 1));
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(aborted);
        try
        {
            while (true)
            {
                idle.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
                var size = Math.Min(buffer.Length, limit + 1 - (int)body.Length);
                var read = await request.Body.ReadAsync(buffer.AsMemory(0, size), idle.Token);
                if (read == 0)
                {
                    break;
                }

                if (CheckSize(body.Length + read, budget, maxBody) is { } exceeded)
                {
                    return exceeded;
                }

                body.Write(buffer, 0, read);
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
                if (CheckSize(_received, _budget, _maxBody) is null)
                {
                    _copy.Write(bytes);
                }
            }
        }

        public async ValueTask<BodyInspection> CompleteAsync()
        {
            lock (_gate)
            {
                _finished = true;
                var length = _request.ContentLength;
                if (CheckSize(Math.Max(length ?? 0, _received), _budget, _maxBody) is { } failure)
                {
                    return failure;
                }

                if (length is null ? !_eof : length != _received)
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
