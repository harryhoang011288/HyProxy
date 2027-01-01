using System.IO.Pipelines;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace ReverseProxy.Proxying;

/// <summary>Counts the bytes of a request's body and of its response, including WebSocket traffic.</summary>
internal sealed class ByteCounter
{
    private long _received;
    private long _sent;

    public long Received => Interlocked.Read(ref _received);
    public long Sent => Interlocked.Read(ref _sent);

    public static ByteCounter Attach(HttpContext context)
    {
        var counter = new ByteCounter();
        context.Request.Body = new CountingStream(context.Request.Body, counter);

        var features = context.Features;
        features.Set<IHttpResponseBodyFeature>(new CountingResponse(features.GetRequiredFeature<IHttpResponseBodyFeature>(), counter));
        if (features.Get<IHttpUpgradeFeature>() is { IsUpgradableRequest: true } upgrade)
        {
            features.Set<IHttpUpgradeFeature>(new CountingUpgrade(upgrade, counter));
        }

        if (features.Get<IHttpExtendedConnectFeature>() is { IsExtendedConnect: true } connect)
        {
            features.Set<IHttpExtendedConnectFeature>(new CountingConnect(connect, counter));
        }

        return counter;
    }

    /// <summary>Everything goes to the original feature; only the stream is replaced.</summary>
    private sealed class CountingResponse(IHttpResponseBodyFeature inner, ByteCounter counter) : IHttpResponseBodyFeature
    {
        public Stream Stream { get; } = new CountingStream(inner.Stream, counter);
        public PipeWriter Writer => inner.Writer;
        public void DisableBuffering() => inner.DisableBuffering();
        public Task StartAsync(CancellationToken cancellationToken) => inner.StartAsync(cancellationToken);
        public Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken) => inner.SendFileAsync(path, offset, count, cancellationToken);
        public Task CompleteAsync() => inner.CompleteAsync();
    }

    private sealed class CountingUpgrade(IHttpUpgradeFeature inner, ByteCounter counter) : IHttpUpgradeFeature
    {
        public bool IsUpgradableRequest => inner.IsUpgradableRequest;
        public async Task<Stream> UpgradeAsync() => new CountingStream(await inner.UpgradeAsync(), counter);
    }

    private sealed class CountingConnect(IHttpExtendedConnectFeature inner, ByteCounter counter) : IHttpExtendedConnectFeature
    {
        public bool IsExtendedConnect => inner.IsExtendedConnect;
        public string? Protocol => inner.Protocol;
        public async ValueTask<Stream> AcceptAsync() => new CountingStream(await inner.AcceptAsync(), counter);
    }

    /// <summary>What is read came from the visitor; what is written goes to the visitor.</summary>
    private sealed class CountingStream(Stream inner, ByteCounter counter) : Stream
    {
        public override bool CanRead => inner.CanRead;
        public override bool CanWrite => inner.CanWrite;
        public override bool CanSeek => false;
        public override bool CanTimeout => inner.CanTimeout;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var count = await inner.ReadAsync(buffer, cancellationToken);
            Interlocked.Add(ref counter._received, count);
            return count;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var write = inner.WriteAsync(buffer, cancellationToken);
            if (!write.IsCompletedSuccessfully) return CountAfterWriteAsync(write, buffer.Length);
            Interlocked.Add(ref counter._sent, buffer.Length);
            return write;
        }

        private async ValueTask CountAfterWriteAsync(ValueTask write, int count)
        {
            await write;
            Interlocked.Add(ref counter._sent, count);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count)
        {
            var read = inner.Read(buffer, offset, count);
            Interlocked.Add(ref counter._received, read);
            return read;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            inner.Write(buffer, offset, count);
            Interlocked.Add(ref counter._sent, count);
        }

        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override ValueTask DisposeAsync() => inner.DisposeAsync();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }
        }
    }
}
