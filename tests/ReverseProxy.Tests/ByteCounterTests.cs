using Microsoft.AspNetCore.Http;
using ReverseProxy.Proxying;

namespace ReverseProxy.Tests;

public sealed class ByteCounterTests
{
    [Fact]
    public async Task Cancelled_writes_leave_only_completed_bytes_in_the_total()
    {
        using var destination = new MemoryStream();
        var context = new DefaultHttpContext();
        context.Response.Body = destination;
        var counter = ByteCounter.Attach(context);
        var body = context.Response.Body;
        var block = new byte[4096];

        body.Write(block, 2, 10);
        await body.WriteAsync(block.AsMemory(5, 20), TestContext.Current.CancellationToken);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            body.WriteAsync(block.AsMemory(), new CancellationToken(canceled: true)).AsTask());

        Assert.Equal(30, destination.Length);
        Assert.Equal(destination.Length, counter.Sent);
    }

    [Fact]
    public void A_failed_synchronous_write_does_not_increase_the_total()
    {
        using var destination = new MemoryStream(Array.Empty<byte>(), writable: false);
        var context = new DefaultHttpContext();
        context.Response.Body = destination;
        var counter = ByteCounter.Attach(context);

        Assert.Throws<NotSupportedException>(() => context.Response.Body.Write(new byte[5], 0, 5));
        Assert.Equal(0, counter.Sent);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_pending_write_is_counted_only_if_it_completes(bool succeeds)
    {
        using var destination = new PendingStream();
        var context = new DefaultHttpContext();
        context.Response.Body = destination;
        var counter = ByteCounter.Attach(context);

        var pending = context.Response.Body.WriteAsync(new byte[16], 2, 7, TestContext.Current.CancellationToken);
        Assert.Equal(0, counter.Sent);
        if (succeeds)
        {
            destination.Completion.SetResult();
            await pending;
            Assert.Equal(7, counter.Sent);
        }
        else
        {
            destination.Completion.SetException(new IOException("Write failed."));
            await Assert.ThrowsAsync<IOException>(() => pending);
            Assert.Equal(0, counter.Sent);
        }
    }

    private sealed class PendingStream : MemoryStream
    {
        public TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            new(Completion.Task);
    }
}
