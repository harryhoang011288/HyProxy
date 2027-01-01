using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.AspNetCore.Connections;
using Microsoft.Extensions.Logging;
using ReverseProxy.Hosting;

namespace ReverseProxy.Tests;

public class PortListenerTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);
    private static readonly IPEndPoint Wildcard = new(IPAddress.Any, 8400);

    [Fact]
    public async Task A_failing_event_provider_cannot_prevent_a_same_port_rollback_or_the_next_move()
    {
        var original = new IPEndPoint(IPAddress.Loopback, 8400);
        var next = new IPEndPoint(IPAddress.Parse("127.0.0.2"), original.Port);
        var port = new Port("HTTP");
        var sockets = new Transport { Busy = next };
        var unavailable = EventObserver.Failing(AppEvents.PortUnavailable);
        using var loggers = LoggerFactory.Create(logging => logging.AddProvider(unavailable));
        await using var listener = new PortListener(port, sockets, loggers.CreateLogger<Port>());
        port.Set(original);
        await listener.StartAsync();
        port.Set(next);
        await Eventually.TrueAsync(() => unavailable.Count == 1 && port.Problem is not null && Equals(port.Open, original), 3);
        Assert.Equal(2, sockets.Opened.Count);
        Assert.True(sockets.Opened[0].Disposed);

        port.Set(original);
        await Eventually.TrueAsync(() => port.Problem is null, 3);
        sockets.Busy = null;
        port.Set(next);
        await Eventually.TrueAsync(() => Equals(port.Open, next), 3);
        await listener.UnbindAsync(Token).AsTask().WaitAsync(Timeout, Token);
        Assert.Equal(3, sockets.Opened.Count);
        Assert.All(sockets.Opened, socket => Assert.True(socket.Disposed));
    }

    [Fact]
    public async Task A_failed_poll_cannot_stop_listener_moves_or_prevent_cleanup()
    {
        using var events = new EventBuffer(TimeProvider.System);
        var port = new Port("HTTPS");
        var sockets = new Transport();
        port.Set(Wildcard);
        await using var listener = new PortListener(port, sockets, events.CreateLogger("ReverseProxy.Test"),
            () => throw new NetworkInformationException());
        await listener.StartAsync();
        Assert.Equal(Wildcard, port.Open);
        Assert.Null(port.Problem);
        Assert.NotNull(port.Warning);
        Assert.Null(port.OpenAt(IPAddress.Loopback)); // No successful sharing check for this wildcard yet.

        var next = new IPEndPoint(IPAddress.Loopback, 8401);
        port.Set(next);
        await Eventually.TrueAsync(() => Equals(port.Open, next), 3);
        Assert.Equal(next.Port, port.OpenAt(IPAddress.Loopback));
        Assert.Null(port.Warning);
        port.Set(null);
        await Eventually.TrueAsync(() => port.Open is null, 3);
        await listener.UnbindAsync(Token).AsTask().WaitAsync(Timeout, Token);
        Assert.Equal(2, sockets.Opened.Count);
        Assert.All(sockets.Opened, socket => Assert.True(socket.Disposed));
    }

    [Fact]
    public async Task A_busy_port_is_retried_during_a_sharing_check_outage()
    {
        using var events = new EventBuffer(TimeProvider.System);
        var port = new Port("HTTP");
        port.Set(Wildcard);
        var next = new IPEndPoint(IPAddress.Any, 8401);
        var sockets = new Transport { Busy = next };
        await using var listener = new PortListener(port, sockets, events.CreateLogger("ReverseProxy.Test"),
            () => throw new SocketException());
        await listener.StartAsync();
        port.Set(next);
        await Eventually.TrueAsync(() => port.Problem is not null);
        Assert.Equal(Wildcard, port.Open);
        Assert.NotNull(port.Warning);
        Assert.False(Assert.Single(sockets.Opened).Disposed);
        sockets.Busy = null;
        await Eventually.TrueAsync(() => Equals(port.Open, next) && port.Problem is null);
        Assert.NotNull(port.Warning);
        Assert.Single(events.Latest, e => e.Id == AppEvents.PortUnavailable.Id);
        await listener.UnbindAsync(Token);
        Assert.Equal(2, sockets.Opened.Count);
        Assert.All(sockets.Opened, socket => Assert.True(socket.Disposed));
    }

    [Fact]
    public async Task An_outage_retains_exclusions_and_reports_each_failure_and_recovery_once()
    {
        using var events = new EventBuffer(TimeProvider.System);
        var port = new Port("HTTPS");
        port.Set(Wildcard);
        int stage = 0, failures = 0;
        IPEndPoint[] Poll()
        {
            switch (Volatile.Read(ref stage))
            {
                case 1 or 3:
                    Interlocked.Increment(ref failures);
                    throw new NetworkInformationException();
                case 4:
                    return [];
                default:
                    return [new(IPAddress.Loopback.MapToIPv6(), Wildcard.Port)];
            }
        }
        int Count(int id) => events.Latest.Count(item => item.Id == id);
        var sockets = new Transport();
        await using var listener = new PortListener(port, sockets, events.CreateLogger("ReverseProxy.Test"), Poll);
        await listener.StartAsync();
        Assert.Null(port.OpenAt(IPAddress.Loopback));
        Volatile.Write(ref stage, 1);
        await Eventually.TrueAsync(() => Volatile.Read(ref failures) >= 3);
        Assert.Equal(1, Count(AppEvents.PortCheckFailed.Id));
        Assert.Contains("Could not check", port.Warning);
        Assert.Contains("127.0.0.1", port.Warning);
        Assert.Null(port.OpenAt(IPAddress.Loopback));
        Assert.Equal(Wildcard.Port, port.OpenAt(IPAddress.Parse("127.0.0.2")));
        Volatile.Write(ref stage, 2);
        await Eventually.TrueAsync(() => port.Warning?.StartsWith("Another program", StringComparison.Ordinal) == true);
        Assert.Equal(1, Count(AppEvents.PortCheckRecovered.Id));
        Assert.Equal(1, Count(AppEvents.PortShared.Id));
        Volatile.Write(ref stage, 3);
        await Eventually.TrueAsync(() => Count(AppEvents.PortCheckFailed.Id) == 2);
        Volatile.Write(ref stage, 4);
        await Eventually.TrueAsync(() => port.Warning is null);
        Assert.Equal(2, Count(AppEvents.PortCheckRecovered.Id));
        Assert.Equal(Wildcard.Port, port.OpenAt(IPAddress.Loopback));
        Assert.Single(sockets.Opened);
    }

    [Fact]
    public async Task A_new_wildcard_cannot_reuse_a_previous_ports_sharing_check()
    {
        using var events = new EventBuffer(TimeProvider.System);
        var port = new Port("HTTPS");
        port.Set(Wildcard);
        bool fail = false;
        await using var listener = new PortListener(port, new Transport(), events.CreateLogger("ReverseProxy.Test"),
            () => Volatile.Read(ref fail) ? throw new IOException() : []);
        await listener.StartAsync();
        Assert.Equal(Wildcard.Port, port.OpenAt(IPAddress.Loopback));
        Volatile.Write(ref fail, true);
        var next = new IPEndPoint(IPAddress.Any, 8401);
        port.Set(next);
        await Eventually.TrueAsync(() => Equals(port.Open, next));
        Assert.NotNull(port.Warning);
        Assert.Null(port.OpenAt(IPAddress.Loopback));
        Volatile.Write(ref fail, false);
        await Eventually.TrueAsync(() => port.OpenAt(IPAddress.Loopback) == next.Port);
        Assert.Null(port.Warning);
    }

    [Fact]
    public async Task An_unexpected_poll_fault_still_releases_the_listener_and_wakes_pending_accepts()
    {
        using var events = new EventBuffer(TimeProvider.System);
        var sockets = new Transport();
        var port = new Port("HTTP");
        port.Set(Wildcard);
        var faulted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int polls = 0;
        var listener = new PortListener(port, sockets, events.CreateLogger("ReverseProxy.Test"), () =>
        {
            if (++polls == 1) return [];
            faulted.SetResult();
            throw new InvalidOperationException("Unexpected diagnostic fault");
        });
        await listener.StartAsync();
        var accept = listener.AcceptAsync(Token).AsTask();
        await faulted.Task.WaitAsync(Timeout, Token);
        var stop = listener.UnbindAsync(Token).AsTask();
        Assert.Same(stop, listener.DisposeAsync().AsTask());
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => stop.WaitAsync(Timeout, Token));
        Assert.Equal("Unexpected diagnostic fault", error.Message);
        Assert.True(Assert.Single(sockets.Opened).Disposed);
        Assert.Null(port.Open);
        Assert.Null(await accept.WaitAsync(Timeout, Token));
    }

    [Fact]
    public async Task Waiting_for_a_disabled_port_honors_cancellation_and_shutdown()
    {
        using var events = new EventBuffer(TimeProvider.System);
        await using var listener = new PortListener(new Port("HTTP"), new Transport(), events.CreateLogger("ReverseProxy.Test"));
        await listener.StartAsync();
        using var stop = new CancellationTokenSource();
        var first = listener.AcceptAsync(stop.Token).AsTask();
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(TimeSpan.FromSeconds(1), Token));
        var second = listener.AcceptAsync(Token).AsTask();
        await listener.UnbindAsync(Token).AsTask().WaitAsync(Timeout, Token);
        Assert.Null(await second.WaitAsync(Timeout, Token));
        Assert.Null(await listener.AcceptAsync(Token));
    }

    // Model wildcard binds without listening on any public interface.
    private sealed class Transport : IConnectionListenerFactory
    {
        public volatile EndPoint? Busy;
        public List<SocketStub> Opened { get; } = [];

        public ValueTask<IConnectionListener> BindAsync(EndPoint endpoint, CancellationToken cancellationToken = default)
        {
            if (endpoint.Equals(Busy)) throw new SocketException((int)SocketError.AddressAlreadyInUse);
            var socket = new SocketStub(endpoint);
            Opened.Add(socket);
            return ValueTask.FromResult<IConnectionListener>(socket);
        }
    }

    private sealed class SocketStub(EndPoint endpoint) : IConnectionListener
    {
        public EndPoint EndPoint => endpoint;
        public bool Disposed { get; private set; }
        public ValueTask<ConnectionContext?> AcceptAsync(CancellationToken cancellationToken = default) => new((ConnectionContext?)null);
        public ValueTask UnbindAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }
}
