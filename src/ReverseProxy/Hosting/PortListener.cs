using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ReverseProxy.Access;

namespace ReverseProxy.Hosting;

/// <summary>
/// One port of the proxy, by name ("HTTP", "HTTPS"). The web server binds to this name once; which real
/// port is behind it can change at any time, and a port that is busy is simply tried again later.
/// </summary>
/// <param name="name">Used in messages.</param>
/// <param name="quiet">True for a port nobody needs to hear about, such as the IPv6 twin of the admin page.</param>
public sealed class Port(string name, bool quiet = false) : EndPoint
{
    private readonly Lock _lock = new();
    private TaskCompletionSource _changed = NewSignal();
    private volatile IPEndPoint? _wanted;
    private volatile IPEndPoint? _open;
    internal volatile IPAddress[] SharedAddresses = [];

    public string Name { get; } = name;

    internal bool Quiet { get; } = quiet;

    /// <summary>What the settings ask for; null means off.</summary>
    public IPEndPoint? Wanted => _wanted;

    /// <summary>What is really open right now.</summary>
    public IPEndPoint? Open { get => _open; internal set => _open = value; }

    // HTTP and HTTPS can finish moving at different times. A port on another interface is no fallback.
    internal int? OpenAt(IPAddress? local)
    {
        if (Open is not { } endpoint || local is null)
        {
            return null;
        }

        local = AddressRange.Normalize(local);
        var address = AddressRange.Normalize(endpoint.Address);
        if (address.Equals(local)) return endpoint.Port;
        var wildcard = address.Equals(IPAddress.IPv6Any) ||
            (address.Equals(IPAddress.Any) && local.AddressFamily == AddressFamily.InterNetwork);
        return wildcard && !SharedAddresses.Contains(local) ? endpoint.Port : null;
    }

    internal IReadOnlyList<Port> Group { get; set; } = [];

    /// <summary>Why <see cref="Wanted"/> could not be opened, or null.</summary>
    public string? Problem { get; internal set; }

    /// <summary>Set when another program takes some of the traffic, although the port is open.</summary>
    public string? Warning { get; internal set; }

    internal Task Changed
    {
        get
        {
            lock (_lock)
            {
                return _changed.Task;
            }
        }
    }

    public void Set(IPEndPoint? endPoint)
    {
        lock (_lock)
        {
            if (Equals(Wanted, endPoint))
            {
                return;
            }

            _wanted = endPoint;
            SignalChange();
        }
    }

    private void SignalChange()
    {
        _changed.TrySetResult();
        _changed = NewSignal();
    }

    // A cycle cannot complete if every listener keeps its old socket until the new one opens.
    internal bool IsSwap(int old, int next)
    {
        for (var i = 0; i < Group.Count; i++)
        {
            if (Group.FirstOrDefault(other => other.Open?.Port == next)?.Wanted?.Port is not { } target || target == next)
            {
                return false;
            }

            if (target == old)
            {
                return true;
            }

            next = target;
        }

        return false;
    }

    internal void Released(int number)
    {
        foreach (var other in Group)
        {
            if (other == this) continue;
            lock (other._lock)
            {
                if (other.Wanted?.Port == number)
                {
                    other.SignalChange();
                }
            }
        }
    }

    /// <summary>The address to listen on, for "*" or an IP address from the settings.</summary>
    public static IPEndPoint? EndPointFor(string address, int? port)
    {
        if (port is not { } number)
        {
            return null;
        }

        // IPv6Any also accepts IPv4 connections.
        var ip = address == "*" ? (Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any) : IPAddress.Parse(address);
        return new IPEndPoint(ip, number);
    }

    public override string ToString() => Name;

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
}

/// <summary>Lets the web server listen on a <see cref="Port"/>.</summary>
internal sealed class PortListenerFactory(ILoggerFactory loggerFactory) : IConnectionListenerFactory, IConnectionListenerFactorySelector
{
    private readonly SocketTransportFactory _sockets = new(Options.Create(new SocketTransportOptions()), loggerFactory);
    private readonly ILogger _log = loggerFactory.CreateLogger<Port>();

    public bool CanBind(EndPoint endpoint) => endpoint is Port;

    public async ValueTask<IConnectionListener> BindAsync(EndPoint endpoint, CancellationToken cancellationToken = default)
    {
        var port = (Port)endpoint;
        var listener = new PortListener(port, _sockets, port.Quiet ? NullLogger.Instance : _log);
        await listener.StartAsync();
        return listener;
    }
}

internal sealed class PortListener(Port port, SocketTransportFactory sockets, ILogger log) : IConnectionListener
{
    /// <summary>How often a busy port is tried again. Tests shorten it.</summary>
    internal static TimeSpan RetryInterval { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>How often to look for other programs on an open port. Tests shorten it.</summary>
    internal static TimeSpan LookInterval { get; set; } = TimeSpan.FromMinutes(1);

    private readonly CancellationTokenSource _stopping = new();
    private volatile Current _current = new(null);
    private Task _following = Task.CompletedTask;

    public EndPoint EndPoint => port;

    public async Task StartAsync()
    {
        await OpenWantedAsync();
        _following = FollowAsync();
    }

    public async ValueTask<ConnectionContext?> AcceptAsync(CancellationToken cancellationToken = default)
    {
        while (!_stopping.IsCancellationRequested)
        {
            var current = _current;
            if (current.Listener is not null && await current.Listener.AcceptAsync(cancellationToken) is { } connection)
            {
                return connection;
            }

            // Nothing is open, or it was just closed. Carry on when there is a new listener.
            await current.Replaced.Task;
        }

        return null;
    }

    public async ValueTask UnbindAsync(CancellationToken cancellationToken = default)
    {
        await _stopping.CancelAsync();
        await _following;
        await ReplaceAsync(null);
    }

    public async ValueTask DisposeAsync()
    {
        if (!_stopping.IsCancellationRequested)
        {
            await UnbindAsync();
        }

        _stopping.Dispose();
    }

    private async Task FollowAsync()
    {
        while (!_stopping.IsCancellationRequested)
        {
            var changed = port.Changed;
            var tryAgain = await OpenWantedAsync();
            // A diagnostic poll must not close a restored listener to retry a failed address move.
            do
            {
                LookForOtherPrograms();
                await Task.WhenAny(changed, Task.Delay(tryAgain ? RetryInterval : LookInterval, _stopping.Token));
            } while (!tryAgain && !changed.IsCompleted && !_stopping.IsCancellationRequested);
        }
    }

    /// <summary>
    /// While the proxy listens on all addresses of this server, Windows still lets another program open the same
    /// port on one of them. Visitors who come to that address then reach the other program without any error.
    /// </summary>
    private void LookForOtherPrograms()
    {
        var warning = "";
        IPAddress[] addresses = [];
        if (port.Open is { } open && IsAny(open.Address))
        {
            addresses = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
                .Where(other => other.Port == open.Port && !IsAny(other.Address))
                .Select(other => AddressRange.Normalize(other.Address)).Distinct().OrderBy(address => address.ToString()).ToArray();
            if (addresses.Length > 0)
            {
                warning = $"Another program listens on port {open.Port} of {string.Join(" and ", addresses.AsEnumerable())}. Visitors who use that address reach it instead of the proxy.";
            }
        }

        if (warning.Length > 0 && port.Warning != warning)
        {
            log.LogWarning(AppEvents.PortShared, "{Port}: {Problem}", port.Name, warning);
        }

        port.SharedAddresses = addresses;
        port.Warning = warning.Length > 0 ? warning : null;

        static bool IsAny(IPAddress address) => address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
    }

    /// <returns>True if it failed and is worth trying again later.</returns>
    private async Task<bool> OpenWantedAsync()
    {
        var wanted = port.Wanted;
        var old = _current.Asked;
        if (Equals(wanted, old))
        {
            port.Problem = null;
            return false;
        }

        if (wanted is null)
        {
            await ReplaceAsync(null);
            port.Problem = null;
            log.LogInformation(AppEvents.PortOpen, "{Port} is turned off.", port.Name);
            return false;
        }

        // Release a socket needed by another listener in a swap. Never reclaim its port on failure.
        if (old is not null && old.Port != wanted.Port && port.IsSwap(old.Port, wanted.Port))
        {
            await ReplaceAsync(null);
            old = null;
        }
        else if (old?.Port == wanted.Port)
        {
            await ReplaceAsync(null);
        }

        try
        {
            await OpenAsync(wanted);
            port.Problem = null;
            log.LogInformation(AppEvents.PortOpen, "{Port} is listening on port {Number}.", port.Name, port.Open!.Port);
            return false;
        }
        catch (Exception ex) when (ex is IOException or SocketException or AddressInUseException)
        {
            var problem = Explain(ex, wanted);
            if (port.Problem != problem)
            {
                log.LogError(AppEvents.PortUnavailable, "{Port}: {Problem}", port.Name, problem);
            }

            port.Problem = problem;
            if (_current.Listener is null)
            {
                await ReopenAsync(old);

                // Trying again would mean closing the old one each time, so leave it until the settings change.
                return _current.Listener is null;
            }

            return true;
        }
    }

    /// <summary>After a failed move, goes back to where visitors could reach the proxy before.</summary>
    private async Task ReopenAsync(IPEndPoint? old)
    {
        if (old is null)
        {
            return;
        }

        try
        {
            await OpenAsync(old);
        }
        catch (Exception ex) when (ex is IOException or SocketException or AddressInUseException)
        {
            // Another program took the port in the meantime. The regular retries continue.
        }
    }

    private async Task OpenAsync(IPEndPoint endPoint)
    {
        IConnectionListener listener;
        try
        {
            listener = await sockets.BindAsync(endPoint);
        }
        catch (SocketException ex) when (endPoint.Address.Equals(IPAddress.IPv6Any)
            && ex.SocketErrorCode is SocketError.AddressFamilyNotSupported or SocketError.AddressNotAvailable)
        {
            // IPv6 is switched off on this server.
            listener = await sockets.BindAsync(new IPEndPoint(IPAddress.Any, endPoint.Port));
        }

        await ReplaceAsync(listener, endPoint);
    }

    private async Task ReplaceAsync(IConnectionListener? listener, IPEndPoint? asked = null)
    {
        var old = _current;
        _current = new Current(listener) { Asked = asked };
        port.Open = (IPEndPoint?)listener?.EndPoint;
        if (old.Listener is not null)
        {
            // Connections that are already open stay open; only new ones go to the new listener.
            await old.Listener.UnbindAsync();
            await old.Listener.DisposeAsync();
            port.Released(old.Asked!.Port);
        }

        old.Replaced.TrySetResult();
    }

    private static string Explain(Exception exception, IPEndPoint endPoint)
    {
        var code = (exception as SocketException ?? exception.InnerException as SocketException)?.SocketErrorCode;
        return code switch
        {
            SocketError.AddressAlreadyInUse => $"Port {endPoint.Port} is already in use by another program.",
            // What Windows says when IIS or another program holds the port through Windows' own web server (HTTP.sys).
            SocketError.AccessDenied => $"Port {endPoint.Port} is in use by IIS or a similar Windows service, or reserved by Windows.",
            SocketError.AddressNotAvailable => $"{endPoint.Address} is not an address of this server.",
            _ => $"Port {endPoint.Port} could not be opened: {exception.Message}",
        };
    }

    private sealed class Current(IConnectionListener? listener)
    {
        public IConnectionListener? Listener { get; } = listener;

        /// <summary>The setting that led to this listener.</summary>
        public IPEndPoint? Asked { get; init; }

        public TaskCompletionSource Replaced { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
