using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using ReverseProxy.Hosting;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Health;
using Yarp.ReverseProxy.Model;

namespace ReverseProxy.Proxying;

/// <summary>
/// Decides which servers are up. Two sources: a regular check of one page on each server, and
/// real requests, which take a server out of use the moment a connection to it fails.
/// </summary>
internal sealed class ServerHealth(IDestinationHealthUpdater updater, ILogger<ServerHealth> log)
    : IActiveHealthCheckPolicy, IPassiveHealthCheckPolicy
{
    public const string PolicyName = "ServerHealth";

    /// <summary>One failed check can be a hiccup; two in a row are not.</summary>
    private const int FailuresUntilDown = 2;

    /// <summary>How long a server gets no requests after a failed connection. Tests shorten it.</summary>
    internal static TimeSpan RetryAfter { get; set; } = TimeSpan.FromSeconds(10);

    private readonly ConditionalWeakTable<DestinationState, Record> _records = new();
    private readonly ConditionalWeakTable<ClusterState, Lock> _updates = new();

    // Take one cheap snapshot per attempt, then compare only with changes for its chosen server.
    private long _version;
    public long Version => Volatile.Read(ref _version);

    public string Name => PolicyName;

    /// <summary>Called after each round of checks of one site.</summary>
    public void ProbingCompleted(ClusterState cluster, IReadOnlyList<DestinationProbingResult> probingResults)
    {
        // A changed site can trigger another round while a probe or connection failure is being reported.
        lock (_updates.GetOrCreateValue(cluster))
        {
            ApplyProbes(cluster, probingResults);
        }
    }

    private void ApplyProbes(ClusterState cluster, IReadOnlyList<DestinationProbingResult> probingResults)
    {
        if (!IsChecked(cluster))
        {
            return; // A check that was still running when probes were switched off.
        }

        var config = cluster.Model.Config;
        var requireSuccess = HealthProbe.RequireSuccess(config);
        var results = new List<NewActiveDestinationHealth>(probingResults.Count);
        foreach (var result in probingResults)
        {
            if (!HealthProbe.IsCurrent(result.Response, config, result.Exception))
            {
                continue;
            }

            var server = result.Destination;
            var record = _records.GetOrCreateValue(server);
            var changed = !HealthProbe.SamePolicy(record.LastProbe, config);
            record.LastProbe = config;
            var problem = FindProblem(result, requireSuccess);
            record.Failures = problem is null ? 0 : record.Failures + 1;

            if (result.Response is { } response && WindowsSignIn.IsRequestedBy(response.Headers))
            {
                record.AsksForWindowsSignIn = true;
            }

            // Only a working server gets a second chance. A failed probe confirms a reported connection
            // failure even if YARP has already released the server from its passive retry period.
            var down = problem is not null && (record.Problem is not null || changed ||
                server.Health.Active != DestinationHealth.Healthy || record.Failures >= FailuresUntilDown);
            if (down || (problem is null && server.Health.Passive != DestinationHealth.Unhealthy))
            {
                Report(cluster, server, record, problem);
            }
            results.Add(new NewActiveDestinationHealth(server, down ? DestinationHealth.Unhealthy : DestinationHealth.Healthy));
        }

        updater.SetActive(cluster, results);
    }

    /// <summary>Called after each request that was sent to a server.</summary>
    public void RequestProxied(HttpContext context, ClusterState cluster, DestinationState destination)
    {
        var error = context.Features.Get<IForwarderErrorFeature>();
        var record = _records.GetOrCreateValue(destination);
        if (error is not null && Failure.NeverConnected(error.Exception))
        {
            lock (_updates.GetOrCreateValue(cluster))
            {
                // A failed probe cannot replace the passive cooldown of a real connection failure.
                if (RequestNote.Of(context).HealthVersion < record.LastRecovery)
                {
                    return;
                }

                updater.SetPassive(cluster, destination, DestinationHealth.Unhealthy, RetryAfter);
                Report(cluster, destination, record, Failure.Describe(error.Exception));
            }
        }
        else if (error is null && !record.Reachable && !IsChecked(cluster))
        {
            // Without regular checks, a request that gets through is the only sign that the server is back.
            lock (_updates.GetOrCreateValue(cluster))
            {
                if (!IsChecked(cluster) && RequestNote.Of(context).HealthVersion >= record.LastFailure)
                {
                    // Leave YARP's cooldown alone. Its scheduled reactivation can outlive a new failure.
                    record.Reachable = true;
                    Report(cluster, destination, record, null);
                }
            }
        }
    }

    /// <summary>What the admin page shows for one server.</summary>
    public ServerState StateOf(ClusterState cluster, DestinationState server)
    {
        lock (_updates.GetOrCreateValue(cluster))
        {
            var record = _records.GetOrCreateValue(server);
            var probes = IsChecked(cluster);
            var down = record.Problem is not null || (probes &&
                (server.Health.Active == DestinationHealth.Unhealthy || server.Health.Passive == DestinationHealth.Unhealthy));
            var known = probes ? server.Health.Active == DestinationHealth.Healthy : record.Reachable;
            return new ServerState(down ? "down" : known ? "up" : "unknown", record.Problem, server.ConcurrentRequestCount, record.AsksForWindowsSignIn);
        }
    }

    /// <returns>True the first time this is noted for the server.</returns>
    public bool NoteWindowsSignIn(DestinationState server) => !Interlocked.Exchange(ref _records.GetOrCreateValue(server).AsksForWindowsSignIn, true);

    private static bool IsChecked(ClusterState cluster) => cluster.Model.Config.HealthCheck?.Active?.Enabled == true;

    private static string? FindProblem(DestinationProbingResult result, bool requireSuccess)
    {
        if (result.Response is not { } response)
        {
            var error = (result.Exception as HealthProbe.ProbeFailure)?.InnerException;
            return error is OperationCanceledException && !Failure.NeverConnected(error)
                ? "The check page did not answer in time"
                : Failure.Describe(error);
        }

        var ok = HealthProbe.IsUp(response, requireSuccess);
        return ok ? null : $"The check page answered with status {(int)response.StatusCode}";
    }

    private void Report(ClusterState cluster, DestinationState server, Record record, string? problem)
    {
        var wasDown = record.Problem is not null;
        if (problem is not null)
        {
            record.Reachable = false;
            record.LastFailure = Interlocked.Increment(ref _version);
        }
        else if (wasDown)
        {
            record.LastRecovery = Interlocked.Increment(ref _version);
        }
        record.Problem = problem;
        if (wasDown != (problem is not null))
        {
            LogTransition(cluster.ClusterId, server.DestinationId, problem);
        }
    }

    private void LogTransition(string site, string server, string? problem)
    {
        if (problem is not null)
        {
            AppEvents.TryWrite(() => log.LogWarning(AppEvents.ServerDown,
                "Server {Server} of site {Site} is down. {Problem}.", server, site, problem));
        }
        else
        {
            AppEvents.TryWrite(() => log.LogInformation(AppEvents.ServerUp,
                "Server {Server} of site {Site} is up again.", server, site));
        }
    }

    private sealed class Record
    {
        public int Failures;
        public ClusterConfig? LastProbe;
        public string? Problem;
        public volatile bool Reachable;
        public long LastFailure;
        public long LastRecovery;
        public bool AsksForWindowsSignIn;
    }
}

/// <param name="State">"up", "down" or "unknown".</param>
/// <param name="Active">Requests in progress right now.</param>
public sealed record ServerState(string State, string? Problem, int Active, bool AsksForWindowsSignIn);

/// <summary>Checks the servers of a new or changed site at once, not only after the first interval.</summary>
internal sealed class CheckChangedSites(IActiveHealthCheckMonitor monitor) : IClusterChangeListener
{
    public void OnClusterAdded(ClusterState cluster) => Check(cluster);

    public void OnClusterChanged(ClusterState cluster) => Check(cluster);

    public void OnClusterRemoved(ClusterState cluster)
    {
    }

    private void Check(ClusterState cluster)
    {
        // During the start, YARP checks all sites by itself.
        if (monitor.InitialProbeCompleted)
        {
            _ = monitor.CheckHealthAsync([cluster]);
        }
    }
}
