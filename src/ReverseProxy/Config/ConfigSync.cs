using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using ReverseProxy.Access;
using ReverseProxy.Hosting;

namespace ReverseProxy.Config;

public sealed record ConfigSyncStatus(string Role, string? Problem)
{
    public bool CountryDatabaseVerified { get; init; }
    public string? SettingsSha256 { get; init; }
    public DateTimeOffset? PublisherHeartbeatUtc { get; init; }
    public string? PublisherProblem { get; init; }
}

/// <summary>The publisher sends only validated proxy settings. Each follower keeps its own listener addresses.</summary>
internal sealed class ConfigSync : IDisposable
{
    private const string Waiting = "Waiting for the first synchronization.";
    private const string Stale = "No matching publisher heartbeat in the last 30 seconds. Check the publisher, share and clocks.";
    private readonly string? _directory;
    private readonly ILogger _log;
    private readonly TimeProvider _time;
    private readonly DateTimeOffset _started;
    private readonly Lock _reportLock = new();
    private FileStream? _lease;
    private volatile ConfigSyncStatus _status;

    public ConfigSync(string? role, string? directory, ILogger log, TimeProvider? time = null)
    {
        _log = log;
        _time = time ?? TimeProvider.System;
        _started = _time.GetUtcNow();
        if (string.IsNullOrWhiteSpace(role) && string.IsNullOrWhiteSpace(directory))
        {
            _status = new("standalone", null);
            return;
        }

        role = role?.Trim().ToLowerInvariant();
        if (role is not ("publisher" or "follower") || string.IsNullOrWhiteSpace(directory) || !Path.IsPathFullyQualified(directory))
        {
            throw new ArgumentException("Set HYPROXY_SYNC_ROLE to publisher or follower and HYPROXY_SYNC_DIRECTORY to an absolute path, or remove both.");
        }

        _directory = Path.GetFullPath(directory);
        _status = new(role, Waiting);
    }

    public ConfigSyncStatus Status => _status;
    public bool IsFollower => Status.Role == "follower";
    public bool Enabled => _directory is not null;

    public void Check(ConfigStore store, CancellationToken stopping)
    {
        if (_directory is null || stopping.IsCancellationRequested)
        {
            return;
        }

        var path = Path.Combine(_directory, "hyproxy.settings.json");
        var manifest = Path.Combine(_directory, "hyproxy.country.json");
        if (CountryDatabase.Version.Sha256 is not { } database)
        {
            SyncFailed("Synchronization paused. Repair the local country database and restart HyProxy.");
            return;
        }

        try
        {
            if (IsFollower)
            {
                if (store.MissingFollowerSettings)
                {
                    SyncFailed("Restore config.json with the correct local listener settings and restart the follower.");
                    return;
                }

                var bytes = File.ReadAllBytes(path);
                var export = Fingerprint(bytes, database);
                var problem = CompareDatabase(manifest, bytes, export, store.Current.Config, out var verified);
                if (problem is not null)
                {
                    SyncFailed(problem);
                    return;
                }

                if (!stopping.IsCancellationRequested)
                {
                    if (!store.ApplyShared(bytes))
                    {
                        SyncFailed("The shared settings are invalid for this machine. Keeping the last valid settings.");
                        return;
                    }

                    CheckHeartbeat(export, verified, stopping);
                }
            }
            else if (store.FileError is not null)
            {
                SyncFailed("Correct the local settings file before publishing.");
            }
            else
            {
                // A lease held for this process's lifetime prevents competing publishers on a file share.
                _lease ??= new FileStream(Path.Combine(_directory, "hyproxy.publisher.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                var content = store.Export();
                var export = Fingerprint(content, database);
                // Bind the fingerprint to this exact export. A reader between the two
                // atomic replacements keeps its last valid snapshot and retries.
                Publish(manifest, JsonSerializer.SerializeToUtf8Bytes(export, ConfigJson.Options), stopping);
                Publish(path, content, stopping);
                CheckHeartbeat(export, verified: false, stopping);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _lease?.Dispose();
            _lease = null;
            SyncFailed(IsFollower
                ? "Cannot read or cache the shared settings. Check the publisher and folder permissions."
                : "Cannot publish settings. Check the shared folder permissions and that no other publisher is running.");
        }
    }

    private static void Publish(string path, byte[] content, CancellationToken stopping)
    {
        if ((!File.Exists(path) || !File.ReadAllBytes(path).AsSpan().SequenceEqual(content)) && !stopping.IsCancellationRequested)
        {
            ConfigFile.WriteSafely(path, content);
        }
    }

    private sealed record Manifest(string SettingsSha256, string DatabaseSha256);
    private sealed record Heartbeat(DateTimeOffset PublishedUtc, Manifest Export);

    private static Manifest Fingerprint(byte[] settings, string database) =>
        new(Convert.ToHexStringLower(SHA256.HashData(settings)), database);

    internal static byte[] CountryManifest(byte[] settings, string database) =>
        JsonSerializer.SerializeToUtf8Bytes(Fingerprint(settings, database), ConfigJson.Options);

    private static string? CompareDatabase(string path, byte[] settings, Manifest export, ProxyConfig current, out bool verified)
    {
        verified = false;
        try
        {
            var published = JsonSerializer.Deserialize<Manifest>(File.ReadAllBytes(path), ConfigJson.Options);
            if (published?.SettingsSha256 != export.SettingsSha256)
            {
                return "The settings and country database manifest are from different updates. Keeping the last valid settings and retrying.";
            }

            if (published.DatabaseSha256 != export.DatabaseSha256)
            {
                return "Country databases differ. Install the same verified database as the publisher and restart HyProxy. Keeping the last valid settings.";
            }

            verified = true;
            return null;
        }
        catch (FileNotFoundException)
        {
            // Unfiltered legacy exports cannot turn off a follower's existing checks.
            static bool Ungated(ProxyConfig config) => !config.RequireTrustedCountry &&
                config.Sites.All(site => site is { RequireTrustedCountry: false });
            if (Ungated(current) && ConfigJson.TryRead(settings, out var legacy, out _) && Ungated(legacy))
            {
                return null;
            }

            return "The publisher's country database manifest is missing. Keeping the last valid settings. Upgrade the publisher first.";
        }
        catch (JsonException)
        {
            return "Invalid country database manifest. Keeping the last valid settings and retrying.";
        }
    }

    // This separate, optional file reports liveness. It never authorizes or prevents a settings update.
    private void CheckHeartbeat(Manifest export, bool verified, CancellationToken stopping)
    {
        if (stopping.IsCancellationRequested) { return; }

        var path = Path.Combine(_directory!, "hyproxy.heartbeat.json");
        DateTimeOffset? stamp = null;
        string? problem = null;
        try
        {
            if (!IsFollower)
            {
                var now = _time.GetUtcNow();
                var last = Status;
                stamp = last.PublisherHeartbeatUtc;
                if (last.Problem is not null || last.PublisherProblem is not null || last.SettingsSha256 != export.SettingsSha256 ||
                    stamp is null || now < stamp || now - stamp >= TimeSpan.FromSeconds(10))
                {
                    ConfigFile.WriteSafely(path, JsonSerializer.SerializeToUtf8Bytes(new Heartbeat(now, export), ConfigJson.Options));
                    stamp = now;
                }
            }
            else if (!verified)
            {
                problem = "Cannot verify publisher health without a country database manifest.";
            }
            else
            {
                var heartbeat = JsonSerializer.Deserialize<Heartbeat>(File.ReadAllBytes(path), ConfigJson.Options);
                if (heartbeat?.Export != export)
                {
                    problem = "The publisher heartbeat does not match the settings and country database.";
                }
                else
                {
                    stamp = heartbeat.PublishedUtc.ToUniversalTime();
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            problem = IsFollower ? "Cannot read a valid publisher heartbeat. Check the publisher and share."
                : "Cannot write the publisher heartbeat. Check the shared folder permissions.";
        }

        lock (_reportLock)
        {
            if (problem is null && stamp is { } observed)
            {
                problem = AgeProblem(observed);
            }

            Update(_status with
            {
                Problem = null,
                CountryDatabaseVerified = verified,
                SettingsSha256 = export.SettingsSha256,
                PublisherHeartbeatUtc = problem is null ? stamp : _status.PublisherHeartbeatUtc,
                PublisherProblem = problem,
            });
        }
    }

    private string? AgeProblem(DateTimeOffset stamp)
    {
        var age = _time.GetUtcNow() - stamp;
        if (age < TimeSpan.FromSeconds(-5)) { return "The publisher heartbeat is in the future. Check both clocks."; }
        return age > TimeSpan.FromSeconds(30) ? Stale : null;
    }

    // Runs on the local watcher even if network I/O on the sync worker stalls.
    internal void CheckHeartbeatAge()
    {
        lock (_reportLock)
        {
            if (Enabled && _status.PublisherProblem is null && AgeProblem(_status.PublisherHeartbeatUtc ?? _started) is { } problem)
            {
                Update(_status with { PublisherProblem = problem });
            }
        }
    }

    private void SyncFailed(string problem)
    {
        lock (_reportLock)
        {
            Update(_status with { Problem = problem, CountryDatabaseVerified = false });
        }
    }

    // Both watchers update this status under _reportLock. Alert only on transitions for each signal.
    private void Update(ConfigSyncStatus next)
    {
        var before = _status;
        _status = next;
        if (next.Problem is not (null or Waiting) && before.Problem is null or Waiting)
        {
            AppEvents.TryWrite(() => _log.LogWarning(AppEvents.SyncFailed, "Settings synchronization: {Problem}", next.Problem));
        }
        else if (next.Problem is null && before.Problem is not (null or Waiting))
        {
            AppEvents.TryWrite(() => _log.LogInformation(AppEvents.SyncRecovered, "Settings synchronization recovered."));
        }

        if (next.PublisherProblem is not null && before.PublisherProblem is null)
        {
            AppEvents.TryWrite(() => _log.LogWarning(AppEvents.PublisherUnhealthy, "Publisher health: {Problem}", next.PublisherProblem));
        }
        else if (next.PublisherProblem is null && before.PublisherProblem is not null)
        {
            AppEvents.TryWrite(() => _log.LogInformation(AppEvents.PublisherRecovered, "A fresh publisher heartbeat matches the settings and country database."));
        }
    }

    public void Dispose() => _lease?.Dispose();
}
