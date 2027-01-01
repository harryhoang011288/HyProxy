using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using ReverseProxy.Hosting;
using ReverseProxy.Waf;

namespace ReverseProxy.Config;

/// <param name="Version">Identifies this exact content, so two people editing at once can't overwrite each other.</param>
public sealed record ConfigSnapshot(ProxyConfig Config, string Version, ActiveConfig Active)
{
    internal static ConfigSnapshot Create(ProxyConfig config) =>
        new(config, Convert.ToHexStringLower(SHA256.HashData(ConfigJson.Write(config)))[..16], new ActiveConfig(config));

    internal static bool TryRead(byte[] bytes, out ConfigSnapshot snapshot, out string error)
    {
        snapshot = null!;
        if (!ConfigJson.TryRead(bytes, out var config, out error))
        {
            return false;
        }

        var (tidy, problems) = ConfigCheck.Run(config);
        if (problems.Count > 0)
        {
            error = string.Join(" ", problems.Select(problem => $"{problem.Field}: {problem.Message}"));
            return false;
        }

        snapshot = Create(tidy);
        return true;
    }
}

/// <summary>Serializes changes from the admin page, local edits and optional synchronization.</summary>
public sealed class ConfigStore : IDisposable
{
    private readonly ILogger _log;
    private readonly ConfigFile _file;
    private readonly ConfigHistory _history;
    private readonly ConfigPublisher _publisher;
    private readonly ConfigSync _sync;
    private readonly Lock _lock = new();
    private readonly CancellationTokenSource _stopping = new();
    private byte[]? _seen;
    private byte[]? _lastShared;
    private volatile ConfigSnapshot _current;
    private volatile string? _fileError;

    public ConfigStore(AppPaths paths, ILogger<ConfigStore> log)
        : this(paths, log, new ConfigSync(Environment.GetEnvironmentVariable("HYPROXY_SYNC_ROLE"),
            Environment.GetEnvironmentVariable("HYPROXY_SYNC_DIRECTORY"), log))
    {
    }

    internal ConfigStore(AppPaths paths, ILogger<ConfigStore> log, ConfigSync sync)
    {
        _log = log;
        _file = new ConfigFile(paths, log);
        _history = new ConfigHistory(paths, log);
        _publisher = new ConfigPublisher(log);
        _sync = sync;
        Directory.CreateDirectory(paths.Data);

        string error;
        try
        {
            _seen = _file.Read();
            // A missing local file must never seed a share or activate its sites on guessed ports.
            if (_seen is null && !sync.Enabled && !ConfigFile.HasRecoveryData(paths))
            {
                ConfigFile.WriteSafely(paths.Config, ConfigJson.Write(new ProxyConfig()), overwrite: false);
                _seen = _file.Read();
            }

            if (_seen is null)
            {
                error = "The settings file does not exist.";
            }
            else if (ConfigSnapshot.TryRead(_seen, out var snapshot, out error))
            {
                _current = snapshot;
                _file.RememberAsGood(snapshot.Config);
                return;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = ex.Message;
        }

        _fileError = error;
        var lastGood = _file.LastGood();
        MissingFollowerSettings = _sync.IsFollower && lastGood is null;
        _current = lastGood ?? ConfigSnapshot.Create(new ProxyConfig());
        ConfigLog.TryWrite(() => _log.LogError(AppEvents.ConfigInvalid, "{File} can't be used: {Problem} Running with {Fallback}.", paths.Config, error,
            lastGood is null ? "empty settings" : "the last settings that worked"));
    }

    public ConfigSnapshot Current => _current;
    public string? FileError => _fileError;
    public bool RecoveryCopyPending => _file.RecoveryCopyPending;
    public ConfigSyncStatus SyncStatus => _sync.Status;
    internal bool MissingFollowerSettings { get; }

    /// <summary>Delivered outside the writer lock, in commit order.</summary>
    public event Action<ConfigSnapshot>? Changed
    {
        add => _publisher.Changed += value;
        remove => _publisher.Changed -= value;
    }

    public byte[] Export() => ConfigJson.Write(Current.Config);

    public IReadOnlyList<ConfigBackup> History()
    {
        lock (_lock)
        {
            return _history.List();
        }
    }

    public SaveResult Restore(string id, string basedOn) => Restore(id, basedOn, null);

    internal SaveResult Restore(string id, string basedOn, ChangeReview? review)
    {
        byte[]? bytes;
        lock (_lock)
        {
            bytes = _history.Read(id);
        }

        return bytes is null
            ? Problem("id", "This backup is no longer available.")
            : SaveJson(bytes, basedOn, "by restoring a backup", review);
    }

    public SaveResult Import(string json, string basedOn) => Import(json, basedOn, null);

    internal SaveResult Import(string json, string basedOn, ChangeReview? review) => string.IsNullOrWhiteSpace(json)
        ? Problem("config", "Choose a file containing proxy settings.")
        : SaveJson(Encoding.UTF8.GetBytes(json), basedOn, "by importing a file", review);

    private SaveResult SaveJson(byte[] bytes, string basedOn, string where, ChangeReview? review) =>
        ConfigJson.TryRead(bytes, out var config, out var error)
            ? Save(config, basedOn, where, review)
            : Problem("config", error);

    private SaveResult Problem(string field, string message) => new(Current, false, [new ConfigProblem(field, message)]);

    public SaveResult Save(ProxyConfig config, string basedOn) => Save(config, basedOn, "in the admin page", null);

    internal SaveResult Save(ProxyConfig config, string basedOn, ChangeReview review) =>
        Save(config, basedOn, "in the admin page", review);

    private SaveResult Save(ProxyConfig config, string basedOn, string where, ChangeReview? review)
    {
        if (_sync.IsFollower)
        {
            return Problem("config", "This proxy follows shared settings. Make the change on the publisher.");
        }

        try
        {
            lock (_lock)
            {
                // Reconcile before checking the version, even if the next poll is a moment away.
                if (review?.Preview != true)
                {
                    Reconcile(_file.Read());
                }

                if (basedOn != _current.Version)
                {
                    return new SaveResult(_current, Outdated: true, []);
                }

                var (tidy, problems) = ConfigCheck.Run(config);
                if (problems.Count > 0)
                {
                    return new SaveResult(_current, Outdated: false, problems);
                }

                var after = ConfigSnapshot.Create(tidy);
                if (review is not null)
                {
                    // A restore must still have the exact contents the operator reviewed.
                    if (review.ReviewedVersion is { } expected && expected != after.Version)
                    {
                        return new SaveResult(_current, Outdated: true, []);
                    }

                    if (review.Preview || (review.ReviewedVersion is null && review.NeedsConfirmation(_current.Config, tidy)))
                    {
                        return new SaveResult(_current, false, []) { Proposed = after };
                    }
                }

                var previous = _current;
                // Keep the active route generation and per-policy state on a clean, identical save.
                // A missing or damaged file still needs an explicit repair, even at the same version.
                if (after.Version == previous.Version && _fileError is null)
                {
                    return new SaveResult(previous, false, []);
                }

                if (!Write(after, where))
                {
                    Reconcile(_file.Read());
                    return new SaveResult(_current, Outdated: true, []);
                }

                return new SaveResult(_current, Outdated: false, []) { Previous = previous };
            }
        }
        finally
        {
            _publisher.Deliver();
        }
    }

    private bool Write(ConfigSnapshot after, string where)
    {
        var bytes = ConfigJson.Write(after.Config);

        // Preserve the working copy separately if the disk is damaged, missing or edited on a follower.
        var changed = after.Version != _current.Version;
        var saveWorking = changed && (_seen is null || _fileError is not null ||
            (_sync.IsFollower && (!ConfigSnapshot.TryRead(_seen, out var disk, out _) || disk.Version != _current.Version)));
        var working = saveWorking ? ConfigJson.Write(_current.Config) : null;
        if (!_history.BackUpAndReplace(_seen, working, () => _file.Replace(_seen, bytes)))
        {
            return false;
        }

        _seen = bytes;
        if (changed)
        {
            Commit(after, where);
        }
        else
        {
            _file.RememberAsGood(_current.Config);
        }

        // Only resume publication once the repaired snapshot is visible.
        _fileError = null;
        return true;
    }

    private void Commit(ConfigSnapshot after, string where)
    {
        var before = _current;
        _file.RememberAsGood(after.Config);
        // Leave the old snapshot serving while a newly enabled CRS initializes.
        CoreRules.Prepare(after.Config, _log);
        _current = after;
        _publisher.Enqueue(before, after, where);
    }

    internal void LookForChanges()
    {
        // Followers must be able to repair their local copy even while the share is unavailable.
        if (_sync.IsFollower && !RecoveryCopyPending)
        {
            return;
        }

        lock (_lock)
        {
            if (_stopping.IsCancellationRequested)
            {
                return;
            }

            var attemptedCopy = false;
            if (!_sync.IsFollower)
            {
                try
                {
                    attemptedCopy = Reconcile(_file.Read());
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    ReportError(ex.Message);
                }
            }

            if (!attemptedCopy)
            {
                _file.RetryRecoveryCopy(_current.Config);
            }
        }

        _publisher.Deliver();
    }

    /// <returns>Whether this check already attempted to refresh the recovery copy.</returns>
    private bool Reconcile(byte[]? bytes)
    {
        if (bytes is null)
        {
            _seen = null;
            ReportError("The settings file does not exist.");
            return false;
        }

        if (_fileError is null && bytes.AsSpan().SequenceEqual(_seen))
        {
            return false;
        }

        if (!ConfigSnapshot.TryRead(bytes, out var snapshot, out var error))
        {
            _seen = bytes;
            ReportError(error);
            return false;
        }

        var changed = snapshot.Version != _current.Version;
        var repairing = _fileError is not null;
        if (changed)
        {
            _history.Add(ConfigJson.Write(_current.Config));
            Commit(snapshot, "in config.json");
        }
        else if (repairing)
        {
            _file.RememberAsGood(snapshot.Config);
        }

        _seen = bytes;
        _fileError = null;
        return changed || repairing;
    }

    private void ReportError(string error)
    {
        if (_fileError != error)
        {
            _fileError = error;
            ConfigLog.TryWrite(() => _log.LogError(AppEvents.ConfigInvalid, "The change to config.json was not applied: {Problem}", error));
        }
    }

    internal bool ApplyShared(byte[] bytes)
    {
        lock (_lock)
        {
            // Without a valid local copy we cannot know which ports belong to this machine.
            if (!_sync.IsFollower || MissingFollowerSettings || _stopping.IsCancellationRequested)
            {
                return false;
            }

            var local = _file.Read();
            if (_lastShared is not null && bytes.AsSpan().SequenceEqual(_lastShared)
                && local is not null && local.AsSpan().SequenceEqual(_seen))
            {
                return true;
            }

            if (!ConfigJson.TryRead(bytes, out var config, out _))
            {
                return false;
            }

            var (tidy, problems) = ConfigCheck.Run(config with { Listen = _current.Config.Listen });
            if (problems.Count != 0)
            {
                return false;
            }

            var after = ConfigSnapshot.Create(tidy);
            _lastShared = null;
            _seen = local;
            if (after.Version != _current.Version || !ConfigJson.Write(tidy).AsSpan().SequenceEqual(local))
            {
                if (!Write(after, "by synchronization"))
                {
                    return false;
                }
            }

            _lastShared = bytes;
            _fileError = null;
        }

        _publisher.Deliver();
        return true;
    }

    public async Task WatchAsync()
    {
        var token = _stopping.Token;
        var local = ConfigWatcher.RunAsync(() =>
        {
            if (_sync.Enabled) { _sync.CheckHeartbeatAge(); }
            LookForChanges();
        }, token);
        if (_sync.Enabled)
        {
            // Disconnecting a network drive can block file operations past the service shutdown deadline.
            var worker = Task.Run(async () =>
            {
                using (_sync)
                {
                    _sync.Check(this, token);
                    await ConfigWatcher.RunAsync(() => _sync.Check(this, token), token);
                }
            }, CancellationToken.None);
            try
            {
                await worker.WaitAsync(token);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                // Let the worker close its lease before returning. A stalled share can finish later.
                await Task.WhenAny(worker, Task.Delay(TimeSpan.FromSeconds(1)));
            }
        }

        await local;
    }

    public void Dispose() => _stopping.Cancel();

    // Kept for the existing admin file callers.
    internal static void WriteSafely(string file, byte[] content) => ConfigFile.WriteSafely(file, content);

    internal static T WhenFree<T>(Func<T> access) => ConfigFile.WhenFree(access);
}

/// <param name="Current">The config in use after the call.</param>
/// <param name="Outdated">True when somebody else changed the config first; nothing was saved.</param>
public sealed record SaveResult(ConfigSnapshot Current, bool Outdated, IReadOnlyList<ConfigProblem> Problems)
{
    internal ConfigSnapshot? Proposed { get; init; }
    internal ConfigSnapshot? Previous { get; init; }
}
