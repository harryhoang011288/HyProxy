using Microsoft.Extensions.Logging;
using ReverseProxy.Hosting;

namespace ReverseProxy.Config;

/// <summary>File operations shared by the store, the installer and the password file.</summary>
internal sealed class ConfigFile(AppPaths paths, ILogger log)
{
    // The local watcher and all writers share the store lock. Only the status is read outside it.
    private volatile int _retryInterval;
    private int _pollsRemaining;

    public bool RecoveryCopyPending => _retryInterval != 0;

    public static bool HasRecoveryData(AppPaths paths) =>
        File.Exists(paths.LastGoodConfig) || Directory.Exists(paths.Backups);

    public ConfigSnapshot? LastGood()
    {
        try
        {
            var bytes = WhenFree(() => File.ReadAllBytes(paths.LastGoodConfig));
            return ConfigSnapshot.TryRead(bytes, out var snapshot, out _) ? snapshot : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public void RememberAsGood(ProxyConfig config) => WriteRecoveryCopy(config, retryAfterPolls: 1);

    public void RetryRecoveryCopy(ProxyConfig current)
    {
        if (RecoveryCopyPending && --_pollsRemaining == 0)
        {
            // Back off from one two-second poll to at most sixteen. Never queue a stale snapshot.
            WriteRecoveryCopy(current, Math.Min(_retryInterval * 2, 16));
        }
    }

    private void WriteRecoveryCopy(ProxyConfig config, int retryAfterPolls)
    {
        var wasPending = RecoveryCopyPending;
        try
        {
            WriteSafely(paths.LastGoodConfig, ConfigJson.Write(config));
            _retryInterval = 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _pollsRemaining = _retryInterval = retryAfterPolls;
        }

        if (wasPending == RecoveryCopyPending)
        {
            return;
        }

        try
        {
            if (RecoveryCopyPending)
            {
                log.LogWarning(AppEvents.RecoveryCopyFailed, "Could not update config.last-good.json. Check disk space and permissions. Retrying automatically.");
            }
            else
            {
                log.LogInformation(AppEvents.RecoveryCopyRestored, "The safety copy config.last-good.json is up to date again.");
            }
        }
        catch (Exception)
        {
            // A logging provider failure must not interrupt the primary commit or stop retries.
        }
    }

    public byte[]? Read() => WhenFree(ReadOnce);

    private byte[]? ReadOnce()
    {
        try
        {
            return File.ReadAllBytes(paths.Config);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    // An editor can save while we are backing up or waiting for a scanner to release the file.
    // Check again just before every rename, even when the length and timestamp stayed the same.
    public bool Replace(byte[]? expected, byte[] content) => WriteSafely(paths.Config, content, () =>
    {
        var current = ReadOnce();
        return current is null ? expected is null : expected is not null && current.AsSpan().SequenceEqual(expected);
    });

    internal static bool WriteSafely(string file, byte[] content, Func<bool>? stillCurrent = null, bool overwrite = true)
    {
        var temporary = file + ".new";
        using (var stream = new FileStream(temporary, FileMode.Create, FileAccess.Write))
        {
            stream.Write(content);
            stream.Flush(flushToDisk: true);
        }

        return WhenFree(() =>
        {
            if (stillCurrent is not null && !stillCurrent())
            {
                File.Delete(temporary);
                return false;
            }

            File.Move(temporary, file, overwrite);
            return true;
        });
    }

    /// <summary>
    /// Tries again for half a second if the file can't be accessed. On Windows, virus scanners, backup programs
    /// and editors can lock a file for a moment.
    /// </summary>
    internal static T WhenFree<T>(Func<T> access)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return access();
            }
            catch (Exception ex) when (attempt < 10 && ex is UnauthorizedAccessException or IOException and not (FileNotFoundException or DirectoryNotFoundException))
            {
                Thread.Sleep(50);
            }
        }
    }
}
