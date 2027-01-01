using System.Globalization;
using Microsoft.Extensions.Logging;
using ReverseProxy.Hosting;

namespace ReverseProxy.Config;

/// <summary>An entry from this machine's local history. Id is the exact managed file name.</summary>
public sealed record ConfigBackup(string Id, DateTimeOffset Created, long Bytes);

internal sealed class ConfigHistory(AppPaths paths, ILogger log)
{
    private const int Limit = 20;
    private const string Format = "'config-'yyyyMMdd-HHmmss-fffffff'.json'";
    private const string LegacyFormat = "'config-'yyyyMMdd-HHmmss-fff'.json'";

    public IReadOnlyList<ConfigBackup> List()
    {
        if (!Directory.Exists(paths.Backups))
        {
            return [];
        }

        var results = new List<ConfigBackup>();
        foreach (var file in new DirectoryInfo(paths.Backups).EnumerateFiles("config-*.json"))
        {
            if ((file.Attributes & FileAttributes.ReparsePoint) == 0 &&
                DateTimeOffset.TryParseExact(file.Name, [Format, LegacyFormat], CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var created))
            {
                results.Add(new ConfigBackup(file.Name, created, file.Length));
            }
        }

        return [.. results.OrderByDescending(entry => entry.Created)];
    }

    // Local edits are already on disk when we discover them.
    public void Add(byte[] bytes) => BackUpAndReplace(bytes, null, () => true);

    public bool BackUpAndReplace(byte[]? disk, byte[]? working, Func<bool> replace)
    {
        if (disk is null && working is null) return replace();

        Directory.CreateDirectory(paths.Backups);
        var previous = List();
        var next = DateTimeOffset.Now;
        if (previous.Count > 0 && previous[0].Created >= next)
        {
            next = previous[0].Created.AddTicks(1);
        }

        // A crash or a locked file can leave all or part of the last attempt. Reuse only an
        // exact match at the front of the history, with the working copy newer than the disk copy.
        bool Matches(int index, byte[] bytes) =>
            previous.Count > index && previous[index].Bytes == bytes.Length &&
            ConfigFile.WhenFree(() => File.ReadAllBytes(Path.Combine(paths.Backups, previous[index].Id)))
                .AsSpan().SequenceEqual(bytes);
        var haveWorking = working is not null && Matches(0, working) && (disk is null || Matches(1, disk));
        var haveDisk = disk is not null && (haveWorking || Matches(0, disk));

        // Keep all rollback points until the checked rename succeeds, including over file-lock retries.
        var added = new List<string>(2);
        var replaced = false;
        try
        {
            if (disk is not null && !haveDisk) Save(disk);
            if (working is not null && !haveWorking) Save(working);
            replaced = replace();
            return replaced;
        }
        finally
        {
            if (replaced)
            {
                foreach (var old in previous.Skip(Limit - added.Count)) Remove(old.Id);
            }
            else
            {
                // Remove newest first so a partially cleaned pair can still be reused on retry.
                for (var i = added.Count - 1; i >= 0; i--)
                {
                    if (!Remove(added[i])) break;
                }
            }
        }

        void Save(byte[] bytes)
        {
            var id = next.ToString(Format, CultureInfo.InvariantCulture);
            ConfigFile.WriteSafely(Path.Combine(paths.Backups, id), bytes, overwrite: false);
            added.Add(id);
            next = next.AddTicks(1);
        }
    }

    private bool Remove(string id)
    {
        try
        {
            return ConfigFile.WhenFree(() =>
            {
                File.Delete(Path.Combine(paths.Backups, id));
                return true;
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Never mask a failed save or report that an already committed replacement failed.
            AppEvents.TryWrite(() => log.LogWarning("Could not remove settings backup {Backup}: {Problem}", id, ex.Message));
            return false;
        }
    }

    public byte[]? Read(string id)
    {
        // Use only a name returned by List(), never a path supplied by the dashboard.
        var entry = List().FirstOrDefault(item => item.Id == id);
        return entry is null ? null : ConfigFile.WhenFree(() => File.ReadAllBytes(Path.Combine(paths.Backups, entry.Id)));
    }
}
