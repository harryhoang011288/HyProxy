using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;

namespace ReverseProxy.Tests;

public sealed class ConfigActivationTests : IDisposable
{
    private readonly TestFolder _folder = new();
    private readonly ConfigSync _sync = new(null, null, NullLogger.Instance);
    private readonly ConfigStore _store;

    public ConfigActivationTests()
    {
        var site = TestProxy.Site("office", "http://127.0.0.1:8060");
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(new ProxyConfig { Sites = [site] }));
        _store = new ConfigStore(_folder.Paths, NullLogger<ConfigStore>.Instance, _sync);
        Assert.Null(_store.FileError);
    }

    public void Dispose()
    {
        _store.Dispose();
        _sync.Dispose();
        _folder.Dispose();
    }

    [Fact]
    public void Normalized_save_import_and_preview_reuse_the_active_snapshot()
    {
        var original = _store.Current;
        var site = Assert.Single(original.Config.Sites) with { Hosts = [" OFFICE.EXAMPLE.COM. "] };
        var draft = original.Config with { Sites = [site] };
        var json = Encoding.UTF8.GetString(ConfigJson.Write(draft));
        var preview = _store.Import(json, original.Version, new(true, null, true));
        Assert.Same(original, preview.Proposed);

        var saved = _store.Save(draft, original.Version);
        var imported = _store.Import(json, original.Version, new(false, original.Version, true));
        foreach (var result in new[] { saved, imported })
        {
            Assert.Empty(result.Problems);
            Assert.False(result.Outdated);
            Assert.Null(result.Previous);
            Assert.Same(original, result.Current);
        }
        Assert.Empty(_store.History());
    }

    [Fact]
    public void Repair_checks_the_reviewed_version_even_when_the_candidate_matches_active_settings()
    {
        var original = _store.Current;
        var proposal = _store.Import("{}", original.Version, new(true, null, true));
        var reviewed = Assert.IsType<ConfigSnapshot>(proposal.Proposed);
        File.WriteAllText(_folder.Paths.Config, "{ broken");

        var json = Encoding.UTF8.GetString(_store.Export());
        var stale = _store.Import(json, original.Version, new(false, reviewed.Version, true));
        Assert.True(stale.Outdated);
        Assert.Equal("{ broken", File.ReadAllText(_folder.Paths.Config));
        Assert.Empty(_store.History());

        var repaired = _store.Import(json, original.Version, new(false, original.Version, true));
        Assert.False(repaired.Outdated);
        Assert.Empty(repaired.Problems);
        Assert.Null(_store.FileError);
        Assert.Same(original, repaired.Current);
        Assert.Equal(_store.Export(), File.ReadAllBytes(_folder.Paths.Config));
        Assert.Equal("{ broken", File.ReadAllText(Path.Combine(_folder.Paths.Backups, Assert.Single(_store.History()).Id)));
    }

    [Fact]
    public void Restoring_a_backup_rebuilds_routes_even_when_the_content_version_returns()
    {
        var original = _store.Current;
        var changed = _store.Save(original.Config with { Sites = [] }, original.Version);
        var backup = Assert.Single(_store.History());
        var restored = _store.Restore(backup.Id, changed.Current.Version, new(false, original.Version, true));
        Assert.Same(changed.Current, restored.Previous);
        Assert.Equal(original.Version, restored.Current.Version);
        var active = restored.Current.Active;
        Assert.NotEqual(original.Active.Revision, active.Revision);
        Assert.False(active.Owns(Assert.Single(original.Active.Routes)));
        Assert.True(active.Owns(Assert.Single(active.Routes)));
    }
}
