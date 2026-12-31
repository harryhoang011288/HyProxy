using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Access;
using ReverseProxy.Config;

namespace ReverseProxy.Tests;

public sealed class ConfigBoundaryTests
{
    [Fact]
    public void An_invalid_load_balancing_choice_uses_the_last_good_file_and_later_edits_still_apply()
    {
        using var local = new TestFolder();
        var good = ConfigJson.Write(new ProxyConfig { Log = new() { KeepDays = 17 } });
        File.WriteAllBytes(local.Paths.LastGoodConfig, good);
        const string invalid = """
            {"sites":[{"name":"Portal","hosts":["portal.example.com"],
                "servers":[{"address":"http://127.0.0.1:18080"}],"loadBalancing":"leastBusy,firstAvailable"}]}
            """;
        File.WriteAllText(local.Paths.Config, invalid);
        using var store = new ConfigStore(local.Paths, NullLogger<ConfigStore>.Instance);
        Assert.Contains("sites[0].loadBalancing", store.FileError);
        Assert.Equal(good, store.Export());
        Assert.Equal(invalid, File.ReadAllText(local.Paths.Config));

        var before = store.Current;
        File.WriteAllText(local.Paths.Config, """{"rules":[{"name":"Office","action":"allow,block"}]}""");
        store.LookForChanges();
        Assert.Contains("rules[0].action", store.FileError);
        Assert.Same(before, store.Current);
        Assert.Equal(good, File.ReadAllBytes(local.Paths.LastGoodConfig));
        Assert.Empty(store.History());

        File.WriteAllText(local.Paths.Config, invalid.Replace("leastBusy,firstAvailable", "firstAvailable"));
        store.LookForChanges();
        Assert.Null(store.FileError);
        Assert.Equal(LoadBalancing.FirstAvailable, Assert.Single(store.Current.Config.Sites).LoadBalancing);
        Assert.Equal(store.Export(), File.ReadAllBytes(local.Paths.LastGoodConfig));
    }

    [Fact]
    public void A_follower_rejects_a_combined_action_even_with_a_matching_manifest_and_recovers_on_the_next_poll()
    {
        using var local = new TestFolder();
        using var shared = new TestFolder();
        File.WriteAllText(local.Paths.Config, """{"listen":{"httpPort":8060}}""");
        var log = NullLogger<ConfigStore>.Instance;
        using var sync = new ConfigSync("follower", shared.Path, log);
        using var follower = new ConfigStore(local.Paths, log, sync);
        var before = follower.Current;
        var cache = File.ReadAllBytes(local.Paths.Config);

        void Publish(byte[] settings)
        {
            File.WriteAllBytes(Path.Combine(shared.Path, "hyproxy.settings.json"), settings);
            File.WriteAllBytes(Path.Combine(shared.Path, "hyproxy.country.json"),
                ConfigSync.CountryManifest(settings, CountryDatabase.Version.Sha256!));
            sync.Check(follower, CancellationToken.None);
        }

        Publish("""{"rules":[{"name":"Office","action":"block,allow"}]}"""u8.ToArray());
        Assert.NotNull(sync.Status.Problem);
        Assert.Same(before, follower.Current);
        Assert.Equal(cache, File.ReadAllBytes(local.Paths.Config));
        Assert.Empty(follower.History());

        Publish("""{"rules":[{"name":"Office","action":"block"}]}"""u8.ToArray());
        Assert.Null(sync.Status.Problem);
        Assert.True(sync.Status.CountryDatabaseVerified);
        Assert.Equal(8060, follower.Current.Config.Listen.HttpPort);
        Assert.Equal(RuleAction.Block, Assert.Single(follower.Current.Config.Rules).Action);
        Assert.Single(follower.History());
    }

    [Theory]
    [InlineData("import")]
    [InlineData("restore")]
    public void A_preview_leaves_an_unpolled_edit_alone_and_confirmation_detects_the_conflict(string operation)
    {
        using var local = new TestFolder();
        using var store = new ConfigStore(local.Paths, NullLogger<ConfigStore>.Instance);
        var original = store.Current;
        var saved = store.Save(original.Config with { AllowedClients = ["127.0.0.1"] }, original.Version).Current;
        var backup = Assert.Single(store.History());
        var announced = new List<ConfigSnapshot>();
        store.Changed += announced.Add;

        SaveResult Replace(ChangeReview review) => operation == "import"
            ? store.Import("{}", saved.Version, review)
            : store.Restore(backup.Id, saved.Version, review);

        var manual = ConfigJson.Write(saved.Config with { Log = new() { KeepDays = 12 } });
        File.WriteAllBytes(local.Paths.Config, manual);
        var preview = Replace(new(Preview: true, ReviewedVersion: null, Replacement: true));
        var candidate = Assert.IsType<ConfigSnapshot>(preview.Proposed);
        Assert.Equal(original.Version, candidate.Version);
        Assert.Same(saved, store.Current);
        Assert.Empty(announced);
        Assert.Equal(backup, Assert.Single(store.History()));
        Assert.Equal(manual, File.ReadAllBytes(local.Paths.Config));
        Assert.Equal(store.Export(), File.ReadAllBytes(local.Paths.LastGoodConfig));

        var confirmed = Replace(new(Preview: false, ReviewedVersion: candidate.Version, Replacement: true));
        Assert.True(confirmed.Outdated);
        Assert.Null(confirmed.Previous);
        Assert.Same(confirmed.Current, Assert.Single(announced));
        Assert.Equal(manual, store.Export());
        Assert.Equal(manual, File.ReadAllBytes(local.Paths.Config));
        Assert.Equal(manual, File.ReadAllBytes(local.Paths.LastGoodConfig));
        Assert.Equal(2, store.History().Count);
    }

    [Fact]
    public void A_normalized_no_op_checks_the_reviewed_version_and_preserves_the_operators_file()
    {
        using var local = new TestFolder();
        const string original = """
            { /* local notes */ "trustedCountries": ["GB"], }
            """;
        File.WriteAllText(local.Paths.Config, original);
        using var store = new ConfigStore(local.Paths, NullLogger<ConfigStore>.Instance);
        var before = store.Current;
        var announced = new List<ConfigSnapshot>();
        store.Changed += announced.Add;
        const string equivalent = """{"trustedCountries":[" gb ","GB"]}""";

        var stale = store.Import(equivalent, before.Version, new(false, "stale", true));
        Assert.True(stale.Outdated);
        var accepted = store.Import(equivalent, before.Version, new(false, before.Version, true));
        Assert.False(accepted.Outdated);
        Assert.Empty(accepted.Problems);
        Assert.Null(accepted.Previous);
        Assert.Null(accepted.Proposed);
        Assert.Same(before, store.Current);
        Assert.Empty(announced);
        Assert.Empty(store.History());
        Assert.Equal(original, File.ReadAllText(local.Paths.Config));
    }

    [Fact]
    public void A_subscriber_rolling_back_a_change_does_not_reverse_notifications_for_other_subscribers()
    {
        using var local = new TestFolder();
        using var store = new ConfigStore(local.Paths, NullLogger<ConfigStore>.Instance);
        var before = store.Current;
        var announced = new List<ConfigSnapshot>();
        SaveResult? rollback = null;
        store.Changed += snapshot =>
        {
            if (snapshot.Version != before.Version)
            {
                rollback = store.Save(before.Config, snapshot.Version);
            }
        };
        store.Changed += announced.Add;

        var saved = store.Save(before.Config with { Log = new() { KeepDays = 12 } }, before.Version);
        Assert.NotNull(rollback);
        Assert.Same(saved.Current, rollback.Previous);
        Assert.Collection(announced,
            first => Assert.Same(saved.Current, first),
            second => Assert.Same(rollback.Current, second));
        Assert.Same(rollback.Current, store.Current);
        Assert.Equal(before.Version, store.Current.Version);
        Assert.NotEqual(before.Active.Revision, store.Current.Active.Revision);
    }

    [Fact]
    public void A_follower_validates_redirects_against_local_listeners_then_repairs_its_cache_without_a_reload()
    {
        using var local = new TestFolder();
        using var shared = new TestFolder();
        var log = NullLogger<ConfigStore>.Instance;
        var listen = new ListenSettings { HttpPort = 8060, HttpsPort = null };
        File.WriteAllBytes(local.Paths.Config, ConfigJson.Write(new ProxyConfig { Listen = listen }));
        using var sync = new ConfigSync("follower", shared.Path, log);
        using var follower = new ConfigStore(local.Paths, log, sync);
        var before = follower.Current;
        var announced = new List<ConfigSnapshot>();
        follower.Changed += announced.Add;
        var site = TestProxy.Site("portal", "http://127.0.0.1:18080");
        var file = Path.Combine(shared.Path, "hyproxy.settings.json");

        File.WriteAllBytes(file, ConfigJson.Write(new ProxyConfig { Sites = [site with { RedirectToHttps = true }] }));
        sync.Check(follower, CancellationToken.None);
        Assert.NotNull(sync.Status.Problem);
        Assert.Same(before, follower.Current);
        Assert.Empty(follower.History());
        Assert.Empty(announced);
        Assert.Equal(follower.Export(), File.ReadAllBytes(local.Paths.Config));

        File.WriteAllBytes(file, ConfigJson.Write(new ProxyConfig { Sites = [site] }));
        sync.Check(follower, CancellationToken.None);
        Assert.Null(sync.Status.Problem);
        var accepted = Assert.Single(announced);
        Assert.Equal(listen, accepted.Config.Listen);
        Assert.Equal("portal", Assert.Single(accepted.Config.Sites).Name);
        var backup = Assert.Single(follower.History());

        File.Delete(local.Paths.Config);
        sync.Check(follower, CancellationToken.None);
        Assert.Null(sync.Status.Problem);
        Assert.Same(accepted, follower.Current);
        Assert.Single(announced);
        Assert.Equal(backup, Assert.Single(follower.History()));
        Assert.Equal(follower.Export(), File.ReadAllBytes(local.Paths.Config));
        Assert.Equal(follower.Export(), File.ReadAllBytes(local.Paths.LastGoodConfig));
    }
}
