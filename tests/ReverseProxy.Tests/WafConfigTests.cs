using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;

namespace ReverseProxy.Tests;

public class WafConfigTests
{
    private static readonly SiteConfig Site = TestProxy.Site("portal", "http://127.0.0.1:8081");

    [Fact]
    public void Older_settings_keep_their_shape_and_explicit_objects_start_in_detection_mode()
    {
        var legacy = new ProxyConfig { Sites = [Site] };
        var bytes = ConfigJson.Write(legacy);
        Assert.DoesNotContain("\"waf\"", Encoding.UTF8.GetString(bytes));
        Assert.True(ConfigSnapshot.TryRead(bytes, out var original, out var error), error);
        Assert.Null(original.Config.Waf);
        Assert.Null(Assert.Single(original.Config.Sites).Waf);

        Assert.True(ConfigSnapshot.TryRead("""{"waf":{}}"""u8.ToArray(), out var explicitPolicy, out error), error);
        Assert.Equal(WafMode.Detect, explicitPolicy.Config.Waf!.Mode);
        Assert.Contains("\"mode\": \"detect\"", Encoding.UTF8.GetString(ConfigJson.Write(explicitPolicy.Config)));
    }

    [Fact]
    public void Names_and_paths_are_canonicalized_once_at_both_scopes()
    {
        var policy = new WafSettings
        {
            AllowedMethods = [" get ", "GET", "pOsT"],
            BlockedPaths = [" /team/ ", "/TEAM", "/"],
            BlockedHeaderNames = [" X-Preview ", "x-preview"],
            BlockedQueryNames = ["view.mode", " VIEW.MODE ", "debug_1"],
            MaxBodyBytes = 16_777_216,
            MaxHeaderBytes = 65_536,
            MaxUrlBytes = 16_384,
        };
        var config = new ProxyConfig { Waf = policy, Sites = [Site with { Waf = policy with { Mode = WafMode.Off } }] };
        Assert.True(ConfigSnapshot.TryRead(ConfigJson.Write(config), out var first, out var error), error);
        Assert.Equal(WafMode.Off, first.Config.Sites[0].Waf!.Mode);
        foreach (var normalized in new[] { first.Config.Waf!, first.Config.Sites[0].Waf! })
        {
            Assert.Equal(["GET", "POST"], normalized.AllowedMethods);
            Assert.Equal(["/team", "/"], normalized.BlockedPaths);
            Assert.Equal(["X-Preview"], normalized.BlockedHeaderNames);
            Assert.Equal(["view.mode", "debug_1"], normalized.BlockedQueryNames);
        }

        Assert.True(ConfigSnapshot.TryRead(ConfigJson.Write(first.Config), out var second, out error), error);
        Assert.Equal(first.Version, second.Version);
        Assert.Empty(ChangeReview.DescribeWaf(first.Config, second.Config));
    }

    [Theory]
    [InlineData("""{"mode":"unknown"}""")]
    [InlineData("""{"mode":0}""")]
    [InlineData("""{"mode":"off,block"}""")]
    [InlineData("""{"mode":"block","mode":"off"}""")]
    [InlineData("""{"maxBodyByte":1}""")]
    [InlineData("""{"allowedMethods":null}""")]
    [InlineData("""{"blockedPaths":[null]}""")]
    [InlineData("""{"maxBodyBytes":-1}""")]
    [InlineData("""{"maxHeaderBytes":-1}""")]
    [InlineData("""{"maxUrlBytes":-1}""")]
    public void Invalid_policy_json_cannot_be_activated(string policy) =>
        Assert.False(ConfigSnapshot.TryRead(Encoding.UTF8.GetBytes("{\"waf\":" + policy + "}"), out _, out _));

    [Fact]
    public void Problems_identify_the_original_indices_even_in_disabled_overrides()
    {
        var policy = new WafSettings
        {
            Mode = WafMode.Off,
            AllowedMethods = ["GET", "get", "bad method", new string('X', 129)],
            BlockedPaths = ["", "a", "/a//b", "/a/../b", "/a*", "/a.", "/a;v", "/a?b", "/" + new string('x', 256)],
            BlockedQueryNames = ["name=value"],
            BlockedHeaderNames = ["Header: value"],
        };
        var config = new ProxyConfig
        {
            Waf = new() { MaxBodyBytes = 16_777_217, MaxHeaderBytes = 65_537, MaxUrlBytes = 16_385 },
            Sites = [Site with { Waf = policy }],
        };
        var fields = ConfigCheck.Run(config).Problems.Select(problem => problem.Field).ToArray();
        Assert.Contains("waf.maxBodyBytes", fields);
        Assert.Contains("waf.maxHeaderBytes", fields);
        Assert.Contains("waf.maxUrlBytes", fields);
        Assert.Contains("sites[0].waf.allowedMethods[2]", fields);
        Assert.Contains("sites[0].waf.allowedMethods[3]", fields);
        Assert.Contains("sites[0].waf.blockedQueryNames[0]", fields);
        Assert.Contains("sites[0].waf.blockedHeaderNames[0]", fields);
        for (var i = 0; i < policy.BlockedPaths.Count; i++)
        {
            Assert.Contains($"sites[0].waf.blockedPaths[{i}]", fields);
        }
    }

    [Fact]
    public void List_limits_apply_before_deduplication()
    {
        var repeated = Enumerable.Repeat("GET", 65).ToArray();
        var config = new ProxyConfig
        {
            Waf = new()
            {
                AllowedMethods = repeated,
                BlockedPaths = [.. Enumerable.Repeat("/", 65)],
                BlockedQueryNames = repeated,
                BlockedHeaderNames = repeated,
            },
        };
        Assert.Equal(["waf.allowedMethods", "waf.blockedPaths", "waf.blockedQueryNames", "waf.blockedHeaderNames"],
            ConfigCheck.Run(config).Problems.Select(problem => problem.Field));
    }

    [Fact]
    public void A_global_rule_change_affects_only_inheriting_sites_and_removing_an_override_is_visible()
    {
        var local = TestProxy.Site("docs", "http://127.0.0.1:8082") with { Waf = new() { Mode = WafMode.Off } };
        var before = new ProxyConfig { Waf = new() { Mode = WafMode.Block, AllowedMethods = ["GET"] }, Sites = [Site, local] };
        var after = before with { Waf = before.Waf with { AllowedMethods = ["POST"] } };
        var changes = ChangeReview.Describe(before, after).ToArray();
        Assert.Contains(changes, row => row.Name == "Global WAF" && row.Before.Contains("GET") && row.After.Contains("POST"));
        Assert.Contains(changes, row => row.Name == "portal · WAF" && row.Before != row.After);
        Assert.DoesNotContain(changes, row => row.Name == "docs · WAF");

        var inherited = after with { Sites = [Site, local with { Waf = null }] };
        var change = Assert.Single(ChangeReview.Describe(after, inherited));
        Assert.Contains("Off", change.Before);
        Assert.Contains("Inherit global · Block", change.After);
    }

    [Fact]
    public void Importing_or_restoring_an_older_file_requires_review_before_removing_protection()
    {
        using var folder = new TestFolder();
        var old = ConfigJson.Write(new ProxyConfig { Sites = [Site] });
        File.WriteAllBytes(folder.Paths.Config, old);
        using var store = new ConfigStore(folder.Paths, NullLogger<ConfigStore>.Instance);
        var policy = new WafSettings { Mode = WafMode.Block, MaxUrlBytes = 256 };
        var saved = store.Save(store.Current.Config with { Waf = policy }, store.Current.Version);
        Assert.Empty(saved.Problems);
        var version = saved.Current.Version;
        var backup = Assert.Single(store.History());
        var unreviewed = new ChangeReview(false, null, true);
        var import = store.Import(Encoding.UTF8.GetString(old), version, unreviewed);
        var restore = store.Restore(backup.Id, version, unreviewed);
        Assert.NotNull(import.Proposed);
        Assert.NotNull(restore.Proposed);
        Assert.Equal(import.Proposed.Version, restore.Proposed.Version);
        Assert.Same(saved.Current, store.Current);
        var reviewed = unreviewed with { ReviewedVersion = restore.Proposed.Version };
        Assert.True(store.Import("{}", version, reviewed).Outdated);
        Assert.Same(saved.Current, store.Current);
        Assert.NotNull(store.Restore(backup.Id, version, reviewed).Previous);
        Assert.Null(store.Current.Config.Waf);
    }

    [Fact]
    public void Followers_cache_both_policy_scopes_and_keep_them_after_an_invalid_update()
    {
        using var shared = new TestFolder();
        using var folder = new TestFolder();
        File.WriteAllText(folder.Paths.Config, """{"listen":{"httpPort":8060}}""");
        var log = NullLogger<ConfigStore>.Instance;
        using var sync = new ConfigSync("follower", shared.Path, log);
        using var follower = new ConfigStore(folder.Paths, log, sync);
        var config = new ProxyConfig
        {
            Waf = new()
            {
                Mode = WafMode.Block, MaxUrlBytes = 256,
                Protection = new() { Revision = "r1", ThreatNetworks = ["192.0.2.14/24"], TemporaryBlock = new() },
            },
            Sites = [Site with { Waf = new() { BlockedPaths = ["/reports"], Advanced = new() { Threshold = 7 } } }],
        };
        Assert.True(follower.ApplyShared(ConfigJson.Write(config)));
        var current = follower.Current;
        Assert.Equal(8060, current.Config.Listen.HttpPort);
        Assert.Equal(WafMode.Block, current.Config.Waf!.Mode);
        Assert.Equal(["/reports"], current.Config.Sites[0].Waf!.BlockedPaths);
        Assert.Equal(7, current.Config.Sites[0].Waf!.Advanced!.Threshold);
        Assert.Equal(["192.0.2.0/24"], current.Config.Waf.Protection!.ThreatNetworks);
        Assert.Equal(5, current.Config.Waf.Protection.TemporaryBlock!.Strikes);
        Assert.False(follower.ApplyShared("""{"waf":{"protection":{"revision":"r2","threatNetworks":["invalid"]}}}"""u8.ToArray()));
        Assert.Same(current, follower.Current);
        Assert.False(follower.ApplyShared("""{"waf":{"maxBodyBytes":-1}}"""u8.ToArray()));
        Assert.Same(current, follower.Current);
        Assert.Equal(follower.Export(), File.ReadAllBytes(folder.Paths.Config));
    }
}
