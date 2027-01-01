using System.Net;
using ReverseProxy.Access;
using ReverseProxy.Config;

namespace ReverseProxy.Tests;

public class RuleTests
{
    private static readonly IPAddress Client = IPAddress.Parse("10.0.0.5");

    private static RequestPath PathOf(string raw) => RequestPath.From(Uri.UnescapeDataString(raw.Split('?')[0]), raw);

    private static RuleResult Check(string path, params RuleConfig[] rules) =>
        new RuleSet(rules).Check(Client, "Shop", PathOf(path), "http://10.1.1.1");

    [Fact]
    public void Everything_is_allowed_without_rules()
    {
        var result = Check("/anything");
        Assert.True(result.Allowed);
        Assert.Null(result.Rule);
    }

    [Theory]
    [InlineData("/admin")]
    [InlineData("/admin/")]
    [InlineData("/admin/users?id=1")]
    [InlineData("/ADMIN/users")]
    [InlineData("/%61dmin")]
    [InlineData("/%2561dmin")]
    [InlineData("/x/../admin")]
    [InlineData("/x/..%2Fadmin")]
    [InlineData("/x/%2e%2e/admin")]
    [InlineData("/x%5C..%5Cadmin")]
    [InlineData("/%5Cadmin")]
    [InlineData("//admin")]
    [InlineData("/./admin")]
    [InlineData("/admin;v=1/users")]
    [InlineData("/;x/admin")]
    [InlineData("/admin./")]
    [InlineData("/admin%20/users")]
    public void A_blocked_folder_can_not_be_reached_by_writing_it_differently(string path)
    {
        var result = Check(path, new RuleConfig { Name = "No admin", Paths = ["/admin"] });
        Assert.False(result.Allowed);
        Assert.Equal("No admin", result.Rule);
    }

    [Theory]
    [InlineData("/administrator")]
    [InlineData("/")]
    [InlineData("/x/admin")]
    [InlineData("/search?q=/admin")]
    public void Other_paths_stay_open(string path) =>
        Assert.True(Check(path, new RuleConfig { Name = "No admin", Paths = ["/admin"] }).Allowed);

    [Theory]
    [InlineData("*.bak", "/files/site.BAK", false)]
    [InlineData("*.bak", "/files/site.bak.txt", true)]
    [InlineData("/files/*.exe", "/files/sub/setup.exe", false)]
    [InlineData("/files/*.exe", "/other/setup.exe", true)]
    [InlineData("/*/private", "/hr/private", false)]
    [InlineData("/", "/anything", false)]
    public void Wildcards_in_paths(string pattern, string path, bool allowed) =>
        Assert.Equal(allowed, Check(path, new RuleConfig { Name = "Rule", Paths = [pattern] }).Allowed);

    [Fact]
    public void An_allow_rule_does_not_cover_a_path_that_only_looks_right()
    {
        RuleConfig[] rules =
        [
            new() { Name = "Public files", Action = RuleAction.Allow, Paths = ["/public"] },
            new() { Name = "Nothing else" },
        ];
        Assert.True(Check("/public/a", rules).Allowed);
        Assert.False(Check("/public/..%2Fprivate", rules).Allowed);
        Assert.False(Check("/public;/../private", rules).Allowed);
    }

    [Fact]
    public void The_first_matching_rule_decides()
    {
        RuleConfig[] rules =
        [
            new() { Name = "IT may", Action = RuleAction.Allow, Clients = ["10.0.0.0/28"], Paths = ["/admin"] },
            new() { Name = "Others may not", Paths = ["/admin"] },
        ];
        Assert.Equal(new RuleResult(true, "IT may"), Check("/admin", rules));
        Assert.Equal(new RuleResult(false, "Others may not"), Check("/admin", [.. rules.Reverse()]));
        Assert.Equal(new RuleResult(false, "Others may not"),
            new RuleSet(rules).Check(IPAddress.Parse("10.0.0.16"), "Shop", PathOf("/admin"), ""));
    }

    [Fact]
    public void All_conditions_of_a_rule_must_match()
    {
        var rule = new RuleConfig { Name = "Rule", Clients = ["10.0.0.5"], Sites = ["shop"], Paths = ["/a", "/b"], Servers = ["http://10.1.1.1"] };
        var set = new RuleSet([rule]);
        Assert.True(set.DependsOnServer);
        Assert.False(set.Check(Client, "Shop", PathOf("/b"), "http://10.1.1.1").Allowed);
        Assert.True(set.Check(IPAddress.Parse("10.0.0.6"), "Shop", PathOf("/b"), "http://10.1.1.1").Allowed);
        Assert.True(set.Check(Client, "Other", PathOf("/b"), "http://10.1.1.1").Allowed);
        Assert.True(set.Check(Client, "Shop", PathOf("/c"), "http://10.1.1.1").Allowed);
        Assert.True(set.Check(Client, "Shop", PathOf("/b"), "http://10.1.1.2").Allowed);
    }

    [Fact]
    public void A_rule_that_is_switched_off_does_nothing() =>
        Assert.True(Check("/admin", new RuleConfig { Name = "Off", Enabled = false }).Allowed);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Unrelated_or_disabled_server_rules_need_no_destination_lookups(bool enabled)
    {
        string[] servers = ["http://shared", "http://shop"];
        var set = new RuleSet([
            new() { Name = "Maintenance", Enabled = enabled, Sites = enabled ? ["Support"] : [], Servers = ["http://shared"] },
            new() { Name = "Open shop", Sites = ["SHOP"], Action = RuleAction.Allow },
            new() { Name = "Close others" },
        ]);

        Assert.Equal(enabled, set.DependsOnServer);
        var (result, allowed) = set.CheckServers(Client, "Shop", PathOf("/"), servers,
            static _ => throw new InvalidOperationException("The site decision is independent of the server."));
        Assert.Equal(new RuleResult(true, "Open shop"), result);
        Assert.Same(servers, allowed);

        var shared = set.CheckServers(Client, "SUPPORT", PathOf("/"), servers, static address => address);
        Assert.Equal(new RuleResult(false, enabled ? "Maintenance" : "Close others"), shared.Result);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    public void Filtering_preserves_destination_order_and_the_first_allowed_decision(int blocked)
    {
        string[] servers = ["http://a", "http://b", "http://c", "http://d"];
        var set = new RuleSet([
            new() { Name = "Offline", Servers = [blocked < 0 ? "http://other" : servers[blocked]] },
            new() { Name = "Shop exception", Sites = ["shop"], Servers = ["http://B"], Action = RuleAction.Allow },
            new() { Name = "Open", Action = RuleAction.Allow },
            new() { Name = "Late block", Sites = ["Shop"] },
        ]);

        var (result, allowed) = set.CheckServers(Client, "SHOP", PathOf("/"), servers, static address => address);
        Assert.Equal(new RuleResult(true, blocked == 0 ? "Shop exception" : "Open"), result);
        Assert.Equal(servers.Where((_, index) => index != blocked), allowed);
        if (blocked < 0) Assert.Same(servers, allowed);
    }

    [Fact]
    public void Server_rules_check_both_path_readings_and_report_the_first_denial_when_none_are_allowed()
    {
        var set = new RuleSet([
            new() { Name = "Public", Sites = ["Support", "shop"], Servers = ["http://shared"], Paths = ["/public"], Action = RuleAction.Allow },
            new() { Name = "Private", Servers = ["http://shared"], Paths = ["/admin"] },
            new() { Name = "Other shop servers", Sites = ["Shop"] },
        ]);
        string[] servers = ["http://SHARED", "http://shop"];
        var path = new RequestPath("/public", "/admin");
        var (result, allowed) = set.CheckServers(Client, "Shop", path, servers, static address => address);
        Assert.Equal(new RuleResult(false, "Private"), result);
        Assert.Empty(allowed);

        var empty = set.CheckServers(Client, "Shop", path, Array.Empty<string>(), static address => address);
        Assert.Equal(new RuleResult(false, "Other shop servers"), empty.Result);
        Assert.Empty(empty.Allowed);
    }
}
