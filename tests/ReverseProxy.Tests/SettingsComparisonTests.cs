using System.Text.Json;
using ReverseProxy.Config;

namespace ReverseProxy.Tests;

public class SettingsComparisonTests
{
    [Fact]
    public void Access_reviews_distinguish_rule_fields_and_order_while_ignoring_new_list_instances()
    {
        var rule = new RuleConfig
        {
            Name = "Office \"A\" · Block",
            Clients = ["127.0.0.1", "::1"],
            Sites = ["East", "West"],
            Paths = ["/one", "/two"],
            Servers = ["http://app1", "http://app2"],
        };
        var before = new ProxyConfig { Rules = [rule] };
        Assert.True(ConfigJson.TryRead(ConfigJson.Write(before), out var copy, out _));
        Assert.Empty(ChangeReview.Describe(before, copy));

        foreach (var changed in new[]
        {
            rule with { Name = "Office" },
            rule with { Enabled = false },
            rule with { Action = RuleAction.Allow },
            rule with { Clients = ["::1", "127.0.0.1"] },
            rule with { Sites = ["East, West"] },
            rule with { Paths = ["/two", "/one"] },
            rule with { Servers = ["http://app2", "http://app1"] },
        })
        {
            var row = Assert.Single(ChangeReview.Describe(before, new() { Rules = [changed] }));
            Assert.NotEqual(row.Before, row.After);
            Assert.Contains("Sites \"East\", \"West\"", row.Before);
        }
    }

    [Fact]
    public void Header_changes_show_the_name_and_operation_without_disclosing_either_value()
    {
        var site = TestProxy.Site("payroll", "http://127.0.0.1:8081") with
        {
            RequestHeaders = new Dictionary<string, string> { ["X-Office"] = "private-old", ["X-Same"] = "private-same" },
            ResponseHeaders = new Dictionary<string, string> { ["X-Legacy"] = "private-removed" },
        };
        var changed = site with
        {
            RequestHeaders = new Dictionary<string, string> { ["X-Office"] = "private-new", ["X-Same"] = "private-same" },
            ResponseHeaders = new Dictionary<string, string> { ["X-Region"] = "private-added" },
        };
        var before = new ProxyConfig { Sites = [site] };
        var after = before with { Sites = [changed] };
        var changes = SettingsComparison.Describe(before, after);
        Assert.Contains(new AccessChange("payroll · Request header X-Office", "Set · hidden", "Changed · hidden"), changes);
        Assert.Contains(new AccessChange("payroll · Response header X-Legacy", "Set · hidden", "Removed"), changes);
        Assert.Contains(new AccessChange("payroll · Response header X-Region", "Absent", "Added · hidden"), changes);
        Assert.DoesNotContain(changes, change => change.Name.Contains("X-Same"));
        Assert.DoesNotContain("private-", JsonSerializer.Serialize(changes));
        Assert.Empty(ChangeReview.Describe(before, after));
    }

    [Fact]
    public void A_probe_query_only_change_is_visible_without_its_values()
    {
        var site = TestProxy.Site("payroll", "http://127.0.0.1:8081");
        ProxyConfig WithQuery(string query) => new()
        {
            Sites = [site with { HealthCheck = new() { Path = "/health?token=" + query } }],
        };

        var entry = Assert.Single(SettingsComparison.Describe(WithQuery("secret0"), WithQuery("secret1")));
        Assert.Equal("/health (current query hidden)", entry.Before);
        Assert.Equal("/health (proposed query hidden)", entry.After);
    }

    [Fact]
    public void Other_settings_include_listener_logging_and_site_options_separately_from_access()
    {
        var site = TestProxy.Site("payroll", "http://127.0.0.1:8081");
        var before = new ProxyConfig { Sites = [site] };
        var changed = site with
        {
            StickySessions = true,
            RequestsPerMinute = 60,
            HealthCheck = site.HealthCheck with { Path = "/ready", RequireSuccess = true },
            Servers = [.. site.Servers, new() { Address = "http://127.0.0.1:8082", Enabled = false }],
        };
        var after = before with
        {
            Listen = before.Listen with { HttpsPort = null, AdminPort = 9901 },
            Log = before.Log with { Enabled = false, KeepDays = 14 },
            Sites = [changed],
        };
        var changes = SettingsComparison.Describe(before, after);
        Assert.Contains(new AccessChange("HTTPS port", "443", "Off"), changes);
        Assert.Contains(new AccessChange("Admin port", "9900", "9901"), changes);
        Assert.Contains(new AccessChange("Traffic logging", "On", "Off"), changes);
        Assert.Contains(new AccessChange("Days to keep logs", "30", "14"), changes);
        Assert.Contains(new AccessChange("payroll · Sticky sessions", "Off", "On"), changes);
        Assert.Contains(new AccessChange("payroll · Requests per minute", "0", "60"), changes);
        Assert.Contains(new AccessChange("payroll · Probe path", "/", "/ready"), changes);
        Assert.Contains(new AccessChange("payroll · Require successful probe", "Off", "On"), changes);
        Assert.Contains(changes, change => change.Name == "payroll · Servers in order" && change.After.EndsWith(":8082 (off)"));
        Assert.Empty(ChangeReview.Describe(before, after));
        Assert.Empty(SettingsComparison.Describe(after, after));
        Assert.Empty(SettingsComparison.Describe(after, after with
        {
            AllowedClients = ["127.0.0.1"],
            RequireTrustedCountry = true,
            TrustedCountries = ["US"],
            Sites = [changed with { Hosts = ["hr.example.com"] }],
        }));
    }
}
