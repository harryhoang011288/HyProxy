using Microsoft.Extensions.Logging;
using ReverseProxy.Admin;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Tests;

public sealed class RuleChangeTests
{
    private static ProxyConfig Settings(string paths) => new()
    {
        Rules = [.. paths.Split(' ').Select(path => new RuleConfig { Name = "X", Paths = [path] })],
    };

    [Theory]
    [InlineData("/a /b", "/a", "rule \"X\" removed", 2)]
    [InlineData("/a /b", "/b", "rule \"X\" removed", 1, 2)]
    [InlineData("/a /a", "/a", "rule \"X\" removed", 2)]
    [InlineData("/a", "/a /a", "rule \"X\" added", 2)]
    [InlineData("/a", "/b /a", "rule \"X\" added", 1, 2)]
    [InlineData("/a /b", "/c /b", "rule \"X\" changed", 1)]
    [InlineData("/a /b", "/a /a", "rule \"X\" changed", 2)]
    [InlineData("/a /b", "/b /a", "order only", 1, 2)]
    public void Repeated_names_preserve_each_occurrence_and_the_positions_reviewed(
        string original, string edited, string summary, params int[] positions)
    {
        using var folder = new TestFolder();
        File.WriteAllBytes(folder.Paths.Config, ConfigJson.Write(Settings(original)));
        using var events = new EventBuffer(TimeProvider.System);
        using var factory = new LoggerFactory([events]);
        var log = factory.CreateLogger<ConfigStore>();
        using var sync = new ConfigSync(null, null, log);
        using var store = new ConfigStore(folder.Paths, log, sync);
        Assert.Null(store.FileError);
        var before = store.Current;
        var delivered = new List<ConfigSnapshot>();
        store.Changed += delivered.Add;

        var saved = store.Save(Settings(edited), before.Version);
        Assert.Empty(saved.Problems);
        Assert.Same(before, saved.Previous);
        var after = saved.Current;
        Assert.NotEqual(before.Version, after.Version);
        var preview = ChangeReview.Describe(before.Config, after.Config);
        Assert.Equal(positions.Select(i => $"Access rule {i}"), preview.Select(item => item.Name));
        Assert.Equal($"Saved settings · Version {before.Version} → {after.Version} · Access rules ({positions.Length})",
            SettingsAudit.Describe("Saved settings", before, after, 0, 0));

        // Reading the same values into fresh lists must not produce another event or notification.
        var repeated = store.Save(Settings(edited), after.Version);
        Assert.Empty(repeated.Problems);
        Assert.False(repeated.Outdated);
        Assert.Null(repeated.Previous);
        Assert.Same(after, repeated.Current);
        Assert.Same(after, Assert.Single(delivered));
        var change = Assert.Single(events.Latest, item => item.Id == AppEvents.ConfigChanged.Id);
        Assert.Equal($"Settings changed in the admin page: {summary}.", change.Message);
    }

    [Theory]
    [InlineData("/a /b /c", "/b /a /d", "changed, rule order")]
    [InlineData("/a /b", "/b /a /c", "added, rule order")]
    [InlineData("/c /a /b", "/b /a", "removed, rule order")]
    [InlineData("/a /b /a /c", "/a /a /b /d", "changed, rule order")]
    [InlineData("/a /b", "/b /a /b", "added")]
    [InlineData("/b /a /b", "/a /b", "removed")]
    [InlineData("/a /b /c /a", "/b /a /b /c", "changed")]
    [InlineData("/b /a /b /c", "/a /b /c /a", "changed")]
    [InlineData("/a /a /b", "/b /b /a", "changed, rule order")]
    public void Order_depends_on_the_relative_order_of_retained_occurrences(string original, string edited, string summary)
    {
        Assert.Equal($"Settings changed on disk: rule \"X\" {summary}.", Describe(Settings(original), Settings(edited)));
    }

    private static string Describe(ProxyConfig before, ProxyConfig after)
    {
        using var events = new EventBuffer(TimeProvider.System);
        var publisher = new ConfigPublisher(events.CreateLogger("ReverseProxy.Config"));
        publisher.Enqueue(ConfigSnapshot.Create(before), ConfigSnapshot.Create(after), "on disk");
        publisher.Deliver();
        return Assert.Single(events.Latest).Message;
    }

    [Fact]
    public void Editing_another_rule_does_not_hide_a_reversed_first_match_decision()
    {
        var block = new RuleConfig { Name = "Block" };
        var allow = new RuleConfig { Name = "Allow", Action = RuleAction.Allow };
        var third = new RuleConfig { Name = "Third", Paths = ["/original"] };
        var before = new ProxyConfig { Rules = [block, allow, third] };
        var after = new ProxyConfig { Rules = [allow, block, third with { Paths = ["/edited"] }] };

        Assert.Equal("Settings changed on disk: rule \"Third\" changed, rule order.", Describe(before, after));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(5000)]
    public void Unrelated_edits_and_a_large_surplus_of_identical_rules_preserve_order_in_both_directions(int split)
    {
        var a = new RuleConfig { Name = "A" };
        var tail = new RuleConfig { Name = "T" };
        RuleConfig[] before = [new() { Name = "X" }, .. Enumerable.Repeat(a, 5000), tail];
        RuleConfig[] after = [new() { Name = "Y" }, .. Enumerable.Repeat(a, split),
            new() { Name = "Z" }, .. Enumerable.Repeat(a, 10000 - split), tail];

        var additions = RuleChanges.ByName(before, after, out var forward);
        var removals = RuleChanges.ByName(after, before, out var reverse);
        Assert.False(forward);
        Assert.False(reverse);
        Assert.Equal(5000, additions.Single(change => change.Name == "A").Added);
        Assert.Equal(5000, removals.Single(change => change.Name == "A").Removed);
    }

    [Fact]
    public void A_large_repeated_group_still_reports_a_swap_with_a_single_edit()
    {
        var a = new RuleConfig { Name = "A" };
        var b = new RuleConfig { Name = "B", Action = RuleAction.Allow };
        var old = new RuleConfig { Name = "C", Paths = ["/original"] };
        var repeated = Enumerable.Repeat(a, 4096);
        var before = new ProxyConfig { Rules = [b, .. repeated, old] };
        var after = new ProxyConfig { Rules = [.. repeated, b, old with { Paths = ["/edited"] }] };

        Assert.Equal("Settings changed on disk: rule \"C\" changed, rule order.", Describe(before, after));
    }

    [Fact]
    public void Changing_logging_does_not_hide_a_change_to_first_match_order()
    {
        var block = new RuleConfig { Name = "X" };
        var allow = block with { Action = RuleAction.Allow };
        var original = new ProxyConfig { Rules = [block, allow] };
        var before = ConfigSnapshot.Create(original);
        var after = ConfigSnapshot.Create(original with { Rules = [allow, block], Log = new() { KeepDays = 14 } });
        using var events = new EventBuffer(TimeProvider.System);
        var publisher = new ConfigPublisher(events.CreateLogger("ReverseProxy.Config"));
        publisher.Enqueue(before, after, "on disk");
        publisher.Deliver();

        Assert.Equal("Settings changed on disk: logging, rule order.", Assert.Single(events.Latest).Message);
    }

    [Fact]
    public void An_unrelated_edit_does_not_announce_changes_to_same_named_rules()
    {
        var before = ConfigSnapshot.Create(Settings("/a /b"));
        var after = ConfigSnapshot.Create(Settings("/a /b") with { Log = new() { KeepDays = 14 } });
        using var events = new EventBuffer(TimeProvider.System);
        var publisher = new ConfigPublisher(events.CreateLogger("ReverseProxy.Config"));
        publisher.Enqueue(before, after, "on disk");
        publisher.Deliver();

        Assert.Equal("Settings changed on disk: logging.", Assert.Single(events.Latest).Message);
        Assert.Empty(ChangeReview.Describe(before.Config, after.Config));
        Assert.DoesNotContain("Access rules", SettingsAudit.Describe("Saved settings", before, after, 0, 0));
    }
}
