using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Tests;

public sealed class ConfigScaleTests(ITestOutputHelper output)
{
    private static SiteConfig Site(string name, string path, params string[] hosts) =>
        new() { Name = name, Hosts = hosts, Path = path, Servers = [new() { Address = "http://127.0.0.1:5000" }] };

    [Fact]
    public void Site_conflicts_keep_the_normalized_json_and_every_problem_in_input_order()
    {
        var input = new ProxyConfig
        {
            Sites =
            [
                Site(" Alpha ", " Sales/ ", " BÜCHER.EXAMPLE. ", "second.example", "xn--bcher-kva.example", "*.Example", "SECOND.example"),
                Site("Beta", "/sALES", "other.example.", "shop.example"),
                Site("ALPHA", "Sales", "other.example", "SECOND.example", "xn--bcher-kva.example", "shop.example"),
                Site("alpha", "Sales/receipts", "*", "second.example"),
                Site("beta", "SALES", "shop.example.", "*.Example", "other.example"),
                Site(" ", "/", "*"),
                Site("", "/", "*"),
            ],
        };
        var expected = new ProxyConfig
        {
            Sites =
            [
                Site("Alpha", "/Sales", "xn--bcher-kva.example", "second.example", "*.example"),
                Site("Beta", "/sALES", "other.example", "shop.example"),
                Site("ALPHA", "/Sales", "other.example", "second.example", "xn--bcher-kva.example", "shop.example"),
                Site("alpha", "/Sales/receipts", "*", "second.example"),
                Site("beta", "/SALES", "shop.example", "*.example", "other.example"),
                Site("", "/", "*"),
                Site("", "/", "*"),
            ],
        };

        var (config, problems) = ConfigCheck.Run(input);
        Assert.Equal(ConfigJson.Write(expected), ConfigJson.Write(config));
        Assert.Equal<ConfigProblem>(
        [
            new("sites[5].name", "Give the site a name of up to 60 characters."),
            new("sites[6].name", "Give the site a name of up to 60 characters."),
            new("sites[2].name", "Another site is already called \"Alpha\"."),
            new("sites[2].hosts", "\"Alpha\" already uses xn--bcher-kva.example with the path /Sales. Change the host name or the path."),
            new("sites[2].hosts", "\"Beta\" already uses other.example with the path /sALES. Change the host name or the path."),
            new("sites[3].name", "Another site is already called \"Alpha\"."),
            new("sites[3].name", "Another site is already called \"ALPHA\"."),
            new("sites[4].hosts", "\"Alpha\" already uses *.example with the path /Sales. Change the host name or the path."),
            new("sites[4].name", "Another site is already called \"Beta\"."),
            new("sites[4].hosts", "\"Beta\" already uses other.example with the path /sALES. Change the host name or the path."),
            new("sites[4].hosts", "\"ALPHA\" already uses other.example with the path /Sales. Change the host name or the path."),
            new("sites[6].hosts", "\"\" already uses * with the path /. Change the host name or the path."),
        ], problems);
    }

    private static ProxyConfig Settings(int count) => new()
    {
        Sites = [.. Enumerable.Range(0, count).Select(i => Site($"site{i:0000}", "/", $"site{i}.example"))],
    };

    [Fact]
    public void Doubling_distinct_sites_keeps_validation_allocations_near_linear()
    {
        static long Measure(ProxyConfig input)
        {
            var start = GC.GetAllocatedBytesForCurrentThread();
            var (config, problems) = ConfigCheck.Run(input);
            var bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            Assert.Empty(problems);
            Assert.Equal(input.Sites.Count, config.Sites.Count);
            return bytes;
        }

        Measure(Settings(10)); // Warm up validation before counting allocations.
        var small = Measure(Settings(500));
        var large = Measure(Settings(1000));
        output.WriteLine($"500 sites allocated {small} bytes and 1,000 allocated {large} bytes on the validating thread.");
        Assert.True(large <= small * 2.5, $"Doubling the site count increased allocations by {(double)large / small:F2} times.");
    }

    [Fact]
    public void Delivery_with_disabled_logging_skips_reading_sites_for_the_summary()
    {
        var sites = new ObservedSites(Settings(10).Sites);
        var config = new ProxyConfig { Sites = sites };
        var before = ConfigSnapshot.Create(config);
        var after = ConfigSnapshot.Create(config with { Log = new() { KeepDays = 12 } });
        var publisher = new ConfigPublisher(NullLogger.Instance);
        ConfigSnapshot? delivered = null;
        publisher.Changed += snapshot => delivered = snapshot;
        publisher.Enqueue(before, after, "on disk");

        var reads = sites.Reads;
        publisher.Deliver();
        Assert.Same(after, delivered);
        Assert.Equal(reads, sites.Reads);
    }

    private sealed class ObservedSites(IReadOnlyList<SiteConfig> sites) : IReadOnlyList<SiteConfig>
    {
        public int Reads { get; private set; }
        public int Count => sites.Count;
        public SiteConfig this[int index]
        {
            get
            {
                Reads++;
                return sites[index];
            }
        }

        public IEnumerator<SiteConfig> GetEnumerator()
        {
            Reads++;
            return sites.GetEnumerator();
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }

    [Fact]
    public void Enabled_summaries_preserve_exact_name_matches_and_both_list_orders()
    {
        var first = Site("First", "/", "one.example");
        var second = Site("Second", "/", "two.example");
        var third = Site("Third", "/", "three.example");
        var before = new ProxyConfig { Sites = [first, second, third] };
        var after = new ProxyConfig { Sites = [third with { TimeoutSeconds = 99 }, second with { Name = "SECOND" }] };
        using var events = new EventBuffer(TimeProvider.System);
        var publisher = new ConfigPublisher(events.CreateLogger("ReverseProxy.Config"));
        publisher.Enqueue(ConfigSnapshot.Create(before), ConfigSnapshot.Create(after), "on disk");
        publisher.Deliver();

        var change = Assert.Single(events.Latest);
        Assert.Equal(AppEvents.ConfigChanged.Id, change.Id);
        Assert.Equal("Settings changed on disk: site \"Third\" changed, site \"SECOND\" added, site \"First\" removed, site \"Second\" removed.", change.Message);
    }
}
