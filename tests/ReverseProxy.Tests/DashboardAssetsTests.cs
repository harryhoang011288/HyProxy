using ReverseProxy.Config;

namespace ReverseProxy.Tests;

public class DashboardAssetsTests
{
    [Fact]
    public void Embedded_dashboard_matches_the_complete_source_inventory()
    {
        static string[] Inventory(Type type) => type.Assembly.GetManifestResourceNames()
            .Where(name => name.StartsWith("ui/", StringComparison.Ordinal))
            .Select(name => name.Replace('\\', '/'))
            .Order(StringComparer.Ordinal)
            .ToArray();

        var expected = Inventory(typeof(DashboardAssetsTests));
        Assert.Contains("ui/index.html", expected);
        Assert.Equal(expected, Inventory(typeof(ProxyConfig)));
    }
}
