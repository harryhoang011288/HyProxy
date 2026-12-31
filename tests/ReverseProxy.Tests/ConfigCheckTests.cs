using System.Text;
using System.Text.Json;
using ReverseProxy.Access;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Tests;

public class ConfigCheckTests
{
    private static readonly SiteConfig Good = new() { Name = "Intranet", Hosts = ["intranet.example.com"], Servers = [new() { Address = "http://10.0.0.11:8080" }] };

    private static string[] FieldsWithProblems(ProxyConfig config) => [.. ConfigCheck.Run(config).Problems.Select(problem => problem.Field)];

    private static SiteConfig Tidy(SiteConfig site)
    {
        var (config, problems) = ConfigCheck.Run(new ProxyConfig { Sites = [site] });
        Assert.Empty(problems);
        return config.Sites[0];
    }

    [Fact]
    public void A_new_config_is_valid_and_lets_in_nobody_but_the_server_itself()
    {
        var (config, problems) = ConfigCheck.Run(new ProxyConfig());
        Assert.Empty(problems);
        Assert.Equal(["127.0.0.1", "::1"], config.AllowedClients);
        Assert.False(config.RequireTrustedCountry);
        Assert.Empty(config.TrustedCountries);
    }

    [Fact]
    public void Invalid_country_codes_are_reported_at_their_original_positions()
    {
        var config = new ProxyConfig { TrustedCountries = ["US", "us", "QZ", "GB", "Uſ", "", null!, "USA", "A1"] };
        Assert.Equal(["trustedCountries[2]", "trustedCountries[4]", "trustedCountries[5]", "trustedCountries[6]",
            "trustedCountries[7]", "trustedCountries[8]"], FieldsWithProblems(config));
    }

    [Fact]
    public void Enabling_the_country_filter_requires_a_selection()
    {
        var config = new ProxyConfig { RequireTrustedCountry = true };
        Assert.Equal(["trustedCountries"], FieldsWithProblems(config));
        Assert.Empty(FieldsWithProblems(config with { TrustedCountries = ["GB"] }));
    }

    [Fact]
    public void Site_country_filters_require_their_own_selection_and_report_the_right_site()
    {
        var shop = Good with { Name = "Shop", Hosts = ["shop.example.com"], RequireTrustedCountry = true };
        var config = new ProxyConfig { RequireTrustedCountry = true, TrustedCountries = ["GB"], Sites = [Good, shop] };
        Assert.Equal(["sites[1].trustedCountries"], FieldsWithProblems(config));

        var invalid = shop with { RequireTrustedCountry = false, TrustedCountries = ["GB", "QZ", null!] };
        Assert.Equal(["sites[1].trustedCountries[1]", "sites[1].trustedCountries[2]"],
            FieldsWithProblems(config with { Sites = [Good, invalid] }));
        Assert.Equal(["US", "FR"], Tidy(shop with { TrustedCountries = [" us ", "US", "fr"] }).TrustedCountries);
    }

    [Theory]
    [InlineData("10.0.0.11:8080", "http://10.0.0.11:8080")]
    [InlineData(" HTTPS://App01.Example.com/ ", "https://app01.example.com")]
    [InlineData("http://app01/base/", "http://app01/base")]
    [InlineData("http://app01:80", "http://app01")]
    [InlineData("http://[2001:db8::1]:8080", "http://[2001:db8::1]:8080")]
    public void Server_addresses_are_tidied(string typed, string tidy) =>
        Assert.Equal(tidy, Tidy(Good with { Servers = [new() { Address = typed }] }).Servers[0].Address);

    [Theory]
    [InlineData("")]
    [InlineData("ftp://app01")]
    [InlineData("http://")]
    [InlineData("http://app01?x=1")]
    [InlineData("http://user:secret@app01")]
    [InlineData("app 01")]
    public void Bad_server_addresses_are_reported(string address) =>
        Assert.Equal(["sites[0].servers[0].address"], FieldsWithProblems(new ProxyConfig { Sites = [Good with { Servers = [new() { Address = address }] }] }));

    [Theory]
    [InlineData("http://localhost:9900")] // the admin page
    [InlineData("http://127.0.0.1:9900")]
    [InlineData("http://[::1]:9900")]
    [InlineData("http://0.0.0.0:9900")]
    [InlineData("http://localhost")] // the proxy itself
    [InlineData("https://127.0.0.1")]
    public void The_proxy_can_not_publish_itself(string address) =>
        Assert.Equal(["sites[0].servers[0].address"], FieldsWithProblems(new ProxyConfig { Sites = [Good with { Servers = [new() { Address = address }] }] }));

    [Fact]
    public void Another_site_on_this_server_is_fine() => Tidy(Good with { Servers = [new() { Address = "http://localhost:8080" }] });

    [Theory]
    [InlineData("Intranet.Example.COM.", "intranet.example.com")]
    [InlineData("*.example.com", "*.example.com")]
    [InlineData("*", "*")]
    [InlineData("bücher.example.com", "xn--bcher-kva.example.com")]
    [InlineData("server_01", "server_01")]
    public void Host_names_are_tidied(string typed, string tidy) => Assert.Equal([tidy], Tidy(Good with { Hosts = [typed] }).Hosts);

    [Theory]
    [InlineData("")]
    [InlineData("http://intranet.example.com/")]
    [InlineData("intranet.example.com:8080")]
    [InlineData("intranet.*.com")]
    [InlineData("*example.com")]
    [InlineData("a..b")]
    [InlineData("a b")]
    public void Bad_host_names_are_reported(string host) =>
        Assert.Equal(["sites[0].hosts[0]"], FieldsWithProblems(new ProxyConfig { Sites = [Good with { Hosts = [host] }] }));

    [Fact]
    public void A_web_address_as_host_name_gets_a_useful_hint() =>
        Assert.EndsWith("intranet.example.com", ConfigCheck.Run(new ProxyConfig { Sites = [Good with { Hosts = ["https://intranet.example.com:8443/x"] }] }).Problems.Single().Message);

    [Theory]
    [InlineData("", "/")]
    [InlineData("app/", "/app")]
    [InlineData("/app/v1/", "/app/v1")]
    [InlineData("/.well-known/v1.2", "/.well-known/v1.2")]
    public void Site_paths_are_tidied(string typed, string tidy) => Assert.Equal(tidy, Tidy(Good with { Path = typed }).Path);

    [Theory]
    [InlineData("/a//b")]
    [InlineData("/a/../b")]
    [InlineData("/team;blue")]
    [InlineData("/team.")]
    [InlineData("/team./members")]
    [InlineData("/a b")]
    [InlineData("/a*")]
    [InlineData("/{x}")]
    [InlineData("/a?b")]
    [InlineData("/a%20b")]
    public void Bad_site_paths_are_reported(string path) =>
        Assert.Equal(["sites[0].path"], FieldsWithProblems(new ProxyConfig { Sites = [Good with { Path = path }] }));

    [Fact]
    public void Each_problem_names_its_field()
    {
        var config = new ProxyConfig
        {
            Listen = new() { Address = "10.0.0", HttpPort = 9900, HttpsPort = 70000 },
            AllowedClients = ["10.0.0.0/8", "nonsense"],
            Sites =
            [
                Good,
                Good with { Path = "/" },
                new() { TimeoutSeconds = 0, HealthCheck = new() { IntervalSeconds = 1, Path = "/a b" } },
                Good with { Name = "Twice", Hosts = ["twice.example.com"], Servers = [new() { Address = "app" }, new() { Address = "http://APP/" }] },
            ],
            Rules = [new() { Sites = ["Gone"], Paths = ["admin"], Clients = ["x"], Servers = ["http://gone"] }],
            Log = new() { KeepDays = 0, MaxTotalMegabytes = 1 },
        };
        Assert.Equal(
        [
            "listen.address", "listen.httpsPort", "listen.httpPort",
            "sites[2].name", "sites[2].hosts", "sites[2].servers", "sites[2].timeoutSeconds", "sites[2].healthCheck.path", "sites[2].healthCheck.intervalSeconds",
            "sites[3].servers[1].address",
            "sites[1].name", "sites[1].hosts",
            "allowedClients[1]",
            "rules[0].name", "rules[0].sites[0]", "rules[0].servers[0]", "rules[0].paths[0]", "rules[0].clients[0]",
            "log.keepDays", "log.maxTotalMegabytes",
        ], FieldsWithProblems(config));
    }

    [Fact]
    public void Ports_must_differ_and_one_must_be_on()
    {
        Assert.Equal(["listen.httpPort"], FieldsWithProblems(new() { Listen = new() { HttpPort = null, HttpsPort = 0 } }));
        Assert.Equal(["listen.httpsPort"], FieldsWithProblems(new() { Listen = new() { HttpPort = 8080, HttpsPort = 8080 } }));
        Assert.Equal(["listen.httpsPort"], FieldsWithProblems(new() { Listen = new() { HttpsPort = 9900 } }));
        Assert.Empty(FieldsWithProblems(new() { Listen = new() { HttpPort = null } }));
    }

    [Fact]
    public void Redirecting_to_https_needs_https() =>
        Assert.Equal(["sites[0].redirectToHttps"], FieldsWithProblems(new() { Listen = new() { HttpsPort = null }, Sites = [Good with { RedirectToHttps = true }] }));

    [Fact]
    public void Rules_find_their_servers_however_they_are_written()
    {
        var (config, problems) = ConfigCheck.Run(new() { Sites = [Good], Rules = [new() { Name = "Rule", Servers = ["10.0.0.11:8080/"] }] });
        Assert.Empty(problems);
        Assert.Equal(["http://10.0.0.11:8080"], config.Rules[0].Servers);
    }

    [Fact]
    public void Checking_twice_changes_nothing()
    {
        var (once, problems) = ConfigCheck.Run(new()
        {
            AllowedClients = ["10.1.2.3/8", "10.0.0.0/8", "10.0.0.1 - 10.0.0.9"],
            TrustedCountries = ["gb", " GB ", "fr"],
            Sites = [Good with { Hosts = ["*.Example.com", "Bücher.example.com"], Path = "app/", Servers = [new() { Address = "APP01/" }], HealthCheck = new() { Path = "health?full=1" } }],
            Rules = [new() { Name = " Rule ", Clients = ["::0/0"], Servers = ["app01"], Paths = ["*.bak"] }],
        });
        Assert.Empty(problems);
        Assert.Equal(["10.0.0.0/8", "10.0.0.1-10.0.0.9"], once.AllowedClients);
        Assert.Equal(["GB", "FR"], once.TrustedCountries);
        Assert.Equal(Encoding.UTF8.GetString(ConfigJson.Write(once)), Encoding.UTF8.GetString(ConfigJson.Write(ConfigCheck.Run(once).Config)));
    }

    [Theory]
    [InlineData("""{"allowedClient": []}""", "\"allowedClient\" is not a known setting")]
    [InlineData("""{"sites": [], "sites": []}""", "sites")]
    [InlineData("""{"listen": {"httpPort": 80, "httpPort": 8080}}""", "httpPort")]
    [InlineData("""{"sites": [{"requestHeaders": {"X-Test": "a", "X-Test": "b"}}]}""", "X-Test")]
    [InlineData("""{"sites": [{"name": "A", "loadBalancing": "random"}]}""", "sites[0].loadBalancing")]
    [InlineData("""{"sites":[{"loadBalancing":"roundRobin,leastBusy"}]}""", "sites[0].loadBalancing")]
    [InlineData("""{"sites":[{"loadBalancing":"firstAvailable,firstAvailable"}]}""", "sites[0].loadBalancing")]
    [InlineData("""{"sites":[{"loadBalancing":2}]}""", "sites[0].loadBalancing")]
    [InlineData("""{"sites":[{"loadBalancing":"1"}]}""", "sites[0].loadBalancing")]
    [InlineData("""{"rules": [{"action": 1}]}""", "rules[0].action")]
    [InlineData("""{"rules":[{"action":"0"}]}""", "rules[0].action")]
    [InlineData("""{"rules":[{"action":"allow,"}]}""", "rules[0].action")]
    [InlineData("""{"rules":[{"action":"block\u002c allow"}]}""", "rules[0].action")]
    [InlineData("""{"countryMode":"blockSelected","rules":[{"action":"block,block"}]}""", "rules[0].action")]
    [InlineData("""{"allowedClients": null}""", "allowedClients")]
    [InlineData("""{"blockedCountries": null}""", "blockedCountries")]
    [InlineData("""{"trustedCountries": null}""", "trustedCountries")]
    [InlineData("""{"countryGroups": null}""", "countryGroups")]
    [InlineData("""{"countryGroups": [{"countries": null}]}""", "countryGroups[0].countries")]
    [InlineData("""{"trustedCountryGroups": null}""", "trustedCountryGroups")]
    [InlineData("""{"sites": [{"trustedCountryGroups": null}]}""", "sites[0].trustedCountryGroups")]
    [InlineData("""{"blockedCountries":["US"],"countryGroups":[{"name":"Office","countries":["US"]}],"trustedCountryGroups":["Office"]}""", "trustedCountryGroups")]
    [InlineData("""{"requireTrustedCountry": 1}""", "requireTrustedCountry")]
    [InlineData("""{"sites": [{"trustedCountries": null}]}""", "sites[0].trustedCountries")]
    [InlineData("""{"sites": [{"requireTrustedCountry": 1}]}""", "sites[0].requireTrustedCountry")]
    [InlineData("""{"countryMode": "trustedOnly", "requireTrustedCountry": false}""", "countryMode")]
    [InlineData("""{"blockedCountries": ["QZ"]}""", "blockedCountries")]
    [InlineData("""{"trustedCountries": ["GB"], "trustedCountries": []}""", "trustedCountries")]
    [InlineData("""{"countryMode": "trustedOnly", "trustedCountries": ["GB"], "trustedCountries": []}""", "repeated")]
    [InlineData("""{"countryMode": "unknown"}""", "countryMode")]
    [InlineData("""{"countryMode": 1}""", "countryMode")]
    [InlineData("""{"countryMode": null}""", "countryMode")]
    [InlineData("""{"countryMode": "trustedOnly", "trustedCountry": ["GB"]}""", "trustedCountry")]
    [InlineData("{\n\"listen\": {\n\"httpPort\": \"80\"}}", "Line 3")]
    [InlineData("{ \"listen\": ", "Line 1")]
    [InlineData("", "Line 1")]
    [InlineData("null", "empty")]
    public void Mistakes_in_the_file_are_explained(string json, string expected)
    {
        Assert.False(ConfigJson.TryRead(Encoding.UTF8.GetBytes(json), out _, out var error));
        Assert.Contains(expected, error);
    }

    [Theory]
    [InlineData("""{"countryMode":"\ud800"}""")]
    [InlineData("""{"countryMode":"trustedOnly","\ud800":"invalid key"}""")]
    [InlineData("""{"countryMode":"trustedOnly","trustedCountries":["\udc00"]}""")]
    [InlineData("""{"blockedCountries":["\ud800"]}""")]
    [InlineData("""{"blockedCountries":["US"],"sites":[{"name":"\ud800"}]}""")]
    public void Malformed_preview_text_is_a_validation_error(string json)
    {
        Assert.False(ConfigJson.TryRead(Encoding.UTF8.GetBytes(json), out _, out var error));
        Assert.NotEmpty(error);
    }

    [Fact]
    public void Blocking_every_country_in_the_preview_requires_an_explicit_migration()
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(new { countryMode = "BlockSelected", blockedCountries = CountryDatabase.Codes });
        Assert.False(ConfigJson.TryRead(json, out _, out var error));
        Assert.Contains("blockedCountries excludes every supported country", error);
        Assert.Contains("allowedClients", error);
    }

    [Fact]
    public void Comments_trailing_commas_and_the_mark_of_notepad_are_fine()
    {
        var json = "\uFEFF{ // who may connect\n \"allowedClients\": [\"10.0.0.0/8\",], }";
        Assert.True(ConfigJson.TryRead(Encoding.UTF8.GetBytes(json), out var config, out var error), error);
        Assert.Equal(["10.0.0.0/8"], config.AllowedClients);
    }

    [Fact]
    public void Typed_settings_reject_undefined_choices_before_snapshot_creation()
    {
        var invalid = new ProxyConfig
        {
            Sites = [Good with { LoadBalancing = (LoadBalancing)3 }],
            Rules = [new() { Name = "Office", Action = (RuleAction)(-1) }],
        };
        Assert.Equal(["sites[0].loadBalancing", "rules[0].action"], FieldsWithProblems(invalid));
    }

    [Fact]
    public void Single_choices_accept_existing_spelling_and_export_canonical_names()
    {
        Assert.True(ConfigJson.TryRead("""
            {"sites":[{},{"loadBalancing":" leAstBusy "},{"loadBalancing":"FIRSTAVAILABLE"}],
             "rules":[{},{"action":" ALLOW "}]}
            """u8, out var config, out var error), error);
        Assert.Equal([LoadBalancing.RoundRobin, LoadBalancing.LeastBusy, LoadBalancing.FirstAvailable],
            config.Sites.Select(site => site.LoadBalancing));
        Assert.Equal([RuleAction.Block, RuleAction.Allow], config.Rules.Select(rule => rule.Action));
        var json = Encoding.UTF8.GetString(ConfigJson.Write(config));
        Assert.Contains("\"loadBalancing\": \"leastBusy\"", json);
        Assert.Contains("\"action\": \"allow\"", json);
    }

    [Fact]
    public void Writing_and_reading_gives_the_same_config()
    {
        var config = new ProxyConfig
        {
            RequireTrustedCountry = true,
            TrustedCountries = ["US", "FR"],
            Sites = [Good with { Name = "Bücher <&> \"Büro\"", LoadBalancing = LoadBalancing.FirstAvailable, StickySessions = true }],
            Rules = [new() { Name = "Rule", Action = RuleAction.Allow }],
        };
        var json = ConfigJson.Write(config);
        Assert.True(ConfigJson.TryRead(json, out var read, out var error), error);
        Assert.True(read.RequireTrustedCountry);
        Assert.Equal(config.TrustedCountries, read.TrustedCountries);
        Assert.Equal(json, ConfigJson.Write(read));
        Assert.Contains("\"loadBalancing\": \"firstAvailable\"", Encoding.UTF8.GetString(json));
        Assert.Contains("Bücher <&>", Encoding.UTF8.GetString(json));
    }

    [Theory]
    [InlineData("*", true)]
    [InlineData(" 10.0.0.5 ", true)]
    [InlineData("::1", true)]
    [InlineData("", false)]
    [InlineData("1", false)]
    [InlineData("10.0.0.0/8", false)]
    [InlineData("10.0.0.5-10.0.0.9", false)]
    [InlineData("server01", false)]
    public void The_address_to_listen_on_is_one_address_or_all(string address, bool fine)
    {
        var (tidy, problems) = ConfigCheck.Run(new ProxyConfig { Listen = new() { Address = address } });
        Assert.Equal(fine ? [] : ["listen.address"], problems.Select(problem => problem.Field));
        if (fine)
        {
            Assert.NotNull(Port.EndPointFor(tidy.Listen.Address, 80));
        }
    }
}
