using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Routing;
using ReverseProxy.Config;

namespace ReverseProxy.Tests;

public class AdminPageTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>A browser on the server itself.</summary>
    private static HttpClient Browser(TestProxy proxy) =>
        new(new SocketsHttpHandler { UseProxy = false, UseCookies = false }) { BaseAddress = new Uri($"http://localhost:{proxy.AdminPort}") };

    private static async Task<HttpClient> SignInAsync(TestProxy proxy)
    {
        var browser = Browser(proxy);
        var answer = await PostAsync(browser, "/api/sign-in", new { password = TestProxy.Password });
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (string?)answer["key"]);
        return browser;
    }

    private static async Task<JsonNode> PostAsync(HttpClient browser, string path, object body)
    {
        using var response = await browser.PostAsJsonAsync(path, body, Token);
        return JsonNode.Parse(await response.Content.ReadAsStringAsync(Token))!;
    }

    private static async Task<JsonNode> GetAsync(HttpClient browser, string path) => JsonNode.Parse(await browser.GetStringAsync(path, Token))!;

    [Fact]
    public async Task Waf_protection_preview_validates_a_single_section_without_publishing_it()
    {
        const string url = "/api/waf/protection/preview";
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var browser = await SignInAsync(proxy);
        var current = proxy.Server.Store.Current;
        var result = await PostAsync(browser, url, new
        {
            json = """{"revision":"r2","threatNetworks":["192.0.2.19/24"],"patches":[{"id":"Preview","path":"/reports"}]}""",
        });
        Assert.Equal("192.0.2.0/24", (string?)result["protection"]!["threatNetworks"]![0]);
        Assert.Equal("Preview", (string?)result["protection"]!["patches"]![0]!["id"]);
        foreach (var json in new[] { """{"revision":"r1","revision":"r2"}""", """{"revision":"r1","mode":"off"}""",
            """{"revision":"r2","threatNetworks":["invalid"]}""", "null" })
        {
            using var response = await browser.PostAsJsonAsync(url, new { json }, Token);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        Assert.Same(current, proxy.Server.Store.Current);
    }

    [Fact]
    public async Task Only_hello_and_sign_in_are_public_in_the_admin_api()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        (HttpMethod Method, string Path)[] restricted =
        [
            (HttpMethod.Get, "/api/accounts"), (HttpMethod.Post, "/api/accounts"), (HttpMethod.Delete, "/api/accounts/{name}"),
            (HttpMethod.Post, "/api/password"), (HttpMethod.Post, "/api/sign-out"),
            (HttpMethod.Get, "/api/config"), (HttpMethod.Put, "/api/config"),
            (HttpMethod.Get, "/api/config/history"), (HttpMethod.Get, "/api/config/export"),
            (HttpMethod.Post, "/api/config/import/preview"), (HttpMethod.Post, "/api/config/restore/preview"),
            (HttpMethod.Post, "/api/config/import"), (HttpMethod.Post, "/api/config/restore"),
            (HttpMethod.Get, "/api/live"), (HttpMethod.Get, "/api/events"),
            (HttpMethod.Get, "/api/certificates"), (HttpMethod.Get, "/api/countries"),
            (HttpMethod.Post, "/api/test-server"), (HttpMethod.Post, "/api/test-access"), (HttpMethod.Post, "/api/test-site-access"),
            (HttpMethod.Get, "/api/waf/report"), (HttpMethod.Get, "/api/waf/tuning"), (HttpMethod.Post, "/api/waf/protection/preview"),
        ];

        // Compare every registration, including routes that might have escaped the API group.
        var files = typeof(ProxyConfig).Assembly.GetManifestResourceNames()
            .Where(name => name.StartsWith("ui/", StringComparison.Ordinal))
            .Select(name => name == "ui/index.html" ? "GET /" : "GET /" + name[3..]);
        var expected = restricted.Select(call => $"{call.Method} {call.Path}")
            .Append("GET /api/hello").Append("POST /api/sign-in").Concat(files);
        var registered = proxy.Server.Admin.Endpoints.Select(endpoint =>
        {
            var route = Assert.IsType<RouteEndpoint>(endpoint);
            var method = Assert.Single(route.Metadata.GetRequiredMetadata<IHttpMethodMetadata>().HttpMethods);
            return $"{method} {route.RoutePattern.RawText}";
        });
        Assert.Equal(expected.Order(StringComparer.Ordinal), registered.Order(StringComparer.Ordinal));

        using var browser = Browser(proxy);
        using var hello = await browser.GetAsync("/api/hello", Token);
        Assert.Equal(HttpStatusCode.OK, hello.StatusCode);
        Assert.True(hello.Headers.CacheControl?.NoStore);
        Assert.True((bool)(await hello.Content.ReadFromJsonAsync<JsonNode>(Token))!["passwordSet"]!);

        (HttpMethod Method, string Path)[] other =
        [
            (HttpMethod.Post, "/api/hello"), (HttpMethod.Get, "/api/sign-in"),
            (HttpMethod.Get, "/API/Live"), (HttpMethod.Get, "/api/unknown"),
        ];
        foreach (var (method, path) in restricted.Concat(other))
        {
            using var request = new HttpRequestMessage(method, path.Replace("{name}", "operator"));
            using var response = await browser.SendAsync(request, Token);
            Assert.Equal((method, path, HttpStatusCode.Unauthorized), (method, path, response.StatusCode));
            Assert.True(response.Headers.CacheControl?.NoStore);
        }

        using var signIn = await browser.PostAsJsonAsync("/api/sign-in", new { password = TestProxy.Password }, Token);
        Assert.Equal(HttpStatusCode.OK, signIn.StatusCode);
        Assert.True(signIn.Headers.CacheControl?.NoStore);

        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "0123");
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("/api/live", Token)).StatusCode);
    }

    [Fact]
    public async Task Signing_in_and_out()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using (var stranger = Browser(proxy))
        {
            using var response = await stranger.PostAsJsonAsync("/api/sign-in", new { password = "wrong" }, Token);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.True(proxy.HasEvent("wrong password"));
        }

        using var browser = await SignInAsync(proxy);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/api/live", Token)).StatusCode);
        await browser.PostAsync("/api/sign-out", null, Token);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("/api/live", Token)).StatusCode);
    }

    [Fact]
    public async Task Changing_the_password_signs_everybody_else_out()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var browser = await SignInAsync(proxy);
        using var other = await SignInAsync(proxy);
        Assert.Equal("The current password is not right.", (string?)(await PostAsync(browser, "/api/password", new { current = "wrong", @new = "a much better password" }))["message"]);
        Assert.Equal("Use at least 12 characters.", (string?)(await PostAsync(browser, "/api/password", new { current = TestProxy.Password, @new = "short" }))["message"]);
        Assert.Equal(HttpStatusCode.OK, (await other.GetAsync("/api/live", Token)).StatusCode);

        var key = (string?)(await PostAsync(browser, "/api/password", new { current = TestProxy.Password, @new = "a much better password" }))["key"];
        Assert.Equal(HttpStatusCode.Unauthorized, (await other.GetAsync("/api/live", Token)).StatusCode);
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", key);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/api/live", Token)).StatusCode);
    }

    [Fact]
    public async Task It_can_only_be_reached_from_the_server_itself()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config() with { AllowedClients = ["0.0.0.0/0"] });
        // Check the actual bindings. Firewalls and virtual adapters can silently drop a connect attempt.
        var listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
        var admin = listeners.Where(endpoint => endpoint.Port == proxy.AdminPort).ToList();
        Assert.Contains(admin, endpoint => endpoint.Address.Equals(IPAddress.Loopback));
        Assert.All(admin, endpoint => Assert.True(IPAddress.IsLoopback(endpoint.Address), endpoint.ToString()));
        Assert.Contains(listeners, endpoint => endpoint.Port == proxy.HttpPort && !IPAddress.IsLoopback(endpoint.Address));

        // Nor through the proxy's own ports.
        using var browser = proxy.Client();
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync($"http://localhost:{proxy.HttpPort}/api/hello", Token)).StatusCode);
    }

    [Theory]
    [InlineData("localhost", HttpStatusCode.OK)]
    [InlineData("127.0.0.1", HttpStatusCode.OK)]
    [InlineData("[::1]", HttpStatusCode.OK)]
    [InlineData("evil.example.org", HttpStatusCode.MisdirectedRequest)] // a website that points its own name at 127.0.0.1
    [InlineData("localhost.evil.example.org", HttpStatusCode.MisdirectedRequest)]
    public async Task Other_websites_can_not_use_the_browser_to_get_in(string host, HttpStatusCode expected)
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var browser = Browser(proxy);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/hello") { Headers = { Host = host } };
        using var response = await browser.SendAsync(request, Token);
        Assert.Equal(expected, response.StatusCode);
        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task The_page_itself_is_built_in_and_loads_nothing_from_elsewhere()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var browser = Browser(proxy);
        using var response = await browser.GetAsync("/", Token);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("default-src 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
        var html = await response.Content.ReadAsStringAsync(Token);
        Assert.DoesNotContain("https://", html);
        using var again = new HttpRequestMessage(HttpMethod.Get, "/") { Headers = { IfNoneMatch = { response.Headers.ETag! } } };
        Assert.Equal(HttpStatusCode.NotModified, (await browser.SendAsync(again, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/config.json", Token)).StatusCode);
    }

    [Fact]
    public async Task Export_import_and_restore_require_a_current_version()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var browser = await SignInAsync(proxy);
        var before = await GetAsync(browser, "/api/config");
        var version = (string?)before["version"];
        var exported = await GetAsync(browser, "/api/config/export");
        Assert.True(JsonNode.DeepEquals(before["config"], exported));
        exported["log"]!["keepDays"] = 7;
        var body = new { json = exported.ToJsonString(), basedOn = version };
        var imported = await PostAsync(browser, "/api/config/import", body);
        Assert.Equal(7, proxy.Server.Store.Current.Config.Log.KeepDays);
        using var conflict = await browser.PostAsJsonAsync("/api/config/import", body, Token);
        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
        var history = await GetAsync(browser, "/api/config/history");
        var id = (string?)Assert.Single(history.AsArray())!["id"];
        using var stale = await browser.PostAsJsonAsync("/api/config/restore", new { id, basedOn = version }, Token);
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
        var restored = await PostAsync(browser, "/api/config/restore", new { id, basedOn = (string?)imported["version"] });
        Assert.True(JsonNode.DeepEquals(before, restored));
        var live = await GetAsync(browser, "/api/live");
        Assert.Equal("standalone", (string?)live["sync"]!["role"]);
        Assert.Equal(96, live["metrics"]!["day"]!["counts"]!.AsArray().Count);

        var importedVersion = imported["version"]!.GetValue<string>();
        var items = (await GetAsync(browser, "/api/accounts"))["audit"]!["items"]!.AsArray();
        Assert.Equal(["Restored settings from a backup", "Imported settings", "Prepared settings export", "Signed in"],
            items.Select(item => (string?)item!["action"]));
        Assert.All(items, item => Assert.Equal("admin", (string?)item!["name"]));
        Assert.Equal($"Version {importedVersion} → {version} · Logging fields (1)", (string?)items[0]!["details"]);
        Assert.Equal($"Version {version} → {importedVersion} · Logging fields (1)", (string?)items[1]!["details"]);
        Assert.Equal($"Version {version}", (string?)items[2]!["details"]);
        Assert.Null(items[3]!["details"]);
    }

    [Fact]
    public async Task The_audit_keeps_versions_and_category_counts_without_sensitive_settings_even_after_restart()
    {
        var site = TestProxy.Site("portal", "http://127.0.0.1:18080") with { HealthCheck = new() { Enabled = false } };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site));
        using var browser = await SignInAsync(proxy);
        var before = proxy.Server.Store.Current;
        var config = before.Config with
        {
            Listen = before.Config.Listen with { HttpsPort = null },
            Log = before.Config.Log with { KeepDays = 14 },
            AllowedClients = [.. before.Config.AllowedClients, "192.0.2.44"],
            Rules = [new() { Name = "private-rule", Clients = ["192.0.2.45"], Paths = ["/private-path"] }],
            Sites = [site with
            {
                RequestHeaders = new Dictionary<string, string> { ["X-Office"] = "private-header" },
                ResponseHeaders = new Dictionary<string, string> { ["X-Reply"] = "private-response" },
                HealthCheck = site.HealthCheck with { Path = "/status?key=private-query" },
            }],
        };
        using var saved = await browser.PutAsJsonAsync("/api/config", new { config, basedOn = before.Version }, ConfigJson.Options, Token);
        saved.EnsureSuccessStatusCode();
        var version = proxy.Server.Store.Current.Version;
        var exported = await GetAsync(browser, "/api/config/export");
        var items = (await GetAsync(browser, "/api/accounts"))["audit"]!["items"]!.AsArray();
        Assert.Equal(["Prepared settings export", "Saved settings", "Signed in"], items.Select(item => (string?)item!["action"]));
        Assert.Equal($"Version {version}", (string?)items[0]!["details"]);
        var details = items[1]!["details"]!.GetValue<string>().Split(" · ");
        Assert.Equal($"Version {before.Version} → {version}", details[0]);
        Assert.Equal(["Access rules (1)", "Allowed clients (1)", "Listener fields (1)", "Logging fields (1)", "Sites (1)"],
            details.Skip(1).Order(StringComparer.Ordinal));

        var disk = await File.ReadAllTextAsync(Path.Combine(proxy.Folder, "admin-audit.json"), Token);
        foreach (var marker in new[] { "private-header", "private-response", "private-query", "private-rule", "private-path", "192.0.2.44", "192.0.2.45" })
        {
            Assert.Contains(marker, exported.ToJsonString());
            Assert.DoesNotContain(marker, items.ToJsonString());
            Assert.DoesNotContain(marker, disk);
        }

        // Reopen only the local audit in a separate instance and verify the same API projection.
        await using var reopened = await TestProxy.StartAsync(TestProxy.LoopbackConfig(),
            prepare: folder => File.WriteAllText(Path.Combine(folder.FullName, "admin-audit.json"), disk));
        using var again = await SignInAsync(reopened);
        var loaded = (await GetAsync(again, "/api/accounts"))["audit"]!["items"]!.AsArray();
        Assert.Equal("Signed in", (string?)loaded[0]!["action"]);
        loaded.RemoveAt(0);
        Assert.True(JsonNode.DeepEquals(items, loaded));
    }

    [Theory]
    [InlineData("import")]
    [InlineData("restore")]
    public async Task Reviewing_an_older_config_shows_lost_restrictions_and_confirms_only_that_replacement(string operation)
    {
        await using var backend = await TestBackend.StartAsync();
        var site = TestProxy.Site("payroll", backend.Address) with
        {
            RequireTrustedCountry = true, TrustedCountries = ["US"], HealthCheck = new() { Enabled = false },
            RequestHeaders = new Dictionary<string, string> { ["X-Office"] = "private-header-value" },
        };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site) with
        {
            RequireTrustedCountry = true, TrustedCountries = ["US", "GB"],
        });
        var store = proxy.Server.Store;
        var before = store.Current;
        var original = await File.ReadAllBytesAsync(proxy.Server.Paths.Config, Token);
        var url = "/api/config/" + operation;
        using var stranger = Browser(proxy);
        using var unauthorized = await stranger.PostAsync(url + "/preview", null, Token);
        Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);

        using var browser = await SignInAsync(proxy);
        var legacy = (await GetAsync(browser, "/api/config/export")).AsObject();
        var oldSite = legacy["sites"]![0]!.AsObject();
        foreach (var section in new[] { legacy, oldSite })
        {
            section.Remove("requireTrustedCountry");
            section.Remove("trustedCountries");
        }

        var body = new JsonObject { ["basedOn"] = before.Version };
        async Task SetCandidateAsync()
        {
            if (operation == "import")
            {
                body["json"] = legacy.ToJsonString();
                return;
            }

            const string id = "config-20251201-153030-125.json";
            body["id"] = id;
            var backups = Directory.CreateDirectory(proxy.Server.Paths.Backups);
            await File.WriteAllTextAsync(Path.Combine(backups.FullName, id), legacy.ToJsonString(), Token);
        }

        async Task<JsonNode> SendAsync(HttpStatusCode expected, bool preview = false)
        {
            using var response = await browser.PostAsJsonAsync(preview ? url + "/preview" : url, body, Token);
            Assert.Equal(expected, response.StatusCode);
            return JsonNode.Parse(await response.Content.ReadAsStringAsync(Token))!;
        }

        oldSite["trustedCountries"] = new JsonArray("GB", "QZ");
        await SetCandidateAsync();
        var invalid = await SendAsync(HttpStatusCode.BadRequest, preview: true);
        Assert.Equal("sites[0].trustedCountries[1]", (string?)invalid["problems"]![0]!["field"]);
        oldSite.Remove("trustedCountries");
        await SetCandidateAsync();
        var history = store.History();
        var review = await SendAsync(HttpStatusCode.OK, preview: true);
        var changes = review["changes"]!.AsArray();
        Assert.Contains(changes, item => (string?)item!["name"] == "Global trusted countries" && (string?)item["before"] == "GB, US");
        Assert.Contains(changes, item => (string?)item!["name"] == "payroll · Trusted countries" && (string?)item["before"] == "US");
        Assert.All(changes, item => Assert.Equal("Off", (string?)item!["after"]));
        Assert.Empty(review["unavailable"]!.AsArray());
        Assert.Empty(review["warnings"]!.AsArray());
        Assert.DoesNotContain("private-header-value", review.ToJsonString());
        var pending = await SendAsync(HttpStatusCode.UnprocessableEntity);
        Assert.True(JsonNode.DeepEquals(review, pending["review"]));
        Assert.Same(before, store.Current);
        Assert.Equal(history, store.History());
        Assert.Equal(original, await File.ReadAllBytesAsync(proxy.Server.Paths.Config, Token));

        var reviewed = review["reviewedVersion"]!.GetValue<string>();
        body["reviewedVersion"] = reviewed;
        legacy["log"]!["keepDays"] = 7;
        await SetCandidateAsync();
        await SendAsync(HttpStatusCode.Conflict);
        Assert.Same(before, store.Current);
        legacy["log"]!["keepDays"] = before.Config.Log.KeepDays;
        await SetCandidateAsync();
        var saved = await SendAsync(HttpStatusCode.OK);
        Assert.Equal(reviewed, (string?)saved["version"]);
        Assert.False(store.Current.Config.RequireTrustedCountry);
        Assert.False(Assert.Single(store.Current.Config.Sites).RequireTrustedCountry);
        await SendAsync(HttpStatusCode.Conflict); // The active version has changed since the review.
        Assert.Empty(backend.Requests);
        Assert.Empty(backend.Probes);
    }

    [Fact]
    public async Task Firewall_settings_are_validated_and_audited_only_on_commit()
    {
        var site = TestProxy.Site("docs", "http://127.0.0.1:1") with { HealthCheck = new() { Enabled = false } };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site));
        using var browser = await SignInAsync(proxy);
        var current = proxy.Server.Store.Current;
        var policy = new WafSettings { Mode = WafMode.Block, BlockedPaths = ["/"] };
        Task<HttpResponseMessage> SaveAsync(WafSettings waf) => browser.PutAsJsonAsync("/api/config",
            new { config = current.Config with { Waf = waf }, basedOn = current.Version }, ConfigJson.Options, Token);
        using var invalid = await SaveAsync(policy with { MaxBodyBytes = -1 });
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Contains("waf.maxBodyBytes", await invalid.Content.ReadAsStringAsync(Token));
        Assert.Same(current, proxy.Server.Store.Current);

        using var saved = await SaveAsync(policy);
        saved.EnsureSuccessStatusCode();
        using var stale = await SaveAsync(policy with { Mode = WafMode.Off });
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
        var exported = await GetAsync(browser, "/api/config/export");
        Assert.Equal("block", (string?)exported["waf"]!["mode"]);
        var preview = await PostAsync(browser, "/api/test-access", new { client = "127.0.0.1", url = "http://docs.example.com/" });
        Assert.Contains("does not evaluate the WAF", (string?)preview["message"]);
        var entries = (await GetAsync(browser, "/api/accounts"))["audit"]!["items"]!.AsArray();
        var active = proxy.Server.Store.Current;
        using var unchanged = await browser.PutAsJsonAsync("/api/config",
            new { config = active.Config, basedOn = active.Version }, ConfigJson.Options, Token);
        unchanged.EnsureSuccessStatusCode();
        Assert.Same(active, proxy.Server.Store.Current);
        var audit = (await GetAsync(browser, "/api/accounts"))["audit"]!["items"]!;
        Assert.True(JsonNode.DeepEquals(entries, audit));
        var committed = Assert.Single(entries, item => item!["wafChanges"] is not null);
        Assert.Equal("Saved settings", (string?)committed!["action"]);
        Assert.Contains(committed["wafChanges"]!.AsArray(), row => (string?)row!["name"] == "Global WAF");
    }

    [Fact]
    public async Task Country_audit_tracks_committed_saves_imports_and_restores_and_keeps_older_entries()
    {
        const string oldAudit = """[{"time":"2025-02-01T08:00:00Z","name":"operator","action":"Earlier action · Version 1"}]""";
        await using var backend = await TestBackend.StartAsync();
        var site = TestProxy.Site("payroll", backend.Address) with { HealthCheck = new() { Enabled = false } };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site),
            prepare: folder => File.WriteAllText(Path.Combine(folder.FullName, "admin-audit.json"), oldAudit));
        using var browser = await SignInAsync(proxy);
        var store = proxy.Server.Store;
        var group = new CountryGroupConfig { Name = "Office", Countries = ["US"] };
        var restricted = site with
        {
            RequireTrustedCountry = true, TrustedCountryGroups = [group.Name],
            RequestHeaders = new Dictionary<string, string> { ["X-Office"] = "private-old-header" },
        };
        var config = store.Current.Config with
        {
            CountryGroups = [group], RequireTrustedCountry = true, TrustedCountryGroups = [group.Name],
            Sites = [restricted],
        };
        var save = new { config, basedOn = store.Current.Version };
        using var saved = await browser.PutAsJsonAsync("/api/config", save, ConfigJson.Options, Token);
        saved.EnsureSuccessStatusCode();
        var savedVersion = store.Current.Version;
        using var stale = await browser.PutAsJsonAsync("/api/config", save, ConfigJson.Options, Token);
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);

        var replacement = config with
        {
            CountryGroups = [group with { Countries = ["AU"] }],
            Rules = [new() { Name = "Unrelated rule", Paths = ["/staff"] }],
            Log = new() { KeepDays = 7 },
            Sites = [restricted with { RequestHeaders = new Dictionary<string, string> { ["X-Office"] = "private-new-header" } }],
        };
        async Task ReviewAndApplyAsync(string operation, JsonObject request)
        {
            var endpoint = "/api/config/" + operation;
            request["basedOn"] = store.Current.Version;
            var review = await PostAsync(browser, endpoint + "/preview", request);
            var access = review["changes"]!.AsArray();
            var other = review["settingsChanges"]!.AsArray();
            Assert.Contains(access, item => (string?)item!["name"] == "Country group · Office");
            Assert.Contains(access, item => (string?)item!["name"] == "Access rule 1");
            Assert.DoesNotContain(access, item => (string?)item!["name"] == "Days to keep logs");
            Assert.Contains(other, item => (string?)item!["name"] == "Days to keep logs");
            Assert.Contains(other, item => (string?)item!["name"] == "payroll · Request header X-Office"
                && (string?)item["after"] == "Changed · hidden");
            Assert.DoesNotContain("private-", review.ToJsonString());
            using var pending = await browser.PostAsJsonAsync(endpoint, request, Token);
            Assert.Equal(HttpStatusCode.UnprocessableEntity, pending.StatusCode);
            request["reviewedVersion"] = review["reviewedVersion"]!.GetValue<string>();
            using var confirmed = await browser.PostAsJsonAsync(endpoint, request, Token);
            confirmed.EnsureSuccessStatusCode();
        }

        await ReviewAndApplyAsync("import", new JsonObject { ["json"] = JsonSerializer.Serialize(replacement, ConfigJson.Options) });
        var id = store.History()[0].Id;
        await ReviewAndApplyAsync("restore", new JsonObject { ["id"] = id });
        Assert.Equal(savedVersion, store.Current.Version);
        var audit = (await GetAsync(browser, "/api/accounts"))["audit"]!;
        Assert.Null(audit["problem"]);
        var items = audit["items"]!.AsArray();
        Assert.Equal(["Restored settings from a backup", "Imported settings", "Saved settings", "Signed in", "Earlier action · Version 1"],
            items.Select(item => (string?)item!["action"]));
        Assert.Null(items[4]!["details"]);
        Assert.Null(items[4]!["countryChanges"]);
        foreach (var (index, from, to) in new[] { (0, "AU", "US"), (1, "US", "AU"), (2, "Group absent", "US") })
        {
            Assert.Equal("admin", (string?)items[index]!["name"]);
            var changes = items[index]!["countryChanges"]!.AsArray();
            Assert.Contains(changes, item => (string?)item!["name"] == "Country group · Office"
                && (string?)item["before"] == from && (string?)item["after"] == to);
            Assert.Contains(changes, item => (string?)item!["name"] == "Global trusted countries");
            Assert.Contains(changes, item => (string?)item!["name"] == "payroll · Trusted countries");
        }

        var disk = await File.ReadAllTextAsync(Path.Combine(proxy.Folder, "admin-audit.json"), Token);
        // Older readers reject unknown keys, so the details live in the existing action field on disk.
        var expected = items.DeepClone().AsArray();
        foreach (var item in expected)
        {
            var entry = item!.AsObject();
            if (entry["details"] is { } details)
            {
                entry["action"] = $"{entry["action"]} · {details}";
            }
            entry.Remove("details");
        }
        Assert.True(JsonNode.DeepEquals(expected, JsonNode.Parse(disk)));
        Assert.DoesNotContain("Unrelated rule", disk);
        Assert.DoesNotContain("X-Office", disk);
        Assert.DoesNotContain("private-", disk);
        Assert.DoesNotContain(TestProxy.Password, disk);
        Assert.DoesNotContain(browser.DefaultRequestHeaders.Authorization!.Parameter!, disk);
    }

    [Fact]
    public async Task New_country_conflicts_need_confirmation_and_warnings_survive_unrelated_edits()
    {
        await using var backend = await TestBackend.StartAsync();
        var payroll = TestProxy.Site("payroll", backend.Address) with { RequireTrustedCountry = true, TrustedCountries = ["GB"] };
        var portal = TestProxy.Site("portal", backend.Address);
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(payroll, portal));
        using var browser = await SignInAsync(proxy);
        var store = proxy.Server.Store;
        var before = store.Current;
        var proposed = before.Config with { RequireTrustedCountry = true, TrustedCountries = ["US"] };
        async Task<JsonNode> SaveAsync(ProxyConfig config, HttpStatusCode expected, string? reviewedVersion = null)
        {
            var body = new { config, basedOn = store.Current.Version, reviewedVersion };
            using var response = await browser.PutAsJsonAsync("/api/config", body, ConfigJson.Options, Token);
            Assert.Equal(expected, response.StatusCode);
            return JsonNode.Parse(await response.Content.ReadAsStringAsync(Token))!;
        }

        var review = (await SaveAsync(proposed, HttpStatusCode.UnprocessableEntity))["review"]!;
        Assert.Equal("payroll", (string?)Assert.Single(review["unavailable"]!.AsArray()));
        var warnings = review["warnings"]!.AsArray().Select(item => (string)item!).ToArray();
        Assert.Contains(warnings, message => message.Contains("payroll") && message.Contains("no countries in common"));
        Assert.Contains(warnings, message => message.Contains("portal") && message.Contains("No allowed IP address"));
        var reviewed = review["reviewedVersion"]!.GetValue<string>();
        await SaveAsync(proposed with { TrustedCountries = ["FR"] }, HttpStatusCode.Conflict, reviewed);
        Assert.Same(before, store.Current);
        Assert.Empty(store.History());
        var saved = await SaveAsync(proposed, HttpStatusCode.OK, reviewed);
        Assert.Equal(reviewed, (string?)saved["version"]);
        await SaveAsync(proposed with { Log = new() { KeepDays = 7 } }, HttpStatusCode.OK);
        Assert.Equal(7, store.Current.Config.Log.KeepDays);
        var notices = (await GetAsync(browser, "/api/live"))["notices"]!.AsArray();
        Assert.All(warnings, message => Assert.Contains(notices, item => (string?)item!["level"] == "warning"
            && (string?)item["page"] == "access" && (string?)item["text"] == message));
    }

    [Theory]
    [InlineData("sites")]
    [InlineData("Sites")]
    [InlineData("s\\u0069tes")]
    public async Task Repeated_properties_in_a_save_request_are_rejected_before_any_settings_change(string repeated)
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var browser = await SignInAsync(proxy);
        var store = proxy.Server.Store;
        var before = store.Current;
        var json = $$"""{"config":{"sites":[],"{{repeated}}":[]},"basedOn":"{{before.Version}}"}""";
        using var body = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
        using var response = await browser.PutAsync("/api/config", body, Token);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Same(before, store.Current);
        Assert.Empty(store.History());
    }

    [Fact]
    public async Task Combined_choices_cannot_be_saved_imported_or_restored()
    {
        var site = TestProxy.Site("portal", "http://127.0.0.1:18080") with { HealthCheck = new() { Enabled = false } };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site) with
        {
            Rules = [new() { Name = "Office" }],
        });
        using var browser = await SignInAsync(proxy);
        var store = proxy.Server.Store;
        var before = store.Current;
        var basedOn = before.Version;
        var audit = (await GetAsync(browser, "/api/accounts"))["audit"]!["items"];
        const string id = "config-20251201-153030-125.json";
        var backups = Directory.CreateDirectory(proxy.Server.Paths.Backups);
        foreach (var (section, field, value) in new[]
        {
            ("rules", "action", "block,allow"),
            ("sites", "loadBalancing", "leastBusy,firstAvailable"),
        })
        {
            var config = (await GetAsync(browser, "/api/config"))["config"]!;
            config[section]![0]![field] = value;
            using var save = await browser.PutAsJsonAsync("/api/config", new { config, basedOn }, Token);
            Assert.Equal(HttpStatusCode.BadRequest, save.StatusCode);

            var json = config.ToJsonString();
            await File.WriteAllTextAsync(Path.Combine(backups.FullName, id), json, Token);
            foreach (var suffix in new[] { "/preview", "" })
            {
                using var import = await browser.PostAsJsonAsync("/api/config/import" + suffix, new { json, basedOn }, Token);
                using var restore = await browser.PostAsJsonAsync("/api/config/restore" + suffix, new { id, basedOn }, Token);
                Assert.Equal(HttpStatusCode.BadRequest, import.StatusCode);
                Assert.Equal(HttpStatusCode.BadRequest, restore.StatusCode);
                Assert.Contains($"{section}[0].{field}", await import.Content.ReadAsStringAsync(Token));
                Assert.Contains($"{section}[0].{field}", await restore.Content.ReadAsStringAsync(Token));
            }
            Assert.Same(before, store.Current);
            Assert.Equal(id, Assert.Single(store.History()).Id);
        }

        Assert.True(JsonNode.DeepEquals(audit, (await GetAsync(browser, "/api/accounts"))["audit"]!["items"]));
    }

    [Fact]
    public async Task A_comma_in_one_path_is_reviewed_as_a_change_from_two_paths_on_import_and_restore()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig() with
        {
            Rules = [new() { Name = "Monthly reports", Paths = ["/reports", "/archive"] }],
        });
        using var browser = await SignInAsync(proxy);
        var store = proxy.Server.Store;
        var before = store.Current;
        var replacement = await GetAsync(browser, "/api/config/export");
        replacement["rules"]![0]!["paths"] = new JsonArray("/reports, /archive");
        var import = new { json = replacement.ToJsonString(), basedOn = before.Version };
        var review = await PostAsync(browser, "/api/config/import/preview", import);
        var row = Assert.Single(review["changes"]!.AsArray())!;
        Assert.Equal("Access rule 1", (string?)row["name"]);
        Assert.Contains("Paths \"/reports\", \"/archive\"", (string?)row["before"]);
        Assert.Contains("Paths \"/reports, /archive\"", (string?)row["after"]);
        using var unconfirmed = await browser.PostAsJsonAsync("/api/config/import", import, Token);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, unconfirmed.StatusCode);
        Assert.Same(before, store.Current);
        Assert.Empty(store.History());

        using var confirmed = await browser.PostAsJsonAsync("/api/config/import",
            new { import.json, import.basedOn, reviewedVersion = (string?)review["reviewedVersion"] }, Token);
        confirmed.EnsureSuccessStatusCode();
        var restore = new { id = Assert.Single(store.History()).Id, basedOn = store.Current.Version };
        var reverse = await PostAsync(browser, "/api/config/restore/preview", restore);
        var reversed = Assert.Single(reverse["changes"]!.AsArray())!;
        Assert.Equal((string?)row["after"], (string?)reversed["before"]);
        Assert.Equal((string?)row["before"], (string?)reversed["after"]);
        using var pending = await browser.PostAsJsonAsync("/api/config/restore", restore, Token);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, pending.StatusCode);
        Assert.Equal(["/reports, /archive"], Assert.Single(store.Current.Config.Rules).Paths);
    }

    [Fact]
    public async Task Settings_can_be_changed_and_problems_name_their_field()
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var browser = await SignInAsync(proxy);
        var answer = await GetAsync(browser, "/api/config");
        var version = (string?)answer["version"];
        var config = answer["config"]!;
        config["sites"]!.AsArray().Add(new JsonObject
        {
            ["name"] = "Intranet",
            ["hosts"] = new JsonArray("Intranet.example.com"),
            ["servers"] = new JsonArray(new JsonObject { ["address"] = $"127.0.0.1:{backend.Port}" }),
        });

        var saved = JsonNode.Parse(await (await browser.PutAsJsonAsync("/api/config", new { config, basedOn = version }, Token)).Content.ReadAsStringAsync(Token))!;
        Assert.Equal("intranet.example.com", (string?)saved["config"]!["sites"]![0]!["hosts"]![0]);
        Assert.Equal("roundRobin", (string?)saved["config"]!["sites"]![0]!["loadBalancing"]);
        using var visitor = proxy.Client();
        Assert.Equal("backend", await visitor.GetStringAsync(proxy.Url("intranet.example.com"), Token));

        using var outdated = await browser.PutAsJsonAsync("/api/config", new { config, basedOn = version }, Token);
        Assert.Equal(HttpStatusCode.Conflict, outdated.StatusCode);

        saved["config"]!["sites"]![0]!["hosts"]![0] = "http://x";
        using var wrong = await browser.PutAsJsonAsync("/api/config", new { config = saved["config"], basedOn = saved["version"] }, Token);
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        Assert.Equal("sites[0].hosts[0]", (string?)JsonNode.Parse(await wrong.Content.ReadAsStringAsync(Token))!["problems"]![0]!["field"]);

        saved["config"]!["sites"]![0]!["surprise"] = 1;
        using var unknown = await browser.PutAsJsonAsync("/api/config", new { config = saved["config"], basedOn = saved["version"] }, Token);
        Assert.Equal(HttpStatusCode.BadRequest, unknown.StatusCode);
    }

    [Fact]
    public async Task If_a_change_can_not_be_written_the_page_says_why_and_nothing_changes()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var browser = await SignInAsync(proxy);
        var answer = await GetAsync(browser, "/api/config");
        answer["config"]!["allowedClients"]!.AsArray().Add("10.0.0.0/8");
        var change = new { config = answer["config"], basedOn = (string?)answer["version"] };

        // Folders in the place of the temporary files make writing impossible, much like a full disk.
        var obstacles = new[] { "config.json.new", "admin-password.json.new" }.Select(name => Directory.CreateDirectory(Path.Combine(proxy.Folder, name))).ToList();
        using (var refused = await browser.PutAsJsonAsync("/api/config", change, Token))
        {
            Assert.Equal(HttpStatusCode.InternalServerError, refused.StatusCode);
            var message = (string?)JsonNode.Parse(await refused.Content.ReadAsStringAsync(Token))!["message"];
            Assert.StartsWith("The change could not be saved", message);
            Assert.Contains("config.json.new", message);
            Assert.DoesNotContain("10.0.0.0/8", proxy.Server.Store.Current.Config.AllowedClients);
        }

        var password = await PostAsync(browser, "/api/password", new { current = TestProxy.Password, @new = "a much better password" });
        Assert.StartsWith("The change could not be saved", (string?)password["message"]);
        using (var again = await SignInAsync(proxy))
        {
            Assert.Equal(HttpStatusCode.OK, (await again.GetAsync("/api/live", Token)).StatusCode);
        }

        obstacles.ForEach(folder => folder.Delete());
        using var saved = await browser.PutAsJsonAsync("/api/config", change, Token);
        Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
        Assert.Contains("10.0.0.0/8", proxy.Server.Store.Current.Config.AllowedClients);
    }

    [Fact]
    public async Task The_live_view_shows_requests_servers_and_refused_addresses()
    {
        await using var backend = await TestBackend.StartAsync();
        var down = $"http://127.0.0.1:{TestPorts.Next()}";
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", backend.Address, down)));
        using var visitor = proxy.Client();
        for (var i = 0; i < 3; i++)
        {
            await visitor.GetStringAsync(proxy.Url("intranet.example.com", "/page" + i), Token);
        }

        using var stranger = proxy.Client(from: "127.0.0.9");
        await Assert.ThrowsAsync<HttpRequestException>(() => stranger.GetAsync(proxy.Url("intranet.example.com"), Token));

        using var browser = await SignInAsync(proxy);
        await Eventually.TrueAsync(() => proxy.Server.Proxy.ServersOf("intranet")[down].State == "down" && proxy.Server.Proxy.ServersOf("intranet")[backend.Address].State == "up");
        var live = await GetAsync(browser, "/api/live");
        Assert.Equal(["/page0", "/page1", "/page2", ""], live["requests"]!.AsArray().Select(request => (string?)request!["path"]));
        Assert.Equal("forwarded", (string?)live["requests"]![0]!["result"]);
        Assert.Equal("127.0.0.9", (string?)live["refused"]![0]!["address"]);
        Assert.Equal(["up", "down"], live["sites"]![0]!["servers"]!.AsArray().Select(server => (string?)server!["state"]));
        Assert.Contains("1 of 2 servers is down", (string?)live["notices"]![0]!["text"]);
        Assert.Equal(proxy.HttpPort, (int)live["ports"]![0]!["open"]!);
        Assert.Equal(proxy.HttpPort, (int)live["ports"]![0]!["wanted"]!);
        Assert.Equal(3, live["history"]!.AsArray().Sum(slice => (int)slice!["ok"]!));
        Assert.Single((await GetAsync(browser, "/api/live?after=3"))["requests"]!.AsArray());
        Assert.Contains((await GetAsync(browser, "/api/events")).AsArray(), item => ((string?)item!["message"])!.Contains("is down"));
    }

    [Fact]
    public async Task Legacy_TLS_exceptions_are_visible_until_removed_and_cannot_disable_manual_validation()
    {
        await using var backend = await TestBackend.StartAsync();
        var site = TestProxy.Site("intranet", backend.Address) with { AcceptAnyCertificate = true, HealthCheck = new() { Enabled = false } };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site));
        using var browser = await SignInAsync(proxy);
        async Task<bool> WarnedAsync() => (await GetAsync(browser, "/api/live"))["notices"]!.AsArray()
            .Any(notice => (string?)notice!["level"] == "warning" && ((string)notice["text"]!).Contains("intranet still has acceptAnyCertificate"));

        Assert.True(await WarnedAsync());
        var result = await PostAsync(browser, "/api/test-server", new { address = backend.Address, acceptAnyCertificate = true });
        Assert.False((bool)result["ok"]!);
        Assert.Contains("always verifies HTTPS certificates", (string?)result["message"]);
        Assert.Empty(backend.Probes);
        Assert.True(await WarnedAsync());
        proxy.Change(config => config with { Sites = [site with { AcceptAnyCertificate = false }] });
        Assert.False(await WarnedAsync());
    }

    [Fact]
    public async Task The_dashboard_never_retains_queries_across_log_setting_changes()
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address));
        await using var proxy = await TestProxy.StartAsync(config with { Log = new() { QueryStrings = true } });
        using var browser = await SignInAsync(proxy);
        using var visitor = proxy.Client();
        await visitor.GetStringAsync(proxy.Url("intranet.example.com", "/one?token=secret"), Token);
        await proxy.LoggedAsync(record => record.Id == 1);
        Assert.Equal("/one", (string?)(await GetAsync(browser, "/api/live"))["requests"]![0]!["path"]);
        proxy.Change(current => current with { Log = new() { Enabled = false, QueryStrings = true } });
        await visitor.GetStringAsync(proxy.Url("intranet.example.com", "/two?color=blue"), Token);
        await proxy.LoggedAsync(record => record.Id == 2);
        proxy.Change(current => current with { Log = new() { QueryStrings = false } });
        var live = await GetAsync(browser, "/api/live");
        Assert.Equal(["/one", "/two"], live["requests"]!.AsArray().Select(item => (string?)item!["path"]));
        Assert.DoesNotContain("secret", live.ToJsonString());
    }

    [Fact]
    public async Task Manual_checks_apply_probe_settings_and_validate_headers()
    {
        await using var backend = await TestBackend.StartAsync();
        backend.HealthStatus = 404;
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var browser = await SignInAsync(proxy);
        var options = new
        {
            address = backend.Address, hosts = new[] { "*.example.test", "app.example.test" },
            sendOriginalHost = true, path = "/health?full=1", requireSuccess = true,
            requestHeaders = new Dictionary<string, string> { ["X-Region"] = "East" },
        };
        var strict = await PostAsync(browser, "/api/test-server", options);
        Assert.False((bool)strict["ok"]!);
        Assert.Contains("404", (string?)strict["message"]);
        var probe = Assert.Single(backend.Probes);
        Assert.Equal(("app.example.test", "/health?full=1", "East"), (probe.Host, probe.Target, probe.Headers["X-Region"]));
        var relaxed = await PostAsync(browser, "/api/test-server", options with { sendOriginalHost = false, requireSuccess = false });
        Assert.True((bool)relaxed["ok"]!);
        Assert.Equal($"127.0.0.1:{backend.Port}", backend.Probes.Last().Host);
        var rejected = await PostAsync(browser, "/api/test-server", options with { requestHeaders = new() { ["Cookie"] = "bad" } });
        Assert.False((bool)rejected["ok"]!);
        Assert.Equal(2, backend.Probes.Count);
        Assert.Empty(backend.Requests);
    }

    [Fact]
    public async Task The_server_test_tells_what_is_wrong()
    {
        await using var good = await TestBackend.StartAsync();
        await using var failing = await TestBackend.StartAsync();
        failing.HealthStatus = 500;
        using var windows = new RawServer("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var browser = await SignInAsync(proxy);

        async Task<(bool, string)> TestAsync(string address)
        {
            var answer = await PostAsync(browser, "/api/test-server", new { address, host = "intranet.example.com", path = "/health" });
            return ((bool)answer["ok"]!, (string)answer["message"]!);
        }

        Assert.StartsWith("It answered with status 200", (await TestAsync($"127.0.0.1:{good.Port}")).Item2);
        Assert.Equal(("intranet.example.com", "/health"), (good.Probes.Single().Host, good.Probes.Single().Target));
        Assert.False((await TestAsync(failing.Address)).Item1);
        Assert.Contains("Windows sign-in", (await TestAsync(windows.Address)).Item2);
        Assert.Equal((false, "Connection refused: nothing is listening on that port."), await TestAsync($"http://127.0.0.1:{TestPorts.Next()}"));
        Assert.Contains("own admin page", (await TestAsync($"http://localhost:{proxy.AdminPort}")).Item2);
        Assert.StartsWith("Enter the server's address", (await TestAsync("nonsense://")).Item2);
    }

    [Fact]
    public async Task Country_preview_explains_the_first_restriction_without_contacting_a_server()
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.Config(TestProxy.Site("intranet", backend.Address));
        await using var proxy = await TestProxy.StartAsync(config with
        {
            Listen = config.Listen with { Address = "127.0.0.1" },
            AllowedClients = ["127.0.0.1", "8.8.8.8", "1.0.0.1"],
            RequireTrustedCountry = true,
            TrustedCountries = ["US"],
            Sites = [config.Sites[0] with { HealthCheck = new() { Enabled = false } }],
        });
        using var browser = await SignInAsync(proxy);
        var list = await GetAsync(browser, "/api/countries");
        Assert.Contains("US", list["codes"]!.AsArray().Select(item => (string?)item));
        Assert.True(DateOnly.TryParseExact((string?)list["updated"], "yyyy-MM-dd", out _));
        Task<JsonNode> PreviewAsync(string client) => PostAsync(browser, "/api/test-access", new { client, url = "intranet.example.com" });
        var trusted = await PreviewAsync("8.8.8.8");
        Assert.True((bool)trusted["allowed"]!);
        Assert.Equal("US", (string?)trusted["country"]);
        var blocked = await PreviewAsync("1.0.0.1");
        Assert.False((bool)blocked["allowed"]!);
        Assert.Equal("AU", (string?)blocked["country"]);
        Assert.Equal("Country AU is outside the trusted list.", (string?)blocked["message"]);
        var outside = await PreviewAsync("8.8.4.4");
        Assert.False((bool)outside["allowed"]!);
        Assert.Equal("US", (string?)outside["country"]);
        Assert.Contains("not in the list", (string?)outside["message"]);
        var local = await PreviewAsync("127.0.0.1");
        Assert.Null(local["country"]);
        Assert.False((bool)local["allowed"]!);
        Assert.Equal("Only trusted countries are allowed and this address has no known country.", (string?)local["message"]);
        Assert.Empty(proxy.Server.Monitor.After(0, 10));
        Assert.Empty(backend.Requests);
    }

    [Fact]
    public async Task Site_preview_checks_the_unsaved_site_and_renamed_rule_references_without_publishing_or_sending_requests()
    {
        await using var backend = await TestBackend.StartAsync();
        var root = TestProxy.Site("portal", backend.Address) with { HealthCheck = new() { Enabled = false } };
        var accounts = root with { Name = "accounts", Path = "/accounts" };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(root, accounts) with
        {
            AllowedClients = ["8.8.8.8", "1.0.0.1", "127.0.0.1", "2001:4860:4860::8888"],
            Rules = [new() { Name = "Private", Sites = [accounts.Name], Paths = ["/reports/private"] }],
        });
        using var browser = await SignInAsync(proxy);
        var store = proxy.Server.Store;
        var before = store.Current;
        var file = await File.ReadAllBytesAsync(proxy.Server.Paths.Config, Token);
        var draft = before.Config with
        {
            Sites = [root, accounts with { Name = "payroll", Path = "reports/", RequireTrustedCountry = true, TrustedCountries = [" us "] }],
            Rules = [before.Config.Rules[0] with { Sites = ["payroll"] }],
        };
        const string url = "https://portal.example.com/reports";
        async Task<JsonNode> PreviewAsync(string client, string path = "")
        {
            var body = new { client, url = url + path, config = draft, basedOn = before.Version, siteIndex = 1 };
            using var response = await browser.PostAsJsonAsync("/api/test-site-access", body, ConfigJson.Options, Token);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return JsonNode.Parse(await response.Content.ReadAsStringAsync(Token))!;
        }

        var allowed = await PreviewAsync("::ffff:8.8.8.8");
        Assert.True((bool)allowed["allowed"]!);
        Assert.Equal("US", (string?)allowed["country"]);
        Assert.Contains("payroll", (string?)allowed["message"]);
        var restricted = await PreviewAsync("1.0.0.1");
        Assert.False((bool)restricted["allowed"]!);
        Assert.Equal("AU", (string?)restricted["country"]);
        Assert.Contains("payroll", (string?)restricted["message"]);
        var local = await PreviewAsync("127.0.0.1");
        Assert.False((bool)local["allowed"]!);
        Assert.Null(local["country"]);
        var rule = await PreviewAsync("2001:4860:4860::8888", "/private");
        Assert.False((bool)rule["allowed"]!);
        Assert.Contains("Private", (string?)rule["message"]);

        var live = await PostAsync(browser, "/api/test-access", new { client = "1.0.0.1", url });
        Assert.True((bool)live["allowed"]!);
        Assert.Contains("portal", (string?)live["message"]);
        Assert.Same(before, store.Current);
        Assert.Equal(file, await File.ReadAllBytesAsync(proxy.Server.Paths.Config, Token));
        Assert.Empty(store.History());
        Assert.Empty(proxy.Server.Monitor.After(0, 10));
        Assert.Empty(backend.Requests);
        Assert.Empty(backend.Probes);
    }

    [Fact]
    public async Task Site_preview_rejects_invalid_settings_wrong_sites_and_stale_drafts()
    {
        await using var backend = await TestBackend.StartAsync();
        var root = TestProxy.Site("portal", backend.Address) with { HealthCheck = new() { Enabled = false } };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(root));
        using var browser = await SignInAsync(proxy);
        var before = proxy.Server.Store.Current;
        var site = root with { Name = "payroll", Path = "/payroll" };
        var draft = before.Config with { Sites = [root, site] };
        var body = new { client = "127.0.0.1", url = "portal.example.com/payroll", config = draft, basedOn = before.Version, siteIndex = 1 };

        async Task<string?> InvalidAsync(object input, string field)
        {
            using var response = await browser.PostAsJsonAsync("/api/test-site-access", input, ConfigJson.Options, Token);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            var answer = JsonNode.Parse(await response.Content.ReadAsStringAsync(Token))!;
            Assert.Equal(field, (string?)answer["problems"]![0]!["field"]);
            return (string?)answer["message"];
        }

        await InvalidAsync(body with { siteIndex = -1 }, "siteIndex");
        await InvalidAsync(body with { siteIndex = 2 }, "siteIndex");
        await InvalidAsync(body with { url = "ftp://portal.example.com/payroll" }, "url");
        await InvalidAsync(body with { url = "elsewhere.example.com" }, "url");
        var wrongSite = await InvalidAsync(body with { url = "portal.example.com/" }, "url");
        Assert.Contains("portal", wrongSite);
        Assert.Contains("payroll", wrongSite);
        var invalid = draft with { Sites = [root, site with { RequireTrustedCountry = true }] };
        await InvalidAsync(body with { config = invalid }, "sites[1].trustedCountries");
        var brokenRule = draft with { Rules = [new() { Name = "Private", Sites = ["removed"] }] };
        await InvalidAsync(body with { config = brokenRule }, "rules[0].sites[0]");

        foreach (var client in new[] { "010.0.0.1", "8.8", "1", "8.8.8.8/32", "8.8.8.8-8.8.8.8", "[::1]", "fe80::1%2" })
        {
            await InvalidAsync(body with { client = client }, "client");
            using var live = await browser.PostAsJsonAsync("/api/test-access", new { client, body.url }, Token);
            Assert.Equal(HttpStatusCode.BadRequest, live.StatusCode);
        }

        Assert.Same(before, proxy.Server.Store.Current);
        proxy.Change(config => config with { TrustedCountries = ["GB"] });
        var updated = proxy.Server.Store.Current;
        using var stale = await browser.PostAsJsonAsync("/api/test-site-access", body, ConfigJson.Options, Token);
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
        Assert.Same(updated, proxy.Server.Store.Current);
        Assert.Empty(backend.Requests);
    }

    [Fact]
    public async Task The_access_test_agrees_with_what_really_happens()
    {
        await using var one = await TestBackend.StartAsync();
        await using var two = await TestBackend.StartAsync();
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(
            TestProxy.Site("intranet", one.Address, two.Address), TestProxy.Site("app", one.Address) with { Hosts = ["intranet.example.com"], Path = "/app" }) with
        {
            AllowedClients = ["127.0.0.1", "127.0.0.2"],
            Rules =
            [
                new() { Name = "Two may", Action = RuleAction.Allow, Clients = ["127.0.0.2"], Paths = ["/admin"] },
                new() { Name = "No admin", Paths = ["/admin", "*.bak"] },
                new() { Name = "Not on two", Servers = [two.Address], Paths = ["/half"] },
                new() { Name = "App closed", Sites = ["app"], Clients = ["127.0.0.1"] },
            ],
        });
        using var browser = await SignInAsync(proxy);
        foreach (var client in new[] { "127.0.0.1", "127.0.0.2", "127.0.0.3" })
        {
            using var visitor = proxy.Client(from: client);
            foreach (var url in new[] { "intranet.example.com/", "intranet.example.com/admin/x", "intranet.example.com/a.bak", "intranet.example.com/half", "intranet.example.com/app/", "other.example.com/" })
            {
                var answer = await PostAsync(browser, "/api/test-access", new { client, url });
                bool allowed;
                try
                {
                    using var response = await visitor.GetAsync(proxy.Url(url.Split('/')[0], url[url.IndexOf('/')..]), Token);
                    allowed = response.IsSuccessStatusCode;
                }
                catch (HttpRequestException)
                {
                    allowed = false;
                }

                Assert.Equal((client, url, allowed), (client, url, (bool)answer["allowed"]!));
            }
        }

        var message = (string?)(await PostAsync(browser, "/api/test-access", new { client = "127.0.0.1", url = "http://intranet.example.com/half" }))["message"];
        Assert.Equal($"No rule blocks it, but only on {one.Address}. It goes to the site \"intranet\".", message);
        Assert.StartsWith("Enter the client", (string?)(await PostAsync(browser, "/api/test-access", new { client = "nonsense", url = "x" }))["message"]);
    }

    [Fact]
    public async Task Certificates_are_listed_with_what_they_are_used_for()
    {
        using var certificates = new TestCertificates();
        var host = TestCertificates.UniqueName();
        var used = certificates.Add([host], daysLeft: 10, daysAgo: 300);
        var unused = certificates.Add([TestCertificates.UniqueName()]);
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", "http://127.0.0.1:1") with { Hosts = [host] }));
        using var browser = await SignInAsync(proxy);
        var items = (await GetAsync(browser, "/api/certificates"))["items"]!.AsArray();
        var first = items.Single(item => (string?)item!["thumbprint"] == used.Thumbprint)!;
        Assert.Equal([host], first["usedFor"]!.AsArray().Select(name => (string?)name));
        Assert.True((bool)first["soon"]!);
        Assert.Empty(items.Single(item => (string?)item!["thumbprint"] == unused.Thumbprint)!["usedFor"]!.AsArray());
        Assert.True(proxy.HasEvent($"The certificate for {host} expires on"));
    }
}
