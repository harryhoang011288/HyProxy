using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using ReverseProxy.Access;
using ReverseProxy.Admin;
using ReverseProxy.Config;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

/// <summary>Runs the real program in a process of its own.</summary>
public sealed class CommandLineTests : IDisposable
{
    private readonly TestFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    private async Task<(int Code, string Output, string Error)> RunAsync(string arguments, string? input = null)
    {
        var program = Path.ChangeExtension(typeof(ConfigStore).Assembly.Location, ".dll");
        using var process = Process.Start(new ProcessStartInfo("dotnet", $"\"{program}\" {arguments} --data \"{_folder.Path}\"")
        {
            StandardInputEncoding = new System.Text.UTF8Encoding(false),
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
        })!;
        await process.StandardInput.WriteAsync(input);
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(TestContext.Current.CancellationToken);
        return (process.ExitCode, await output, await error);
    }

    private static string Part(TrafficRecord record) => TrafficLog.Format(record);

    private (string Command, string File, string First, string Second, ProxyConfig Settings, TrafficRecord Reload) WriteOperationsSample()
    {
        var owner = new AdminPassword(_folder.Paths);
        owner.Set(TestProxy.Password);
        Assert.True(new AdminAccounts(owner).Add("operator-test", "only for this test"));
        const string server = "http://127.0.0.1:8123";
        var settings = new ProxyConfig
        {
            Sites = [TestProxy.Site("portal", server) with { RequestsPerMinute = 120 }, TestProxy.Site("mail", server)],
        };
        var bytes = ConfigJson.Write(settings);
        File.WriteAllBytes(_folder.Paths.Config, bytes);
        var plan = new
        {
            configSha256 = Convert.ToHexString(SHA256.HashData(bytes)),
            countrySha256 = CountryDatabase.Version.Sha256,
            administrators = new[] { "Operator-Test" },
            sites = new object[]
            {
                new { name = "portal", requestsPerMinute = 120, clientsPerAddress = 4, requestsPerClient = 30,
                    proxyCount = 2, groupCeiling = 240, maxReload503sPerMinute = 1 },
                new { name = "mail", requestsPerMinute = 0, clientsPerAddress = 1, requestsPerClient = 10,
                    proxyCount = 1, exception = "private-ticket", maxReload503sPerMinute = 0 },
            },
        };
        var file = Path.Combine(_folder.Path, "site plan.json");
        var original = JsonSerializer.Serialize(plan);
        File.WriteAllText(file, original);
        var logs = Directory.CreateDirectory(_folder.Paths.TrafficLogs).FullName;
        var first = Path.Combine(logs, "traffic-2026-12-29.csv");
        var second = Path.Combine(logs, "traffic-2026-12-29-2.csv");
        var time = new DateTimeOffset(2026, 12, 29, 12, 0, 1, TimeSpan.Zero);
        var reload = new TrafficRecord
        {
            Client = "127.0.0.2", Site = "portal", Time = time, Method = "GET", Path = "/private,example",
            Result = TrafficResult.Reloading, Status = 503,
        };
        File.WriteAllLines(first, [TrafficLog.Header, Part(reload),
            Part(reload with { Site = "mail", Result = TrafficResult.Forwarded, Server = server }),
            Part(reload with { Result = TrafficResult.Blocked, Status = 429, DenialReason = TrafficDenial.RateLimit })]);
        var later = reload with { Time = time.AddMinutes(1) };
        File.WriteAllLines(second, [TrafficLog.Header, Part(later)]);
        var command = $"review-operations --plan \"{file}\" --traffic \"{logs}\"";
        return (command, file, first, second, settings, reload);
    }

    [Fact]
    public async Task Operations_review_enforces_local_roster_quotas_and_reload_budgets_across_csv_parts()
    {
        var (command, file, _, second, settings, reload) = WriteOperationsSample();
        var original = File.ReadAllText(file);
        var time = reload.Time;
        var later = reload with { Time = time.AddMinutes(1) };
        var server = settings.Sites[0].Servers[0].Address;
        async Task<JsonNode> ReviewAsync(bool success)
        {
            var result = await RunAsync(command);
            Assert.True(result.Code == (success ? 0 : 1), result.Error);
            Assert.Empty(result.Error);
            Assert.DoesNotContain("operator-test", result.Output, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("private", result.Output);
            Assert.DoesNotContain("127.", result.Output);
            var report = JsonNode.Parse(result.Output)!;
            Assert.Equal(success, (bool)report["passed"]!);
            return report;
        }

        var results = (await ReviewAsync(true))["sites"]!;
        Assert.Equal(2, (int)results[0]!["reload503s"]!);
        Assert.Equal(1, (int)results[0]!["peakReload503sPerMinute"]!);
        Assert.Equal(120, (int)results[0]!["demand"]!);
        Assert.Equal(240, (int)results[0]!["groupLimit"]!);
        Assert.Equal(1, (int)results[0]!["throttled"]!);
        Assert.Equal(1, (int)results[1]!["backend503s"]!);
        Assert.True((bool)results[1]!["exception"]!);
        Assert.Null(results[1]!["groupLimit"]);

        // A different local offset can still mean the same UTC minute, even in another part.
        File.WriteAllLines(second, [TrafficLog.Header, Part(reload with
        {
            Time = time.AddSeconds(30).ToOffset(TimeSpan.FromHours(2)), Result = TrafficResult.ServerError,
            Detail = "Site settings changed during routing",
        })]);
        Assert.False((bool)(await ReviewAsync(false))["sites"]![0]!["withinBudget"]!);
        File.WriteAllLines(second, [TrafficLog.Header, Part(later with { Site = "" })]);
        Assert.Equal(1, (int)(await ReviewAsync(false))["unattributedReload503s"]!);
        File.Delete(second);

        var changed = JsonNode.Parse(original)!;
        changed["sites"]![0]!["clientsPerAddress"] = 5;
        File.WriteAllText(file, changed.ToJsonString());
        Assert.False((bool)(await ReviewAsync(false))["sites"]![0]!["capacityOk"]!);
        changed["sites"]![0]!["clientsPerAddress"] = 4;
        changed["sites"]![0]!["groupCeiling"] = 239;
        changed["countrySha256"] = new string('0', 64);
        changed["administrators"]![0] = "unexpected";
        File.WriteAllText(file, changed.ToJsonString());
        var drift = await ReviewAsync(false);
        Assert.False((bool)drift["sites"]![0]!["capacityOk"]!);
        Assert.False((bool)drift["countryMatches"]!);
        Assert.False((bool)drift["administratorsMatch"]!);
        Assert.Equal("rosterMismatch", (string?)drift["administratorProblem"]);

        changed["sites"]![1]!.AsObject().Remove("exception");
        File.WriteAllText(file, changed.ToJsonString());
        Assert.Contains("Invalid plan", (await RunAsync(command)).Error);
        File.WriteAllText(file, original);
        File.WriteAllLines(second, [TrafficLog.Header, Part(later).Replace("reloading", "private-typo")]);
        var invalid = await RunAsync(command);
        Assert.Equal((1, ""), (invalid.Code, invalid.Output));
        Assert.DoesNotContain("private", invalid.Error);
        File.Delete(second);
        File.Delete(_folder.Paths.Password);
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(settings with { Sites = [TestProxy.Site("portal", server), settings.Sites[1]] }));
        var different = await ReviewAsync(false);
        Assert.False((bool)different["configMatches"]!);
        Assert.False((bool)different["sites"]![0]!["quotaMatches"]!);
        Assert.False((bool)different["administratorsMatch"]!);
        Assert.Equal(2, (await RunAsync("review-operations")).Code);
    }

    [Fact]
    public async Task Operations_review_checks_both_credential_files_offline_and_reports_no_private_fields()
    {
        var (command, _, _, _, _, _) = WriteOperationsSample();
        var named = Path.Combine(_folder.Path, "admin-accounts.json");
        var owner = _folder.Paths.Password;
        var original = File.ReadAllText(owner);
        var previous = JsonNode.Parse(original)!;
        // Review accepts a historical work factor without deriving a key or attempting a sign-in.
        previous["iterations"] = 100_000;
        File.WriteAllText(owner, previous.ToJsonString());
        Assert.Equal(0, (await RunAsync(command)).Code);

        async Task CheckFailure(string reason)
        {
            var result = await RunAsync(command);
            Assert.Equal((1, ""), (result.Code, result.Error));
            var report = JsonNode.Parse(result.Output)!;
            Assert.False((bool)report["administratorsMatch"]!);
            Assert.Equal(reason, (string?)report["administratorProblem"]);
            Assert.DoesNotContain("private", result.Output);
            Assert.DoesNotContain("operator-test", result.Output);
            Assert.DoesNotContain(_folder.Path, result.Output);
        }

        previous["iterations"] = 0;
        File.WriteAllText(owner, previous.ToJsonString());
        await CheckFailure("ownerRecord");
        previous["iterations"] = 100_000;
        previous["hash"] = Convert.ToBase64String(new byte[31]);
        File.WriteAllText(owner, previous.ToJsonString());
        await CheckFailure("ownerRecord");
        File.WriteAllText(owner, original);
        var namedData = JsonNode.Parse(File.ReadAllText(named))!;
        namedData["operator-test"]!["salt"] = Convert.ToBase64String(new byte[15]);
        File.WriteAllText(named, namedData.ToJsonString());
        await CheckFailure("namedRecord");
        namedData["operator-test"]!["salt"] = "private-value";
        File.WriteAllText(named, namedData.ToJsonString());
        await CheckFailure("namedRecord");
        File.WriteAllText(named, """{"operator-test":{"private-field":"private-value"}}""");
        await CheckFailure("namedRecord");
        Assert.Contains("private-field", File.ReadAllText(named));
        Assert.False(File.Exists(Path.Combine(_folder.Path, "admin-audit.json")));
    }

    [Fact]
    public async Task Strict_operations_review_counts_repeated_requests_and_legacy_reloads_in_utc_minutes()
    {
        var (command, _, first, second, _, reload) = WriteOperationsSample();
        var last = reload with { Time = reload.Time.AddSeconds(58).AddMilliseconds(999) };
        var next = last with { Time = last.Time.AddMilliseconds(1).ToOffset(TimeSpan.FromHours(-4)),
            Result = TrafficResult.ServerError, Detail = "Site settings changed during routing" };
        var forwarded = reload with { Site = "mail", Result = TrafficResult.Forwarded, Server = "http://127.0.0.1:8123" };
        File.WriteAllLines(first, [TrafficLog.Header, Part(last), Part(forwarded), Part(forwarded),
            Part(reload with { Site = "", Result = TrafficResult.Refused, Status = 0 })]);
        File.WriteAllLines(second, [TrafficLog.Header, Part(next), Part(forwarded)]);
        File.Move(first, Path.Combine(_folder.Paths.TrafficLogs, "traffic-2026-12-29-10.csv"));
        var result = await RunAsync(command + " --strict-sample");
        Assert.Equal((0, ""), (result.Code, result.Error));
        var sites = JsonNode.Parse(result.Output)!["sites"]!;
        Assert.Equal(2, (int)sites[0]!["reload503s"]!);
        Assert.Equal(1, (int)sites[0]!["peakReload503sPerMinute"]!);
        Assert.Equal(3, (int)sites[1]!["backend503s"]!);
        Assert.Equal(2, (await RunAsync(command + " --strict-sample --strict-sample")).Code);
    }

    [Fact]
    public async Task Strict_operations_review_reports_ambiguous_parts_archives_and_unknown_sites_without_echoing_them()
    {
        var (command, _, first, second, _, reload) = WriteOperationsSample();
        async Task Rejected(string reason)
        {
            var result = await RunAsync(command + " --strict-sample");
            Assert.Equal((1, ""), (result.Code, result.Output));
            Assert.Contains(reason, result.Error);
            Assert.DoesNotContain("private", result.Error);
            Assert.DoesNotContain(_folder.Path, result.Error);
        }

        File.Copy(first, second, overwrite: true);
        await Rejected("ambiguous");
        File.Move(second, Path.Combine(_folder.Paths.TrafficLogs, "traffic-private-archive.csv"));
        await Rejected("noncanonical");
        Assert.Equal(1, (await RunAsync(command)).Code);
        File.Delete(first);
        Assert.Equal(0, (await RunAsync(command)).Code);
        File.Move(Path.Combine(_folder.Paths.TrafficLogs, "traffic-private-archive.csv"), first);
        File.WriteAllLines(second, [TrafficLog.Header, Part(reload with
        {
            Site = "private-name", Result = TrafficResult.Forwarded, Status = 200, Server = "http://127.0.0.1:8123",
        })]);
        await Rejected("unexpected site");
        Assert.Equal(0, (await RunAsync(command)).Code);
    }

    [Fact]
    public async Task Strict_operations_review_rejects_linked_sample_directories_and_parts()
    {
        var (command, _, _, second, _, _) = WriteOperationsSample();
        var linked = Path.Combine(_folder.Path, "private-alias");
        try
        {
            Directory.CreateSymbolicLink(linked, _folder.Paths.TrafficLogs);
            var directory = await RunAsync(command.Replace(_folder.Paths.TrafficLogs, linked) + " --strict-sample");
            Assert.Equal(1, directory.Code);
            Assert.Contains("unlinked traffic directory", directory.Error);
            Assert.DoesNotContain("private", directory.Error);
            File.Delete(second);
            File.CreateSymbolicLink(second, Path.Combine(_folder.Path, "private-missing.csv"));
            var part = await RunAsync(command + " --strict-sample");
            Assert.Equal(1, part.Code);
            Assert.Contains("linked entry", part.Error);
            Assert.DoesNotContain("private", part.Error);
        }
        catch (Exception ex) when (OperatingSystem.IsWindows() && ex.HResult == unchecked((int)0x80070522))
        {
            Assert.Skip("Creating symbolic links requires Windows Developer Mode or the symbolic link privilege.");
        }
    }

    [Fact]
    public async Task Verify_access_compares_observed_clients_and_decisions_for_every_site_without_echoing_traffic()
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.LoopbackConfig(TestProxy.Site("portal", backend.Address), TestProxy.Site("mail", backend.Address)) with
        {
            AllowedClients = ["127.0.0.0/8"],
            Rules = [new RuleConfig { Name = "Private, staff only", Clients = ["127.0.0.2"] }],
        };
        await using var proxy = await TestProxy.StartAsync(config, new ManualTime("2026-03-10T12:00:00Z"));
        using var visitor = proxy.Client();
        using var denied = proxy.Client("127.0.0.2");
        var cases = new JsonArray();
        foreach (var site in config.Sites)
        {
            var url = proxy.Url(site.Hosts[0], "/ready,check");
            foreach (var allowed in new[] { true, false })
            {
                var client = allowed ? "127.0.0.1" : "127.0.0.2";
                using var response = await (allowed ? visitor : denied).GetAsync(url, TestContext.Current.CancellationToken);
                Assert.Equal(allowed ? 200 : 403, (int)response.StatusCode);
                await proxy.LoggedAsync(row => row.Site == site.Name && row.Client == client);
                cases.Add(JsonSerializer.SerializeToNode(new { line = cases.Count + 2, site = site.Name, client, url, allowed }));
            }
        }
        await proxy.StopAsync();
        Assert.Equal(2, backend.Requests.Count);
        File.Copy(proxy.Server.Paths.Config, _folder.Paths.Config);
        var traffic = Assert.Single(Directory.GetFiles(proxy.Server.Paths.TrafficLogs, "traffic-*.csv"));
        var csv = File.ReadAllText(traffic);
        var file = Path.Combine(_folder.Path, "access cases.json");
        var command = $"verify-access --cases \"{file}\" --traffic \"{traffic}\"";
        File.WriteAllText(file, cases.ToJsonString());
        var result = await RunAsync(command);
        Assert.True(result.Code == 0, result.Error);
        var summary = JsonNode.Parse(result.Output)!;
        Assert.Equal((2, 4, 2, 2), ((int)summary["sites"]!, (int)summary["cases"]!, (int)summary["allowed"]!, (int)summary["denied"]!));
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(_folder.Paths.Config))), (string?)summary["configSha256"]);
        Assert.Equal(64, ((string)summary["countrySha256"]!).Length);
        Assert.DoesNotContain("127.", result.Output);
        Assert.DoesNotContain("ready", result.Output);
        Assert.Equal(csv, File.ReadAllText(traffic));

        async Task RejectAsync(string message)
        {
            var rejected = await RunAsync(command);
            Assert.Equal((1, ""), (rejected.Code, rejected.Output));
            Assert.Contains(message, rejected.Error);
            Assert.DoesNotContain("127.", rejected.Error);
            Assert.DoesNotContain("ready", rejected.Error);
        }

        // An upstream error, a throttle and a different destination cannot stand in for approved evidence.
        File.WriteAllText(traffic, csv.Replace(",403,blocked,", ",403,forwarded,"));
        await RejectAsync("proxy policy denial");
        File.WriteAllText(traffic, csv.Replace(",accessRule", ",rateLimit"));
        await RejectAsync("proxy policy denial");
        File.WriteAllText(traffic, csv.Replace("staff only", "old rule"));
        await RejectAsync("blocking rule");
        File.WriteAllText(traffic, csv.Replace(backend.Address, "http://127.0.0.1:1"));
        await RejectAsync("permitted destination");
        File.WriteAllText(traffic, csv);
        cases.RemoveAt(3);
        File.WriteAllText(file, cases.ToJsonString());
        await RejectAsync("Incomplete sites: 1");
        cases[0]!["client"] = "127.0.0.3";
        File.WriteAllText(file, cases.ToJsonString());
        await RejectAsync("direct client");
        cases[0]!["line"] = 3;
        File.WriteAllText(file, cases.ToJsonString());
        await RejectAsync("distinct traffic line");
        cases[0]!["line"] = 99;
        File.WriteAllText(file, cases.ToJsonString());
        await RejectAsync("Missing traffic line");
        cases[0]!.AsObject().Remove("allowed");
        File.WriteAllText(file, cases.ToJsonString());
        await RejectAsync("input format");
        Assert.Equal(2, (await RunAsync("verify-access")).Code);
    }

    [Theory]
    [InlineData(TrafficDenial.SiteCountry)]
    [InlineData(TrafficDenial.GlobalCountry)]
    [InlineData(TrafficDenial.AddressList)]
    public async Task Verify_access_distinguishes_site_and_pre_routing_denials(TrafficDenial reason)
    {
        // Addresses are looked up in the bundled data only. A reused connection can be denied before routing.
        const string server = "http://127.0.0.1:8123";
        var site = TestProxy.Site("portal", server) with
        {
            Hosts = ["büro.test"], RequireTrustedCountry = reason == TrafficDenial.SiteCountry, TrustedCountries = ["AU"],
        };
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(new ProxyConfig
        {
            AllowedClients = reason == TrafficDenial.AddressList ? ["1.0.0.1"] : ["1.0.0.1", "127.0.0.1"],
            RequireTrustedCountry = reason == TrafficDenial.GlobalCountry, TrustedCountries = ["AU"], Sites = [site],
        }));
        var allowed = new TrafficRecord
        {
            Time = DateTimeOffset.UtcNow, Client = "1.0.0.1", Country = "AU", Method = "GET", Scheme = "https",
            Host = "büro.test:443", Path = "/ready,check", Status = 200, Result = TrafficResult.Forwarded, Site = "portal", Server = server,
        };
        var denied = allowed with
        {
            Client = "127.0.0.1", Country = null, Status = 403, Site = reason == TrafficDenial.SiteCountry ? "portal" : "",
            Result = reason == TrafficDenial.AddressList ? TrafficResult.Refused : TrafficResult.Blocked, DenialReason = reason, Server = "",
        };
        var file = Path.Combine(_folder.Path, "cases.json");
        var csv = Path.Combine(_folder.Path, "traffic.csv");
        File.WriteAllText(file, """
            [
              {"line":4,"site":"portal","client":"127.0.0.1","url":"https://xn--bro-hoa.test/ready%2Ccheck","allowed":false},
              {"line":2,"site":"portal","client":"1.0.0.1","url":"https://xn--bro-hoa.test/ready%2Ccheck","allowed":true}
            ]
            """);
        File.WriteAllLines(csv, [TrafficLog.Header, TrafficLog.Format(allowed), "unrelated", TrafficLog.Format(denied)]);
        var command = $"verify-access --cases \"{file}\" --traffic \"{csv}\"";
        var result = await RunAsync(command);
        Assert.True(result.Code == 0, result.Error);
        File.WriteAllLines(csv, [TrafficLog.Header, TrafficLog.Format(allowed), "unrelated", TrafficLog.Format(denied with { Country = "AU" })]);
        Assert.Equal(1, (await RunAsync(command)).Code);
    }

    [Fact]
    public async Task Country_database_updates_verify_before_replacement_and_can_be_reset()
    {
        var original = await RunAsync("country-db");
        Assert.Equal(0, original.Code);
        var metadata = JsonNode.Parse(original.Output)!;
        Assert.Equal("Bundled", (string?)metadata["source"]);
        var sha = metadata["sha256"]!.GetValue<string>();
        var path = Path.Combine(_folder.Path, "candidate data.mmdb");
        var command = $"country-db --file \"{path}\"";
        Assert.Equal(2, (await RunAsync(command)).Code);
        Assert.Equal(2, (await RunAsync(command + " --sha256 not-hex")).Code);
        using (var bundled = typeof(ConfigStore).Assembly.GetManifestResourceStream("user-country.mmdb")!)
        using (var destination = File.Create(path))
        {
            await bundled.CopyToAsync(destination, TestContext.Current.CancellationToken);
        }

        var success = await RunAsync(command + " --sha256 " + sha.ToUpperInvariant());
        Assert.True(success.Code == 0, success.Error);
        Assert.Contains("Restart", success.Output);
        var installed = await RunAsync("country-db");
        Assert.Equal(0, installed.Code);
        Assert.Contains("Local update", installed.Output);
        Assert.Contains(sha, installed.Output);
        Assert.False(File.Exists(_folder.Paths.Config));
        var invalid = "invalid MMDB"u8.ToArray();
        File.WriteAllBytes(path, invalid);
        var mismatch = await RunAsync(command + " --sha256 " + sha);
        Assert.Equal(1, mismatch.Code);
        Assert.Contains("does not match", mismatch.Error);
        var malformed = await RunAsync(command + " --sha256 " + Convert.ToHexString(SHA256.HashData(invalid)));
        Assert.Equal(1, malformed.Code);
        Assert.Contains("Cannot use", malformed.Error);
        Assert.Equal(installed.Output, (await RunAsync("country-db")).Output);

        var package = Path.Combine(_folder.Path, "country-db.bin");
        using (var stream = File.OpenWrite(package))
        {
            stream.WriteByte(0);
            stream.SetLength(64);
        }

        var corrupted = await RunAsync("country-db");
        Assert.Equal(1, corrupted.Code);
        Assert.Contains("could not be verified", corrupted.Output);
        Assert.Equal(0, (await RunAsync("country-db-reset")).Code);
        Assert.Equal(original.Output, (await RunAsync("country-db")).Output);
    }

    [Fact]
    public async Task Init_writes_the_first_config_and_never_overwrites_it()
    {
        Assert.Equal(0, (await RunAsync("init --allow \"10.0.0.0/8, 192.168.1.20\" --http-port 8080 --https-port 0 --admin-port 9901 --address 10.0.0.5")).Code);
        Assert.True(ConfigJson.TryRead(File.ReadAllBytes(_folder.Paths.Config), out var config, out _));
        Assert.Equal(["127.0.0.1", "::1", "10.0.0.0/8", "192.168.1.20"], config.AllowedClients);
        Assert.Equal(new ListenSettings { Address = "10.0.0.5", HttpPort = 8080, HttpsPort = null, AdminPort = 9901 }, config.Listen);

        var before = File.ReadAllText(_folder.Paths.Config);
        var again = await RunAsync("init --http-port 1234");
        Assert.Equal(0, again.Code);
        Assert.Contains("stays as it is", again.Output);
        Assert.Equal(before, File.ReadAllText(_folder.Paths.Config));
    }

    [Fact]
    public async Task Init_refuses_to_replace_missing_settings_with_defaults_on_an_existing_installation()
    {
        File.WriteAllText(_folder.Paths.LastGoodConfig, """{"listen":{"httpPort":8081}}""");
        var result = await RunAsync("init");
        Assert.Equal(1, result.Code);
        Assert.Contains("Restore", result.Error);
        Assert.False(File.Exists(_folder.Paths.Config));
        Assert.Contains("8081", File.ReadAllText(_folder.Paths.LastGoodConfig));

        Directory.CreateDirectory(_folder.Paths.Backups);
        File.Delete(_folder.Paths.LastGoodConfig);
        Assert.Equal(1, (await RunAsync("init")).Code);
        Assert.False(File.Exists(_folder.Paths.Config));
    }

    [Theory]
    [InlineData("init --allow 10.0.0", "allowedClients[2]")]
    [InlineData("init --http-port abc", "listen.httpPort")]
    [InlineData("init --address 10.0.0.0/8", "listen.address")]
    public async Task Init_explains_mistakes_and_writes_nothing(string arguments, string expected)
    {
        var result = await RunAsync(arguments);
        Assert.Equal(1, result.Code);
        Assert.Contains(expected, result.Error);
        Assert.False(File.Exists(_folder.Paths.Config));
    }

    [Fact]
    public async Task Check_finds_mistakes_in_the_config()
    {
        Assert.Equal(1, (await RunAsync("check")).Code);
        File.WriteAllText(_folder.Paths.Config, "{}");
        Assert.Equal(0, (await RunAsync("check")).Code);
        File.WriteAllText(_folder.Paths.Config, """{ "sites": [{ "name": "x" }] }""");
        var result = await RunAsync("check");
        Assert.Equal(1, result.Code);
        Assert.Contains("sites[0].hosts", result.Error);
    }

    [Theory]
    [InlineData("""{"rules":[{"name":"Office","action":"block,allow"}]}""", "rules[0].action")]
    [InlineData("""
        {"sites":[{"name":"Portal","hosts":["portal.example.com"],
            "servers":[{"address":"http://127.0.0.1:18080"}],"loadBalancing":"leastBusy,firstAvailable"}]}
        """, "sites[0].loadBalancing")]
    public async Task Check_and_show_reject_combined_choices_with_the_same_field_error(string invalid, string field)
    {
        File.WriteAllText(_folder.Paths.Config, invalid);
        foreach (var command in new[] { "check", "show" })
        {
            var result = await RunAsync(command);
            Assert.Equal((1, ""), (result.Code, result.Output));
            Assert.Contains(field, result.Error);
        }
    }

    [Fact]
    public async Task Show_prints_plain_json_for_scripts()
    {
        File.WriteAllText(_folder.Paths.Config, """
            {
              // The installer's PowerShell can't read comments, so this command leaves them out.
              "listen": { "address": "10.0.0.5", "httpsPort": 0, },
              "rules": [{ "name": "“Büro” only", "action": "allow" }],
            }
            """);
        var result = await RunAsync("show");
        Assert.Equal(0, result.Code);
        Assert.True(System.Text.Ascii.IsValid(result.Output)); // Survives any console character set.
        var config = JsonNode.Parse(result.Output)!; // Fails on comments and trailing commas.
        Assert.Equal("“Büro” only", (string?)config["rules"]![0]!["name"]);
        var listen = config["listen"]!;
        Assert.Equal(("10.0.0.5", 80, null, 9900), ((string?)listen["address"], (int?)listen["httpPort"], (int?)listen["httpsPort"], (int?)listen["adminPort"]));

        File.WriteAllText(_folder.Paths.Config, "{ \"nonsense\": 1 }");
        result = await RunAsync("show");
        Assert.Equal((1, ""), (result.Code, result.Output));
        Assert.Contains("nonsense", result.Error);
    }

    [Fact]
    public async Task The_password_can_be_set_by_a_script()
    {
        Assert.Equal(1, (await RunAsync("set-password", "short\n")).Code);
        Assert.False(new AdminPassword(_folder.Paths).IsSet);
        Assert.Equal(0, (await RunAsync("set-password", "Grüße an alle 123\r\n")).Code);
        Assert.True(new AdminPassword(_folder.Paths).Verify("Grüße an alle 123"));
    }

    [Theory]
    [InlineData("start")]
    [InlineData("init --allow")]
    [InlineData("--port 80")]
    public async Task Unknown_input_shows_the_help(string arguments)
    {
        // Appending --data gives "--allow" a value in the second case, which then isn't an address.
        var result = await RunAsync(arguments);
        Assert.NotEqual(0, result.Code);
        Assert.NotEmpty(result.Error);
    }
}
