using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Admin;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Tests;

public sealed class AccountTests
{
    private const string First = "the second administrator";
    private const string Second = "a replacement password";
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private static HttpClient Browser(TestProxy proxy) =>
        new(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{proxy.AdminPort}") };

    private static async Task SignInAsync(HttpClient client, string user = "admin", string password = TestProxy.Password)
    {
        using var result = await client.PostAsJsonAsync("/api/sign-in", new { name = user, password }, Token);
        result.EnsureSuccessStatusCode();
        var session = JsonNode.Parse(await result.Content.ReadAsStringAsync(Token))!;
        Assert.Equal(user.ToLowerInvariant(), (string?)session["name"]);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (string?)session["key"]);
    }

    private static IReadOnlyList<AdminAudit.DisplayEntry> History(TestProxy proxy) =>
        new AdminAudit(proxy.Server.Paths, TimeProvider.System, NullLogger<AdminAudit>.Instance).History().Items;

    [Fact]
    public async Task Sign_in_rejection_and_lockout_survive_a_failed_event_provider()
    {
        const string submitted = "private-fixture-value";
        using var success = EventObserver.Failing(AppEvents.SignedIn);
        using var failure = EventObserver.Failing(AppEvents.SignInFailed);
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(),
            configureLogging: logging => logging.AddProvider(success).AddProvider(failure));
        using var browser = Browser(proxy);
        for (var attempt = 1; attempt <= 5; attempt++)
        {
            using var result = await browser.PostAsJsonAsync("/api/sign-in", new { name = submitted, password = First }, Token);
            Assert.Equal(attempt < 5 ? HttpStatusCode.Unauthorized : HttpStatusCode.TooManyRequests, result.StatusCode);
        }

        await SignInAsync(browser);
        using var current = await browser.GetAsync("/api/accounts", Token);
        Assert.Equal(HttpStatusCode.OK, current.StatusCode);
        Assert.Equal(5, failure.Count);
        Assert.Equal(1, success.Count);
        var history = History(proxy);
        Assert.Equal("Signed in", history[0].Action);
        Assert.Equal(5, history.Count);
        Assert.All(history.Skip(1), item => Assert.Equal(("—", "Sign-in failed"), (item.Name, item.Action)));
        Assert.DoesNotContain(proxy.Server.Events.Latest, item => item.Message.Contains(submitted) ||
            item.Message.Contains(First) || item.Message.Contains(TestProxy.Password) ||
            item.Message.Contains(browser.DefaultRequestHeaders.Authorization!.Parameter!));
    }

    [Fact]
    public async Task Account_changes_commit_once_and_revoke_access_despite_a_failed_event_provider()
    {
        using var events = EventObserver.Failing(AppEvents.AccountChanged);
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(),
            configureLogging: logging => logging.AddProvider(events));
        using var owner = Browser(proxy);
        using var editor = Browser(proxy);
        await SignInAsync(owner);
        var accounts = new AdminAccounts(new AdminPassword(proxy.Server.Paths));
        using var created = await owner.PostAsJsonAsync("/api/accounts", new { name = "ops", password = First }, Token);
        Assert.Equal(HttpStatusCode.NoContent, created.StatusCode);
        Assert.Contains("ops", accounts.Names());
        await SignInAsync(editor, "ops", First);
        using var removed = await owner.DeleteAsync("/api/accounts/ops", Token);
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        Assert.DoesNotContain("ops", accounts.Names());
        using var expired = await editor.GetAsync("/api/accounts", Token);
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        Assert.Equal(2, events.Count);
        Assert.Equal(["Removed administrator ops", "Signed in", "Created administrator ops", "Signed in"],
            History(proxy).Select(item => item.Action));
        Assert.DoesNotContain(proxy.Server.Events.Latest, item => item.Message.Contains(First));
    }

    [Fact]
    public async Task Password_change_returns_a_working_replacement_session_despite_a_failed_event_provider()
    {
        using var events = EventObserver.Failing(AppEvents.PasswordChanged);
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(),
            configureLogging: logging => logging.AddProvider(events));
        using var owner = Browser(proxy);
        await SignInAsync(owner);
        using var result = await owner.PostAsJsonAsync("/api/password", new { current = TestProxy.Password, @new = Second }, Token);
        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        var key = (string)JsonNode.Parse(await result.Content.ReadAsStringAsync(Token))!["key"]!;
        using var expired = await owner.GetAsync("/api/accounts", Token);
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        owner.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", key);
        using var current = await owner.GetAsync("/api/accounts", Token);
        Assert.Equal(HttpStatusCode.OK, current.StatusCode);
        Assert.True(new AdminPassword(proxy.Server.Paths).Verify(Second));
        Assert.Equal(1, events.Count);
        Assert.Equal(["Changed own password", "Signed in"], History(proxy).Select(item => item.Action));
        Assert.DoesNotContain(proxy.Server.Events.Latest, item => item.Message.Contains(Second) ||
            item.Message.Contains(TestProxy.Password) || item.Message.Contains(key));
    }

    [Fact]
    public async Task A_damaged_account_file_is_preserved_and_only_the_operation_and_error_type_are_reported()
    {
        const string damaged = """{"demo":{"privateMarker":true}}""";
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig());
        using var owner = Browser(proxy);
        await SignInAsync(owner);
        var path = Path.Combine(proxy.Folder, "admin-accounts.json");
        File.WriteAllText(path, damaged);
        using var read = await owner.GetAsync("/api/accounts", Token);
        using var write = await owner.PostAsJsonAsync("/api/accounts", new { name = "private-name", password = First }, Token);
        Assert.Equal(HttpStatusCode.InternalServerError, read.StatusCode);
        Assert.Equal(HttpStatusCode.InternalServerError, write.StatusCode);
        Assert.Equal(damaged, File.ReadAllText(path));
        Assert.Equal("Signed in", Assert.Single(History(proxy)).Action);
        var messages = proxy.Server.Events.Latest.Select(item => item.Message).ToArray();
        Assert.Contains("Could not read admin accounts. Error type JsonException.", messages);
        Assert.Contains("Could not update admin accounts. Error type JsonException.", messages);
        Assert.DoesNotContain(messages, message => message.Contains("privateMarker") || message.Contains("private-name") ||
            message.Contains(First) || message.Contains(proxy.Folder));
    }

    [Fact]
    public async Task A_failed_password_write_keeps_the_old_session_and_error_response_even_if_logging_fails()
    {
        using var errors = EventObserver.Failing(default);
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(), configureLogging: logging =>
            logging.AddProvider(errors).AddFilter<EventObserver>((category, _) => category == typeof(AccountApi).FullName));
        using var owner = Browser(proxy);
        await SignInAsync(owner);
        var password = new AdminPassword(proxy.Server.Paths);
        var before = password.Stamp;
        Directory.CreateDirectory(proxy.Server.Paths.Password + ".new");
        using var result = await owner.PostAsJsonAsync("/api/password", new { current = TestProxy.Password, @new = Second }, Token);
        Assert.Equal(HttpStatusCode.InternalServerError, result.StatusCode);
        Assert.Contains("The change could not be saved.", await result.Content.ReadAsStringAsync(Token));
        Assert.Equal(1, errors.Count);
        Assert.Equal(before, password.Stamp);
        using var current = await owner.GetAsync("/api/accounts", Token);
        Assert.Equal(HttpStatusCode.OK, current.StatusCode);
        Assert.Equal("Signed in", Assert.Single(History(proxy)).Action);
        Assert.DoesNotContain(proxy.Server.Events.Latest, item => item.Id == AppEvents.PasswordChanged.Id ||
            item.Message.Contains(proxy.Folder) || item.Message.Contains(Second));
    }

    [Fact]
    public async Task Only_operator_activity_extends_the_idle_timeout_and_it_cannot_revive_an_expired_session()
    {
        var clock = new ManualTime("2026-03-10T12:00:00Z");
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(), clock);
        using var idle = Browser(proxy);
        using var active = Browser(proxy);
        await SignInAsync(idle);
        await SignInAsync(active);

        clock.Now += TimeSpan.FromMinutes(35);
        foreach (var path in new[] { "/api/live?after=0", "/api/config", "/api/events", "/api/certificates" })
        {
            using var response = await idle.GetAsync(path, Token);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
        active.DefaultRequestHeaders.Add("X-HyProxy-Activity", "1");
        Assert.Equal(HttpStatusCode.OK, (await active.GetAsync("/api/live", Token)).StatusCode);
        active.DefaultRequestHeaders.Remove("X-HyProxy-Activity");

        clock.Now += TimeSpan.FromMinutes(26);
        Assert.Equal(HttpStatusCode.Unauthorized, (await idle.GetAsync("/api/live", Token)).StatusCode);
        using var action = await active.PostAsJsonAsync("/api/test-access", new { client = "127.0.0.1", url = "https://office.example/" }, Token);
        action.EnsureSuccessStatusCode();
        clock.Now += TimeSpan.FromMinutes(35);
        Assert.Equal(HttpStatusCode.OK, (await active.GetAsync("/api/live", Token)).StatusCode);

        clock.Now += TimeSpan.FromMinutes(25);
        active.DefaultRequestHeaders.Add("X-HyProxy-Activity", "1");
        Assert.Equal(HttpStatusCode.Unauthorized, (await active.GetAsync("/api/live", Token)).StatusCode);
    }

    [Fact]
    public async Task Only_the_owner_can_manage_administrators_and_removal_revokes_sessions()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var owner = Browser(proxy);
        using var editor = Browser(proxy);
        var data = new { name = "Operator", password = First };
        Assert.Equal(HttpStatusCode.Unauthorized, (await owner.GetAsync("/api/accounts", Token)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await owner.PostAsJsonAsync("/api/accounts", data, Token)).StatusCode);
        await SignInAsync(owner);
        Assert.Equal(HttpStatusCode.BadRequest, (await owner.DeleteAsync("/api/accounts/ADMIN", Token)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await owner.PostAsJsonAsync("/api/accounts", new { name = "ops", password = "short" }, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await owner.PostAsJsonAsync("/api/accounts", data, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await owner.PostAsJsonAsync("/api/accounts", new { name = "operator", password = Second }, Token)).StatusCode);

        await SignInAsync(editor, "OPERATOR", First);
        Assert.Equal(HttpStatusCode.Forbidden, (await editor.PostAsJsonAsync("/api/accounts", data, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await editor.DeleteAsync("/api/accounts/operator", Token)).StatusCode);
        var config = JsonNode.Parse(await editor.GetStringAsync("/api/config", Token))!;
        config["config"]!["log"]!["keepDays"] = 15;
        using var saved = await editor.PutAsJsonAsync("/api/config", new { config = config["config"], basedOn = config["version"] }, Token);
        saved.EnsureSuccessStatusCode();
        Assert.Equal(15, proxy.Server.Store.Current.Config.Log.KeepDays);
        Assert.Equal(HttpStatusCode.NoContent, (await owner.DeleteAsync("/api/accounts/operator", Token)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await editor.GetAsync("/api/config", Token)).StatusCode);
        var history = await owner.GetStringAsync("/api/accounts", Token);
        Assert.Contains("Removed administrator operator", history);
        Assert.Contains(JsonNode.Parse(history)!["audit"]!["items"]!.AsArray(),
            item => (string?)item!["name"] == "operator" && (string?)item["action"] == "Saved settings");
        Assert.DoesNotContain(First, history);
        Assert.DoesNotContain(editor.DefaultRequestHeaders.Authorization!.Parameter!, history);
        Assert.DoesNotContain("salt", history);
        Assert.DoesNotContain("hash", history);

        var events = proxy.Server.Events.Latest;
        Assert.Equal(2, events.Count(item => item.Id == AppEvents.AccountChanged.Id));
        var change = Assert.Single(events, item => item.Id == AppEvents.SettingsCommitted.Id);
        Assert.Contains("operator", change.Message);
        Assert.DoesNotContain(events, item => item.Message.Contains(First) || item.Message.Contains(Second) ||
            item.Message.Contains(editor.DefaultRequestHeaders.Authorization!.Parameter!));
    }

    [Fact]
    public async Task An_unreadable_audit_emits_one_redacted_alert_and_failed_sign_in_never_logs_the_name()
    {
        const string sensitive = "private-fixture-value";
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(), prepare: folder =>
            File.WriteAllText(Path.Combine(folder.FullName, "admin-audit.json"), """[{"private-fixture-value":0}]"""));
        using var browser = Browser(proxy);
        using var failure = await browser.PostAsJsonAsync("/api/sign-in", new { name = sensitive, password = First }, Token);
        Assert.Equal(HttpStatusCode.Unauthorized, failure.StatusCode);
        await SignInAsync(browser);
        var history = JsonNode.Parse(await browser.GetStringAsync("/api/accounts", Token))!;
        Assert.NotNull(history["audit"]!["problem"]);
        var events = proxy.Server.Events.Latest;
        Assert.Single(events, item => item.Id == AppEvents.AuditFailed.Id);
        Assert.Single(events, item => item.Id == AppEvents.SignInFailed.Id);
        Assert.DoesNotContain(events, item => item.Message.Contains(sensitive) || item.Message.Contains(First));
    }

    [Theory]
    [InlineData("[unreadable")]
    [InlineData("[null]")]
    [InlineData("[{}]")]
    [InlineData("""[{"time":"2025-02-01T08:00:00Z","name":"operator"}]""")]
    [InlineData("""[{"time":"2025-02-01T08:00:00Z","action":"Signed in"}]""")]
    [InlineData("""[{"name":"operator","action":"Signed in"}]""")]
    [InlineData("""[{"time":"2025-02-01T08:00:00Z","name":"operator","action":"Saved settings","wafChanges":[null]}]""")]
    [InlineData("""[{"time":"2025-02-01T08:00:00Z","name":"operator","action":"Saved settings","countryChanges":[{}]}]""")]
    public async Task A_damaged_audit_allows_sign_in_and_saves_without_overwriting_history(string content)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(content);
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(), prepare: folder =>
            File.WriteAllBytes(Path.Combine(folder.FullName, "admin-audit.json"), bytes));
        using var browser = Browser(proxy);
        await SignInAsync(browser);

        async Task CheckHistory()
        {
            var audit = (await browser.GetFromJsonAsync<JsonObject>("/api/accounts", Token))!["audit"]!;
            Assert.NotNull(audit["problem"]);
            Assert.Empty(audit["items"]!.AsArray());
            Assert.Equal(bytes, await File.ReadAllBytesAsync(Path.Combine(proxy.Folder, "admin-audit.json"), Token));
            Assert.Single(proxy.Server.Events.Latest, item => item.Id == AppEvents.AuditFailed.Id);
        }

        await CheckHistory();
        var current = proxy.Server.Store.Current;
        var config = current.Config with { Log = current.Config.Log with { KeepDays = 29 } };
        using var saved = await browser.PutAsJsonAsync("/api/config", new { config, basedOn = current.Version }, ConfigJson.Options, Token);
        saved.EnsureSuccessStatusCode();
        Assert.Equal(29, proxy.Server.Store.Current.Config.Log.KeepDays);
        await CheckHistory();
    }

    [Fact]
    public async Task The_audit_orders_overlapping_saves_by_commit_even_when_the_first_notification_stalls()
    {
        var clock = new ManualTime("2026-03-10T12:00:00Z");
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(), clock);
        using var browser = Browser(proxy);
        await SignInAsync(browser);
        var store = proxy.Server.Store;
        var first = store.Current;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        store.Changed += snapshot =>
        {
            if (snapshot.Config.Log.KeepDays == 29)
            {
                entered.TrySetResult();
                release.Wait(TimeSpan.FromSeconds(30), Token);
            }
        };

        Task<HttpResponseMessage> Save(ConfigSnapshot from, int days)
        {
            var config = from.Config with { Log = from.Config.Log with { KeepDays = days } };
            return browser.PutAsJsonAsync("/api/config", new { config, basedOn = from.Version }, ConfigJson.Options, Token);
        }

        var firstTime = clock.Now;
        var earlier = Save(first, 29);
        ConfigSnapshot middle;
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(15), Token);
            middle = store.Current;
            clock.Now += TimeSpan.FromMinutes(1);
            using var export = await browser.GetAsync("/api/config/export", Token);
            export.EnsureSuccessStatusCode();
            using var later = await Save(middle, 28).WaitAsync(TimeSpan.FromSeconds(15), Token);
            later.EnsureSuccessStatusCode();
            Assert.False(earlier.IsCompleted);
        }
        finally
        {
            release.Set();
        }

        using var result = await earlier;
        result.EnsureSuccessStatusCode();
        var rows = (await browser.GetFromJsonAsync<JsonObject>("/api/accounts", Token))!["audit"]!["items"]!.AsArray();
        Assert.Equal(["Saved settings", "Prepared settings export", "Saved settings", "Signed in"],
            rows.Select(row => (string?)row!["action"]));
        Assert.Equal($"Version {middle.Version} → {store.Current.Version} · Logging fields (1)", (string?)rows[0]!["details"]);
        Assert.Equal($"Version {middle.Version}", (string?)rows[1]!["details"]);
        Assert.Equal($"Version {first.Version} → {middle.Version} · Logging fields (1)", (string?)rows[2]!["details"]);
        Assert.Equal(firstTime, rows[2]!["time"]!.GetValue<DateTimeOffset>());

        var disk = await File.ReadAllTextAsync(Path.Combine(proxy.Folder, "admin-audit.json"), Token);
        Assert.DoesNotContain("sequence", disk, StringComparison.OrdinalIgnoreCase);
        var reopened = new AdminAudit(proxy.Server.Paths, clock, NullLogger<AdminAudit>.Instance).History();
        Assert.Null(reopened.Problem);
        Assert.Equal(rows.Select(row => (string?)row!["details"]), reopened.Items.Select(item => item.Details));
    }

    [Fact]
    public async Task Named_password_change_is_scoped_to_one_account_and_survives_a_restart()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        using var owner = Browser(proxy);
        using var editor = Browser(proxy);
        await SignInAsync(owner);
        using var added = await owner.PostAsJsonAsync("/api/accounts", new { name = "ops", password = First }, Token);
        added.EnsureSuccessStatusCode();
        await SignInAsync(editor, "ops", First);
        using var change = await editor.PostAsJsonAsync("/api/password", new { current = First, @new = Second }, Token);
        change.EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Unauthorized, (await editor.GetAsync("/api/accounts", Token)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await owner.GetAsync("/api/accounts", Token)).StatusCode);
        editor.DefaultRequestHeaders.Authorization = null;
        await SignInAsync(editor, "ops", Second);
        await proxy.StopAsync();

        var paths = proxy.Server.Paths;
        var original = new AdminPassword(paths);
        Assert.True(original.Verify(TestProxy.Password));
        var restarted = new AdminSessions(original, TimeProvider.System);
        Assert.Null((await restarted.SignInAsync(First, "ops")).Key);
        Assert.NotNull((await restarted.SignInAsync(Second, "ops")).Key);
        var contents = File.ReadAllText(Path.Combine(paths.Data, "admin-accounts.json"));
        Assert.DoesNotContain(Second, contents);
        Assert.DoesNotContain(First, contents);
        Assert.DoesNotContain("ops", File.ReadAllText(paths.Config));
    }

    [Fact]
    public void Audit_history_survives_restart_and_keeps_only_the_latest_two_hundred_entries()
    {
        using var folder = new TestFolder();
        AdminAudit Open() => new(folder.Paths, TimeProvider.System, NullLogger<AdminAudit>.Instance);
        var audit = Open();
        for (var i = 0; i <= 200; i++)
        {
            audit.Record("ops", $"Action {i}");
        }

        var history = Open().History().Items;
        Assert.Equal(200, history.Count);
        Assert.Equal("Action 200", history[0].Action);
        Assert.Equal("Action 1", history[^1].Action);
    }
}
