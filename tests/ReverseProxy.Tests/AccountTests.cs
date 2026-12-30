using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Admin;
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
