using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Tests;

public sealed class SyncHealthTests : IDisposable
{
    private readonly TestFolder _shared = new();
    private readonly TestFolder _source = new();
    private readonly TestFolder _edge = new();
    private readonly ManualTime _clock = new("2026-03-10T12:00:00Z");
    private readonly EventBuffer _events;
    private readonly ConfigSync _publish;
    private readonly ConfigSync _follow;
    private readonly ConfigStore _publisher;
    private readonly ConfigStore _follower;
    private string Heartbeat => Path.Combine(_shared.Path, "hyproxy.heartbeat.json");
    private string Settings => Path.Combine(_shared.Path, "hyproxy.settings.json");

    public SyncHealthTests()
    {
        File.WriteAllText(_source.Paths.Config, """{"listen":{"httpPort":8050},"allowedClients":["192.0.2.1"]}""");
        File.WriteAllText(_edge.Paths.Config, """{"listen":{"httpPort":8060}}""");
        var log = NullLogger<ConfigStore>.Instance;
        _events = new EventBuffer(_clock);
        _publish = new ConfigSync("publisher", _shared.Path, log, _clock);
        _follow = new ConfigSync("follower", _shared.Path, _events.CreateLogger("ReverseProxy.Config"), _clock);
        _publisher = new ConfigStore(_source.Paths, log, _publish);
        _follower = new ConfigStore(_edge.Paths, log, _follow);
    }

    private void Publish() => _publish.Check(_publisher, CancellationToken.None);
    private void Follow() => _follow.Check(_follower, CancellationToken.None);
    private void Events(params int[] ids) => Assert.Equal(ids, _events.Latest.Reverse().Select(item => item.Id));

    [Fact]
    public void A_stopped_publisher_is_detected_while_files_are_readable_and_recovery_matches_the_new_export()
    {
        Publish();
        Follow();
        Events();
        var current = _follower.Current;
        var stamp = _clock.Now;
        Assert.Equal(stamp, _follow.Status.PublisherHeartbeatUtc);
        Assert.DoesNotContain("192.0.2.1", File.ReadAllText(Heartbeat));
        _clock.Now = stamp.AddSeconds(9);
        Publish();
        Assert.Equal(stamp, _publish.Status.PublisherHeartbeatUtc);
        _clock.Now = stamp.AddSeconds(10);
        Publish();
        Follow();
        Assert.Equal(_clock.Now, _follow.Status.PublisherHeartbeatUtc);

        // A stopped publisher leaves an indefinitely readable, valid export.
        _clock.Now = stamp.AddSeconds(40);
        Follow();
        Assert.Null(_follow.Status.PublisherProblem);
        _clock.Now = stamp.AddSeconds(41);
        Follow();
        Follow();
        Assert.Contains("30 seconds", _follow.Status.PublisherProblem);
        Assert.Null(_follow.Status.Problem);
        Assert.True(_follow.Status.CountryDatabaseVerified);
        Assert.Same(current, _follower.Current);
        Events(122);

        Assert.Empty(_publisher.Import("""{"allowedClients":["192.0.2.2"]}""", _publisher.Current.Version).Problems);
        Publish();
        Follow();
        Follow();
        Assert.Null(_follow.Status.PublisherProblem);
        Assert.Equal(_clock.Now, _follow.Status.PublisherHeartbeatUtc);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(_publisher.Export())), _follow.Status.SettingsSha256);
        Assert.Equal(_publish.Status.SettingsSha256, _follow.Status.SettingsSha256);
        Assert.Equal(["192.0.2.2"], _follower.Current.Config.AllowedClients);
        Assert.Equal(8060, _follower.Current.Config.Listen.HttpPort);
        Assert.NotEqual(_publisher.Current.Version, _follower.Current.Version);
        Events(122, 123);
    }

    [Theory]
    [InlineData("settingsSha256")]
    [InlineData("databaseSha256")]
    [InlineData("future")]
    [InlineData("missing")]
    [InlineData("malformed")]
    public void An_unverifiable_heartbeat_neither_blocks_a_valid_export_nor_reports_success(string fault)
    {
        Publish();
        Follow();
        var stamp = _clock.Now;
        _clock.Now = stamp.AddSeconds(2);
        Assert.Empty(_publisher.Import("""{"allowedClients":["192.0.2.3"]}""", _publisher.Current.Version).Problems);
        Publish();
        var good = File.ReadAllText(Heartbeat);
        var node = JsonNode.Parse(good)!;
        switch (fault)
        {
            case "missing":
                File.Delete(Heartbeat);
                break;
            case "malformed":
                File.WriteAllText(Heartbeat, "damaged");
                break;
            case "future":
                node["publishedUtc"] = _clock.Now.AddSeconds(6);
                File.WriteAllText(Heartbeat, node.ToJsonString());
                break;
            default:
                node["export"]![fault] = new string('0', 64);
                File.WriteAllText(Heartbeat, node.ToJsonString());
                break;
        }

        Follow();
        Follow();
        Assert.Null(_follow.Status.Problem);
        Assert.NotNull(_follow.Status.PublisherProblem);
        Assert.Equal(stamp, _follow.Status.PublisherHeartbeatUtc);
        Assert.True(_follow.Status.CountryDatabaseVerified);
        Assert.Equal(["192.0.2.3"], _follower.Current.Config.AllowedClients);
        Events(122);
        File.WriteAllText(Heartbeat, good);
        Follow();
        Assert.Equal(_clock.Now, _follow.Status.PublisherHeartbeatUtc);
        Assert.Null(_follow.Status.PublisherProblem);
        Events(122, 123);
    }

    [Fact]
    public void A_stalled_poll_and_a_failed_read_have_independent_alerts_and_recoveries()
    {
        Publish();
        Follow();
        var old = _follower.Current;
        _clock.Now = _clock.Now.AddSeconds(31);
        _follow.CheckHeartbeatAge();
        _follow.CheckHeartbeatAge();
        Events(122);

        File.Delete(Settings);
        Follow();
        Follow();
        Assert.NotNull(_follow.Status.Problem);
        Assert.Same(old, _follower.Current);
        Events(122, 124);
        File.WriteAllBytes(Settings, _publisher.Export());
        Follow();
        Assert.Null(_follow.Status.Problem);
        Assert.NotNull(_follow.Status.PublisherProblem);
        Events(122, 124, 125);
        Publish();
        Follow();
        Events(122, 124, 125, 123);
    }

    [Fact]
    public void Invalid_local_settings_and_failed_publication_do_not_renew_the_heartbeat()
    {
        Publish();
        var stamp = File.ReadAllText(Heartbeat);
        _clock.Now = _clock.Now.AddSeconds(31);
        File.WriteAllText(_source.Paths.Config, "{broken");
        _publisher.LookForChanges();
        Publish();
        Assert.NotNull(_publish.Status.Problem);
        Assert.Equal(stamp, File.ReadAllText(Heartbeat));
        Assert.Empty(_publisher.Import("""{"allowedClients":["192.0.2.4"]}""", _publisher.Current.Version).Problems);
        var blocked = Directory.CreateDirectory(Settings + ".new");
        Publish();
        Assert.NotNull(_publish.Status.Problem);
        Assert.Equal(stamp, File.ReadAllText(Heartbeat));
        blocked.Delete();
        Publish();
        Assert.Null(_publish.Status.Problem);
        Assert.Equal(_clock.Now, _publish.Status.PublisherHeartbeatUtc);
    }

    [Fact]
    public void A_failed_heartbeat_write_and_a_legacy_manifest_are_visible_without_disabling_sync()
    {
        var blocked = Directory.CreateDirectory(Heartbeat + ".new");
        Publish();
        Assert.Null(_publish.Status.Problem);
        Assert.NotNull(_publish.Status.PublisherProblem);
        Assert.False(File.Exists(Heartbeat));
        Follow();
        Assert.Null(_follow.Status.Problem);
        Assert.NotNull(_follow.Status.PublisherProblem);
        blocked.Delete();
        Publish();
        Assert.Null(_publish.Status.PublisherProblem);

        File.Delete(Path.Combine(_shared.Path, "hyproxy.country.json"));
        Follow();
        Assert.Null(_follow.Status.Problem);
        Assert.False(_follow.Status.CountryDatabaseVerified);
        Assert.Contains("without a country database manifest", _follow.Status.PublisherProblem);
        Events(122);
        Publish();
        Follow();
        Events(122, 123);
    }

    public void Dispose()
    {
        _follower.Dispose();
        _publisher.Dispose();
        _follow.Dispose();
        _publish.Dispose();
        _events.Dispose();
        _edge.Dispose();
        _source.Dispose();
        _shared.Dispose();
    }
}
