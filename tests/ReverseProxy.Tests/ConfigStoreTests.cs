using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Access;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Tests;

public sealed class ConfigStoreTests : IDisposable
{
    private static readonly SiteConfig Site = new() { Name = "Intranet", Hosts = ["intranet.example.com"], Servers = [new() { Address = "http://10.0.0.11" }] };
    private static readonly ProxyConfig WorkingSettings = new()
    {
        Listen = new() { HttpPort = 8060 },
        Sites = [Site],
        Waf = new() { Mode = WafMode.Block, BlockedPaths = ["/reports"] },
    };

    private readonly TestFolder _folder = new();
    private readonly EventBuffer _events = new(TimeProvider.System);

    public void Dispose() => _folder.Dispose();

    private ConfigStore Open() => new(_folder.Paths, new LoggerFactory([_events]).CreateLogger<ConfigStore>());

    /// <summary>Writes the file the way an editor would, with a new time stamp.</summary>
    private void Edit(string text)
    {
        var before = File.Exists(_folder.Paths.Config) ? File.GetLastWriteTimeUtc(_folder.Paths.Config) : DateTime.UtcNow;
        File.WriteAllText(_folder.Paths.Config, text);
        File.SetLastWriteTimeUtc(_folder.Paths.Config, before.AddSeconds(1));
    }

    [Fact]
    public void The_first_start_creates_a_config()
    {
        using var store = Open();
        Assert.True(File.Exists(_folder.Paths.Config));
        Assert.Empty(store.Current.Config.Sites);
        Assert.Null(store.FileError);
    }

    [Fact]
    public void A_missing_file_on_restart_uses_the_safety_copy_until_an_explicit_repair()
    {
        Edit("""{"listen":{"httpPort":8040}}""");
        using (var store = Open())
        {
            store.Save(store.Current.Config with { Sites = [Site] }, store.Current.Version);
        }

        var safetyCopy = File.ReadAllBytes(_folder.Paths.LastGoodConfig);
        File.Delete(_folder.Paths.Config);
        using var restarted = Open();
        restarted.LookForChanges();
        Assert.NotNull(restarted.FileError);
        Assert.False(File.Exists(_folder.Paths.Config));
        Assert.Equal(8040, restarted.Current.Config.Listen.HttpPort);
        Assert.Equal("Intranet", Assert.Single(restarted.Current.Config.Sites).Name);
        Assert.Equal(safetyCopy, File.ReadAllBytes(_folder.Paths.LastGoodConfig));

        var repair = restarted.Save(restarted.Current.Config, restarted.Current.Version);
        Assert.Empty(repair.Problems);
        Assert.False(repair.Outdated);
        Assert.Null(restarted.FileError);
        Assert.Equal(safetyCopy, File.ReadAllBytes(_folder.Paths.Config));
    }

    [Fact]
    public void A_failed_safety_copy_catches_up_to_the_latest_save_without_another_commit()
    {
        using (var store = Open())
        {
            var original = store.Export();
            var blocked = Directory.CreateDirectory(_folder.Paths.LastGoodConfig + ".new");
            var changes = new List<ConfigSnapshot>();
            store.Changed += changes.Add;
            var first = store.Save(WorkingSettings, store.Current.Version).Current;
            Assert.True(store.RecoveryCopyPending);
            store.LookForChanges(); // Extend the retry delay for the first version.
            var latest = store.Save(first.Config with { Log = new() { KeepDays = 14 } }, first.Version).Current;
            Assert.Equal(14, latest.Config.Log.KeepDays);
            Assert.Null(store.FileError);
            Assert.True(store.RecoveryCopyPending);
            Assert.Equal(original, File.ReadAllBytes(_folder.Paths.LastGoodConfig));
            var history = store.History();

            blocked.Delete();
            store.LookForChanges(); // A new commit resets the delay.
            Assert.False(store.RecoveryCopyPending);
            Assert.Equal(store.Export(), File.ReadAllBytes(_folder.Paths.LastGoodConfig));
            Assert.Single(_events.Latest, item => item.Id == AppEvents.RecoveryCopyFailed.Id);
            Assert.Single(_events.Latest, item => item.Id == AppEvents.RecoveryCopyRestored.Id);

            // A healthy poll or identical save must not start another write.
            Directory.CreateDirectory(_folder.Paths.LastGoodConfig + ".new");
            store.LookForChanges();
            Assert.Null(store.Save(latest.Config, latest.Version).Previous);
            Assert.False(store.RecoveryCopyPending);
            Assert.Same(latest, store.Current);
            Assert.Equal(history, store.History());
            Assert.Equal([first, latest], changes);
        }

        Edit("{broken");
        using var restarted = Open();
        Assert.NotNull(restarted.FileError);
        Assert.Equal(14, restarted.Current.Config.Log.KeepDays);
        Assert.Equal(WafMode.Block, restarted.Current.Config.Waf!.Mode);
    }

    [Fact]
    public void A_failed_startup_copy_retries_with_bounded_backoff_and_never_copies_a_bad_edit()
    {
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(WorkingSettings));
        var blocked = Directory.CreateDirectory(_folder.Paths.LastGoodConfig + ".new");
        using var store = Open();
        Assert.True(store.RecoveryCopyPending);
        Assert.Null(store.FileError);

        // Retry after 1, 2, 4, 8 and 16 local polls. Further delays stay at 16 polls.
        for (var i = 0; i < 31; i++) store.LookForChanges();
        Assert.Equal(AppEvents.RecoveryCopyFailed.Id, Assert.Single(_events.Latest).Id);
        blocked.Delete();
        Edit("{broken");
        for (var i = 0; i < 15; i++) store.LookForChanges();
        Assert.True(store.RecoveryCopyPending);
        Assert.False(File.Exists(_folder.Paths.LastGoodConfig));
        store.LookForChanges();
        Assert.False(store.RecoveryCopyPending);
        Assert.Equal(store.Export(), File.ReadAllBytes(_folder.Paths.LastGoodConfig));
        Assert.NotNull(store.FileError);
        Assert.Equal("{broken", File.ReadAllText(_folder.Paths.Config));
        Assert.Empty(store.History());
    }

    [Fact]
    public void Publisher_and_follower_repair_their_own_safety_copies_without_another_shared_export()
    {
        using var shared = new TestFolder();
        using var local = new TestFolder();
        var log = NullLogger<ConfigStore>.Instance;
        using var primary = new ConfigSync("publisher", shared.Path, log);
        using var replica = new ConfigSync("follower", shared.Path, log);
        Edit("""{"listen":{"httpPort":8050}}""");
        File.WriteAllText(local.Paths.Config, """{"listen":{"httpPort":8060}}""");
        using var publisher = new ConfigStore(_folder.Paths, log, primary);
        using var follower = new ConfigStore(local.Paths, log, replica);
        var sourceBlocked = Directory.CreateDirectory(_folder.Paths.LastGoodConfig + ".new");
        var edgeBlocked = Directory.CreateDirectory(local.Paths.LastGoodConfig + ".new");
        publisher.Save(publisher.Current.Config with { Sites = [Site] }, publisher.Current.Version);
        primary.Check(publisher, CancellationToken.None);
        replica.Check(follower, CancellationToken.None);
        Assert.True(publisher.RecoveryCopyPending);
        Assert.True(follower.RecoveryCopyPending);
        Assert.Single(follower.Current.Config.Sites);
        Assert.Equal(8050, publisher.Current.Config.Listen.HttpPort);
        Assert.Equal(8060, follower.Current.Config.Listen.HttpPort);

        File.Delete(Path.Combine(shared.Path, "hyproxy.settings.json"));
        replica.Check(follower, CancellationToken.None);
        Assert.NotNull(follower.SyncStatus.Problem);
        sourceBlocked.Delete();
        edgeBlocked.Delete();
        publisher.LookForChanges();
        follower.LookForChanges();
        Assert.False(publisher.RecoveryCopyPending);
        Assert.False(follower.RecoveryCopyPending);
        Assert.Equal(publisher.Export(), File.ReadAllBytes(_folder.Paths.LastGoodConfig));
        Assert.Equal(follower.Export(), File.ReadAllBytes(local.Paths.LastGoodConfig));
        Assert.Single(publisher.History());
        Assert.Single(follower.History());
    }

    [Fact]
    public void A_backup_directory_alone_distinguishes_an_existing_installation_from_a_first_start()
    {
        Directory.CreateDirectory(_folder.Paths.Backups);
        const string id = "config-20251201-153030-125.json";
        File.WriteAllBytes(Path.Combine(_folder.Paths.Backups, id), ConfigJson.Write(new ProxyConfig { Sites = [Site] }));
        using var store = Open();
        Assert.NotNull(store.FileError);
        Assert.False(File.Exists(_folder.Paths.Config));
        Assert.False(File.Exists(_folder.Paths.LastGoodConfig));

        Assert.Empty(store.Restore(id, store.Current.Version).Problems);
        Assert.Null(store.FileError);
        Assert.Equal("Intranet", Assert.Single(store.Current.Config.Sites).Name);
    }

    [Fact]
    public void Saving_applies_keeps_a_backup_and_survives_a_restart()
    {
        using var store = Open();
        var before = File.ReadAllText(_folder.Paths.Config);
        var announced = new List<ConfigSnapshot>();
        store.Changed += announced.Add;

        var result = store.Save(store.Current.Config with { Sites = [Site], AllowedClients = ["10.0.0.0/8"] }, store.Current.Version);

        Assert.Empty(result.Problems);
        Assert.Same(store.Current, Assert.Single(announced));
        Assert.Equal(before, File.ReadAllText(Assert.Single(Directory.GetFiles(_folder.Paths.Backups))));
        Assert.Equal("Settings changed in the admin page: site \"Intranet\" added, allowed addresses +10.0.0.0/8 -127.0.0.1 -::1.", _events.Latest[0].Message);

        using var restarted = Open();
        Assert.Equal(store.Current.Version, restarted.Current.Version);
        Assert.Equal("Intranet", restarted.Current.Config.Sites.Single().Name);
    }

    [Fact]
    public void An_invalid_config_changes_nothing()
    {
        using var store = Open();
        var before = File.ReadAllText(_folder.Paths.Config);
        var result = store.Save(store.Current.Config with { Sites = [Site with { Hosts = [] }] }, store.Current.Version);
        Assert.Equal("sites[0].hosts", Assert.Single(result.Problems).Field);
        Assert.Equal(before, File.ReadAllText(_folder.Paths.Config));
        Assert.Empty(store.Current.Config.Sites);
    }

    [Fact]
    public void Of_two_people_editing_at_once_the_second_is_told()
    {
        using var store = Open();
        var version = store.Current.Version;
        Assert.False(store.Save(store.Current.Config with { Sites = [Site] }, version).Outdated);
        Assert.True(store.Save(store.Current.Config with { Sites = [] }, version).Outdated);
        Assert.Single(store.Current.Config.Sites);
    }

    [Fact]
    public void An_edit_by_hand_is_picked_up()
    {
        using var store = Open();
        var announced = 0;
        store.Changed += _ => announced++;
        Edit("""{ "allowedClients": ["10.0.0.0/8"] }""");
        store.LookForChanges();
        store.LookForChanges();
        Assert.Equal(["10.0.0.0/8"], store.Current.Config.AllowedClients);
        Assert.Equal(1, announced);
    }

    [Fact]
    public void Invalid_country_edits_preserve_the_last_working_trusted_list()
    {
        using var store = Open();
        var saved = store.Save(store.Current.Config with { RequireTrustedCountry = true, TrustedCountries = ["us", "GB"] }, store.Current.Version);
        Assert.Empty(saved.Problems);
        Assert.Contains("trusted countries +US +GB", _events.Latest[0].Message);
        Assert.Contains("trusted country check enabled", _events.Latest[0].Message);

        Edit("""{ "requireTrustedCountry": true, "trustedCountries": ["GB", "QZ"] }""");
        store.LookForChanges();
        Assert.Contains("trustedCountries[1]", store.FileError);
        Assert.Same(saved.Current, store.Current);

        Edit("""{ "requireTrustedCountry": false, "trustedCountries": [" gb "] }""");
        store.LookForChanges();
        Assert.Null(store.FileError);
        Assert.Equal(["GB"], store.Current.Config.TrustedCountries);
        Assert.Contains("trusted countries -US", _events.Latest[0].Message);
        Assert.Contains("trusted country check disabled", _events.Latest[0].Message);
    }

    [Fact]
    public void Disabling_a_site_country_filter_keeps_its_selection_across_restarts()
    {
        using var store = Open();
        var site = Site with { RequireTrustedCountry = true, TrustedCountries = ["GB", " us "] };
        var saved = store.Save(store.Current.Config with { Sites = [site] }, store.Current.Version);
        Assert.Empty(saved.Problems);
        Assert.False(saved.Current.Config.RequireTrustedCountry);
        Assert.True(Assert.Single(saved.Current.Config.Sites).RequireTrustedCountry);

        var disabled = store.Save(saved.Current.Config with { Sites = [site with { RequireTrustedCountry = false }] }, saved.Current.Version);
        Assert.Empty(disabled.Problems);
        Assert.NotEqual(saved.Current.Version, disabled.Current.Version);
        Assert.Contains("site \"Intranet\" changed", _events.Latest[0].Message);
        using var restarted = Open();
        var restored = Assert.Single(restarted.Current.Config.Sites);
        Assert.False(restored.RequireTrustedCountry);
        Assert.Equal(["GB", "US"], restored.TrustedCountries);
    }

    [Fact]
    public void Malformed_preview_settings_keep_the_last_working_copy_until_a_valid_reload()
    {
        const string damaged = """{"countryMode":"trustedOnly","trustedCountries":["\ud800"]}""";
        Edit("""{"requireTrustedCountry":true,"trustedCountries":["GB"]}""");
        using (var store = Open())
        {
            var original = store.Current;
            Assert.NotEmpty(store.Import(damaged, original.Version).Problems);
            Assert.Empty(store.History());
            Edit(damaged);
            store.LookForChanges();
            Assert.NotNull(store.FileError);
            Assert.Same(original, store.Current);
        }

        using var restarted = Open();
        Assert.NotNull(restarted.FileError);
        Assert.Equal(damaged, File.ReadAllText(_folder.Paths.Config));
        Assert.True(restarted.Current.Config.RequireTrustedCountry);
        Assert.Equal(["GB"], restarted.Current.Config.TrustedCountries);

        Edit("""{"countryMode":"TrUsTeDoNlY","trustedCountries":["FR"]}""");
        restarted.LookForChanges();
        Assert.Null(restarted.FileError);
        Assert.True(restarted.Current.Config.RequireTrustedCountry);
        Assert.Equal(["FR"], restarted.Current.Config.TrustedCountries);
    }

    [Fact]
    public void Previous_country_settings_are_read_but_only_the_trusted_list_is_written()
    {
        Edit("""{ "countryMode": "trustedOnly", "blockedCountries": ["FR"], "trustedCountries": ["us", "GB"] }""");
        using var store = Open();
        Assert.Null(store.FileError);
        Assert.True(store.Current.Config.RequireTrustedCountry);
        Assert.Equal(["US", "GB"], store.Current.Config.TrustedCountries);
        var exported = System.Text.Encoding.UTF8.GetString(store.Export());
        Assert.DoesNotContain("countryMode", exported);
        Assert.DoesNotContain("blockedCountries", exported);

        var inactive = store.Import("""{ "countryMode": "blockSelected", "blockedCountries": [], "trustedCountries": ["US"] }""", store.Current.Version);
        Assert.Empty(inactive.Problems);
        Assert.False(inactive.Current.Config.RequireTrustedCountry);
        Assert.Equal(["US"], inactive.Current.Config.TrustedCountries);

        var previous = store.Import("""{ "countryMode": "BlockSelected", "blockedCountries": [" us ", "GB"] }""", store.Current.Version);
        Assert.Empty(previous.Problems);
        using var restarted = Open();
        Assert.True(restarted.Current.Config.RequireTrustedCountry);
        Assert.DoesNotContain("US", restarted.Current.Config.TrustedCountries);
        Assert.DoesNotContain("GB", restarted.Current.Config.TrustedCountries);
        Assert.Contains("FR", restarted.Current.Config.TrustedCountries);
    }

    [Fact]
    public void A_file_that_is_in_use_is_read_once_it_is_free()
    {
        using var store = Open();
        Edit("""{ "allowedClients": ["10.0.0.0/8"] }""");
        using (new FileStream(_folder.Paths.Config, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            store.LookForChanges();
            store.LookForChanges();
            Assert.NotNull(store.FileError);
            Assert.Single(_events.Latest); // Reported once, not every two seconds.
        }

        store.LookForChanges(); // The file is still the same as at the last look.
        Assert.Null(store.FileError);
        Assert.Equal(["10.0.0.0/8"], store.Current.Config.AllowedClients);
    }

    [Fact]
    public void A_virus_scanner_that_holds_the_file_for_a_moment_is_no_problem()
    {
        using var store = Open();
        Edit("""{ "allowedClients": ["10.0.0.0/8"] }""");
        WhileScannerHoldsFile(FileShare.None, store.LookForChanges);
        Assert.Equal(["10.0.0.0/8"], store.Current.Config.AllowedClients);

        // Windows refuses to replace a file that somebody is reading. Linux doesn't mind.
        WhileScannerHoldsFile(FileShare.Read, () =>
            store.Save(store.Current.Config with { Sites = [Site] }, store.Current.Version));

        Assert.Single(store.Current.Config.Sites);
        Assert.DoesNotContain(_events.Latest, item => item.Level != "info");

        void WhileScannerHoldsFile(FileShare share, Action access)
        {
            // A pool timer can be starved by parallel integration tests and outlive the retry window.
            using var scanner = new FileStream(_folder.Paths.Config, FileMode.Open, FileAccess.Read, share);
            using var ready = new ManualResetEventSlim();
            var release = new Thread(() =>
            {
                ready.Set();
                Thread.Sleep(100);
                scanner.Dispose();
            });
            release.Start();
            try
            {
                ready.Wait(TestContext.Current.CancellationToken);
                access();
            }
            finally
            {
                release.Join();
            }
        }
    }

    [Theory]
    [InlineData("{ broken", "Line 1")]
    [InlineData("""{ "allowedClients": ["10.0.0"] }""", "allowedClients[0]")]
    public void A_damaged_file_does_not_stop_the_proxy(string content, string expected)
    {
        using (var store = Open())
        {
            store.Save(store.Current.Config with { Sites = [Site] }, store.Current.Version);
            Edit(content);
            store.LookForChanges();
            Assert.Contains(expected, store.FileError);
            Assert.Single(store.Current.Config.Sites);
        }

        // Even a restart falls back to the last settings that worked, without touching the file.
        using (var restarted = Open())
        {
            Assert.Contains(expected, restarted.FileError);
            Assert.Single(restarted.Current.Config.Sites);
            Assert.Equal(content, File.ReadAllText(_folder.Paths.Config));

            Edit("{}");
            restarted.LookForChanges();
            Assert.Null(restarted.FileError);
            Assert.Empty(restarted.Current.Config.Sites);
        }
    }

    [Fact]
    public void Saving_replaces_a_damaged_file_but_keeps_a_copy_of_it()
    {
        Edit("{ broken");
        using var store = Open();
        store.Save(store.Current.Config with { Sites = [Site] }, store.Current.Version);
        Assert.Null(store.FileError);
        Assert.Contains("{ broken", Directory.GetFiles(_folder.Paths.Backups).Select(File.ReadAllText));
    }

    [Theory]
    [InlineData("save", null)]
    [InlineData("save", "{ broken")]
    [InlineData("import", null)]
    [InlineData("import", "{ broken")]
    [InlineData("restore", null)]
    [InlineData("restore", "{ broken")]
    public void Replacing_missing_or_invalid_settings_keeps_the_previous_working_version(string operation, string? damaged)
    {
        ConfigSnapshot before;
        using (var store = Open())
        {
            var original = store.Current;
            before = store.Save(WorkingSettings, original.Version).Current;
            var backup = Assert.Single(store.History());
            ReplaceLocalFile(damaged);

            // Repair before the next poll, when the store still remembers the old file.
            var result = operation switch
            {
                "save" => store.Save(original.Config, before.Version),
                "import" => store.Import("{}", before.Version),
                "restore" => store.Restore(backup.Id, before.Version),
                _ => throw new ArgumentOutOfRangeException(nameof(operation)),
            };
            Assert.False(result.Outdated);
            Assert.Empty(result.Problems);
            Assert.Equal(original.Version, result.Current.Version);
            Assert.Null(store.FileError);
        }

        AssertRepairCanBeRolledBack(before, damaged);
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("{ broken", true)]
    [InlineData("{ broken", false)]
    [InlineData("""{"listen":{"httpPort":8070}}""", false)]
    public void A_follower_rebuilding_its_cache_keeps_the_last_working_local_version(string? localEdit, bool beforeRestart)
    {
        using var shared = new TestFolder();
        var log = NullLogger<ConfigStore>.Instance;
        using var replica = new ConfigSync("follower", shared.Path, log);
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(WorkingSettings));
        ConfigSnapshot before;
        using (var follower = new ConfigStore(_folder.Paths, log, replica))
        {
            before = follower.Current;
        }

        if (beforeRestart) ReplaceLocalFile(localEdit);
        using (var restarted = new ConfigStore(_folder.Paths, log, replica))
        {
            if (beforeRestart) Assert.NotNull(restarted.FileError);
            else ReplaceLocalFile(localEdit);
            Assert.Equal(before.Version, restarted.Current.Version);
            Assert.True(restarted.ApplyShared("""{"listen":{"httpPort":8050}}"""u8.ToArray()));
            Assert.Null(restarted.FileError);
            Assert.Equal(8060, restarted.Current.Config.Listen.HttpPort);
            Assert.Null(restarted.Current.Config.Waf);
        }

        // Leave follower mode before restoring a machine-local backup.
        AssertRepairCanBeRolledBack(before, localEdit);
    }

    private void ReplaceLocalFile(string? contents)
    {
        if (contents is null) File.Delete(_folder.Paths.Config);
        else Edit(contents);
    }

    private void AssertRepairCanBeRolledBack(ConfigSnapshot before, string? localEdit)
    {
        Assert.Equal(File.ReadAllBytes(_folder.Paths.Config), File.ReadAllBytes(_folder.Paths.LastGoodConfig));
        using var reopened = Open();
        Assert.Null(reopened.FileError);
        Assert.NotEqual(before.Version, reopened.Current.Version);
        var history = reopened.History();
        Assert.NotEmpty(history);
        if (localEdit is not null)
        {
            Assert.Contains(localEdit, history.Select(entry => File.ReadAllText(Path.Combine(_folder.Paths.Backups, entry.Id))));
        }

        var restored = reopened.Restore(history[0].Id, reopened.Current.Version);
        Assert.False(restored.Outdated);
        Assert.Empty(restored.Problems);
        Assert.Equal(before.Version, restored.Current.Version);
        Assert.Equal(8060, restored.Current.Config.Listen.HttpPort);
        Assert.Equal(WafMode.Block, restored.Current.Config.Waf!.Mode);
    }

    [Fact]
    public void Repair_stops_before_overwriting_the_safety_copy_if_the_backup_cannot_be_written()
    {
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(WorkingSettings));
        using var store = Open();
        var before = store.Current;
        var safetyCopy = File.ReadAllBytes(_folder.Paths.LastGoodConfig);
        File.Delete(_folder.Paths.Config);
        File.WriteAllText(_folder.Paths.Backups, "A file prevents creation of the backup directory.");

        Assert.ThrowsAny<IOException>(() => store.Save(new ProxyConfig(), before.Version));
        Assert.Same(before, store.Current);
        Assert.False(File.Exists(_folder.Paths.Config));
        Assert.Equal(safetyCopy, File.ReadAllBytes(_folder.Paths.LastGoodConfig));
        Assert.NotNull(store.FileError);
    }

    [Fact]
    public void Only_the_latest_backups_are_kept()
    {
        using var store = new ConfigStore(_folder.Paths, NullLogger<ConfigStore>.Instance);
        for (var i = 1; i <= 25; i++)
        {
            store.Save(store.Current.Config with { Log = new() { KeepDays = i } }, store.Current.Version);
        }

        var backups = Directory.GetFiles(_folder.Paths.Backups).Order().ToList();
        Assert.Equal(20, backups.Count);
        Assert.Contains("\"keepDays\": 24", File.ReadAllText(backups[^1]));
    }

    [Fact]
    public void Failed_follower_writes_preserve_all_rollback_points_across_retries_and_restart()
    {
        using var shared = new TestFolder();
        IReadOnlyList<ConfigBackup> history;
        ConfigSnapshot before;
        using (var store = Open())
        {
            for (var day = 1; day <= 20; day++)
            {
                store.Save(store.Current.Config with { Log = new() { KeepDays = day } }, store.Current.Version);
            }
            history = store.History();
            Assert.Equal(20, history.Count);
            before = store.Current;
        }

        var blocked = Directory.CreateDirectory(_folder.Paths.Config + ".new");
        File.WriteAllText(Path.Combine(shared.Path, "hyproxy.settings.json"), """{"log":{"keepDays":21}}""");
        var log = NullLogger<ConfigStore>.Instance;
        for (var start = 0; start < 2; start++)
        {
            using var replica = new ConfigSync("follower", shared.Path, log);
            using var follower = new ConfigStore(_folder.Paths, log, replica);
            for (var attempt = 0; attempt < 10; attempt++)
            {
                replica.Check(follower, CancellationToken.None);
                Assert.NotNull(replica.Status.Problem);
                Assert.Equal(before.Version, follower.Current.Version);
                Assert.Equal(history, follower.History());
            }

            if (start == 0) continue;
            blocked.Delete();
            replica.Check(follower, CancellationToken.None);
            Assert.Null(replica.Status.Problem);
            Assert.Equal(21, follower.Current.Config.Log.KeepDays);
            Assert.Equal(history.Take(19), follower.History().Skip(1));
        }

        using var reopened = Open();
        var restored = reopened.Restore(reopened.History()[0].Id, reopened.Current.Version);
        Assert.Equal(before.Version, restored.Current.Version);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void A_retry_reuses_the_exact_backups_left_by_an_interruption(bool repair, bool bothSaved)
    {
        using var store = Open();
        for (var day = 1; day <= 20; day++)
        {
            store.Save(store.Current.Config with { Log = new() { KeepDays = day } }, store.Current.Version);
        }
        var original = store.History();
        var working = store.Export();
        var disk = repair ? "{ broken"u8.ToArray() : working;
        // Simulate a process stop after the backup rename but before replacing config.json.
        var time = original[0].Created.AddSeconds(1);
        var pending = time.ToString("'config-'yyyyMMdd-HHmmss-fffffff'.json'", System.Globalization.CultureInfo.InvariantCulture);
        File.WriteAllBytes(Path.Combine(_folder.Paths.Backups, pending), disk);
        if (bothSaved)
        {
            var second = time.AddTicks(1).ToString("'config-'yyyyMMdd-HHmmss-fffffff'.json'", System.Globalization.CultureInfo.InvariantCulture);
            File.WriteAllBytes(Path.Combine(_folder.Paths.Backups, second), working);
        }

        var restarted = new ConfigHistory(_folder.Paths, NullLogger.Instance);
        Assert.True(restarted.BackUpAndReplace(disk, repair ? working : null, () => true));
        var history = restarted.List();
        var slots = repair ? 2 : 1;
        Assert.Equal(pending, history[slots - 1].Id);
        Assert.Equal(working, restarted.Read(history[0].Id));
        Assert.Equal(original.Take(20 - slots), history.Skip(slots));
    }

    [Fact]
    public void A_conflict_removes_only_the_backups_for_the_abandoned_repair()
    {
        var history = new ConfigHistory(_folder.Paths, NullLogger.Instance);
        history.Add("{}"u8.ToArray());
        var original = Assert.Single(history.List());
        var damaged = "{ broken"u8.ToArray();
        var working = ConfigJson.Write(WorkingSettings);

        Assert.False(history.BackUpAndReplace(damaged, working, () =>
        {
            var pending = history.List();
            Assert.Equal(3, pending.Count);
            Assert.Equal(working, history.Read(pending[0].Id));
            Assert.Equal(damaged, history.Read(pending[1].Id));
            return false;
        }));

        Assert.Equal(original, Assert.Single(history.List()));
        Assert.Equal("{}"u8.ToArray(), history.Read(original.Id));
    }

    [Fact]
    public void Saving_before_the_next_poll_preserves_a_valid_manual_edit()
    {
        using var store = Open();
        var first = store.Current;
        var stamp = File.GetLastWriteTimeUtc(_folder.Paths.Config);
        var disk = first.Config with { Log = new() { KeepDays = 12 } };
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(disk));
        File.SetLastWriteTimeUtc(_folder.Paths.Config, stamp);

        var stale = store.Save(first.Config with { Log = new() { KeepDays = 15 } }, first.Version);

        Assert.True(stale.Outdated);
        Assert.Equal(12, store.Current.Config.Log.KeepDays);
        Assert.Equal(ConfigJson.Write(disk), File.ReadAllBytes(_folder.Paths.Config));
        var previous = Assert.Single(store.History());
        Assert.False(store.Restore(previous.Id, stale.Current.Version).Outdated);
        Assert.Equal(first.Version, store.Current.Version);
    }

    [Fact]
    public async Task A_slow_subscriber_cannot_reorder_commits_or_hold_the_writer_lock()
    {
        using var store = Open();
        using var resume = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var token = TestContext.Current.CancellationToken;
        var observed = new List<int>();
        store.Changed += snapshot =>
        {
            if (snapshot.Config.Log.KeepDays == 12)
            {
                entered.SetResult();
                resume.Wait(TimeSpan.FromSeconds(10), token);
            }
        };
        store.Changed += snapshot => observed.Add(snapshot.Config.Log.KeepDays);

        SaveResult Change(int days) => store.Save(store.Current.Config with { Log = new() { KeepDays = days } }, store.Current.Version);
        var first = Task.Run(() => Change(12), token);
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), token);
            var second = await Task.Run(() => Change(15), token).WaitAsync(TimeSpan.FromSeconds(5), token);
            Assert.False(second.Outdated);
        }
        finally
        {
            resume.Set();
            await first;
        }

        Assert.Equal([12, 15], observed);
        Assert.Equal(15, store.Current.Config.Log.KeepDays);
    }

    [Fact]
    public void A_failing_subscriber_does_not_break_other_subscribers_or_later_updates()
    {
        using var store = Open();
        store.Changed += _ => throw new InvalidOperationException("Test subscriber failed.");
        var observed = new List<int>();
        store.Changed += snapshot => observed.Add(snapshot.Config.Log.KeepDays);
        store.Save(store.Current.Config with { Log = new() { KeepDays = 11 } }, store.Current.Version);
        Edit("""{ "log": { "keepDays": 12 } }""");
        store.LookForChanges();
        Assert.Equal([11, 12], observed);
    }

    [Theory]
    [InlineData(LogLevel.Information, false)]
    [InlineData(LogLevel.Information, true)]
    [InlineData(LogLevel.Error, false)]
    public async Task A_logging_failure_cannot_interrupt_current_queued_or_future_changes(LogLevel failure, bool failOnCheck)
    {
        using var resume = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var token = TestContext.Current.CancellationToken;
        var logger = new ThrowOnceLogger(failure, () =>
        {
            entered.SetResult();
            resume.Wait(TimeSpan.FromSeconds(10), token);
        }, failOnCheck);
        using var store = new ConfigStore(_folder.Paths, logger);
        SaveResult Change(int days) => store.Save(store.Current.Config with { Log = new() { KeepDays = days } }, store.Current.Version);
        var before = new List<int>();
        var after = new List<int>();
        store.Changed += snapshot =>
        {
            before.Add(snapshot.Config.Log.KeepDays);
            if (snapshot.Config.Log.KeepDays == 15) Change(17); // Reentrant save must queue behind this delivery.
        };
        store.Changed += _ => throw new InvalidOperationException("Test subscriber failed.");
        store.Changed += snapshot => after.Add(snapshot.Config.Log.KeepDays);

        var first = Task.Run(() => Change(12), token);
        try
        {
            // Commit another version while the logger is still handling the first one.
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), token);
            var queued = await Task.Run(() => Change(15), token).WaitAsync(TimeSpan.FromSeconds(5), token);
            Assert.False(queued.Outdated);
            Assert.NotNull(queued.Previous);
        }
        finally
        {
            resume.Set();
            await first;
        }

        Assert.Equal([12, 15, 17], after);
        Assert.NotNull(Change(19).Previous);
        Assert.Equal([12, 15, 17, 19], before);
        Assert.Equal(before, after);
    }

    [Fact]
    public void A_diagnostic_failure_during_a_bad_edit_does_not_stop_recovery()
    {
        var failed = false;
        using var store = new ConfigStore(_folder.Paths, new ThrowOnceLogger(LogLevel.Error, () => failed = true));
        Edit("{invalid");
        store.LookForChanges();
        Assert.True(failed);
        Assert.NotNull(store.FileError);
        Edit("""{ "log": { "keepDays": 21 } }""");
        store.LookForChanges();
        Assert.Null(store.FileError);
        Assert.Equal(21, store.Current.Config.Log.KeepDays);
    }

    private sealed class ThrowOnceLogger(LogLevel failure, Action beforeThrow, bool failOnCheck = false) : ILogger<ConfigStore>
    {
        private int _failed;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel)
        {
            if (failOnCheck) TryFail(logLevel);
            return true;
        }

        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? error, Func<TState, Exception?, string> formatter)
        {
            if (!failOnCheck) TryFail(level);
        }

        private void TryFail(LogLevel level)
        {
            if (level != failure) return;
            if (Interlocked.Exchange(ref _failed, 1) != 0) return;
            beforeThrow();
            throw new InvalidOperationException("Test logger failed.");
        }
    }

    [Fact]
    public void Import_and_rollback_use_validation_history_and_conflict_checks()
    {
        using var store = Open();
        var first = store.Current;
        Assert.NotEmpty(store.Import("{broken", first.Version).Problems);
        Assert.NotEmpty(store.Import("""{ "log": { "keepDays": -1 } }""", first.Version).Problems);
        Assert.Empty(store.History());

        var imported = store.Import("""{ "log": { "keepDays": 12 }, }""", first.Version);
        Assert.Empty(imported.Problems);
        var backup = Assert.Single(store.History());
        Assert.True(backup.Bytes > 0);
        Assert.NotEmpty(store.Restore("../config.json", imported.Current.Version).Problems);
        Assert.True(store.Import("{}", first.Version).Outdated);
        Assert.True(store.Restore(backup.Id, first.Version).Outdated);
        Assert.Equal(12, store.Current.Config.Log.KeepDays);
        Assert.Equal(ConfigJson.Write(imported.Current.Config), store.Export());

        var restored = store.Restore(backup.Id, imported.Current.Version);
        Assert.Empty(restored.Problems);
        Assert.Equal(first.Version, store.Current.Version);
        Assert.Equal(2, store.History().Count);
        Assert.Equal(imported.Current.Version, store.Restore(store.History()[0].Id, first.Version).Current.Version);
    }

    [Fact]
    public void Duplicate_properties_cannot_replace_settings_by_import_local_edit_or_restore()
    {
        using var store = Open();
        var before = store.Current;
        const string duplicate = """{"allowedClients":["127.0.0.1"],"allowedClients":["0.0.0.0/0"]}""";
        Assert.NotEmpty(store.Import(duplicate, before.Version).Problems);
        Edit(duplicate);
        store.LookForChanges();
        Assert.NotNull(store.FileError);
        Assert.Same(before, store.Current);
        Assert.Equal(before.Version, store.Save(before.Config, before.Version).Current.Version);
        var backup = Assert.Single(store.History());
        Assert.NotEmpty(store.Restore(backup.Id, before.Version).Problems);
        Assert.Equal(before.Version, store.Current.Version);
    }

    [Fact]
    public void Legacy_backup_names_still_work_and_damaged_backups_are_rejected()
    {
        using var store = Open();
        Directory.CreateDirectory(_folder.Paths.Backups);
        var id = "config-20251201-153030-125.json";
        var file = Path.Combine(_folder.Paths.Backups, id);
        File.WriteAllText(file, "{broken");
        Assert.Equal(id, Assert.Single(store.History()).Id);
        Assert.NotEmpty(store.Restore(id, store.Current.Version).Problems);
        File.WriteAllText(file, """{ "log": { "keepDays": 12 } }""");
        Assert.Empty(store.Restore(id, store.Current.Version).Problems);
        Assert.Equal(12, store.Current.Config.Log.KeepDays);
    }

    [Fact]
    public void Shared_settings_have_one_writer_and_followers_keep_local_ports_and_a_cached_copy()
    {
        using var shared = new TestFolder();
        using var local = new TestFolder();
        var log = NullLogger<ConfigStore>.Instance;
        using var primary = new ConfigSync("publisher", shared.Path, log);
        using var replica = new ConfigSync("follower", shared.Path, log);
        using var other = new ConfigSync("publisher", shared.Path, log);
        using var publisher = new ConfigStore(_folder.Paths, log, primary);
        File.WriteAllText(_folder.Paths.Password, "machine-local password data");
        File.WriteAllText(local.Paths.Config, """{ "listen": { "httpPort": 8060 } }""");
        using var follower = new ConfigStore(local.Paths, log, replica);

        replica.Check(follower, CancellationToken.None);
        Assert.NotNull(follower.SyncStatus.Problem);
        publisher.Save(publisher.Current.Config with
        {
            Sites = [Site with { RequireTrustedCountry = true, TrustedCountries = ["FR", "GB"] }],
            RequireTrustedCountry = true,
            TrustedCountries = ["FR"],
        }, publisher.Current.Version);
        primary.Check(publisher, CancellationToken.None);
        Assert.Null(publisher.SyncStatus.Problem);
        other.Check(publisher, CancellationToken.None);
        Assert.NotNull(other.Status.Problem);
        Assert.False(File.Exists(shared.Paths.Password));
        var file = Path.Combine(shared.Path, "hyproxy.settings.json");
        Assert.Equal(publisher.Export(), File.ReadAllBytes(file));

        replica.Check(follower, CancellationToken.None);
        Assert.Null(follower.SyncStatus.Problem);
        var current = follower.Current;
        Assert.Equal(8060, current.Config.Listen.HttpPort);
        Assert.True(current.Config.RequireTrustedCountry);
        Assert.Equal(["FR"], current.Config.TrustedCountries);
        var site = Assert.Single(current.Config.Sites);
        Assert.Equal("Intranet", site.Name);
        Assert.True(site.RequireTrustedCountry);
        Assert.Equal(["FR", "GB"], site.TrustedCountries);
        Assert.NotEmpty(follower.Save(new ProxyConfig(), current.Version).Problems);
        Assert.NotEmpty(follower.Restore(Assert.Single(follower.History()).Id, current.Version).Problems);
        Assert.NotEmpty(follower.Import("{}", current.Version).Problems);

        replica.Check(follower, CancellationToken.None);
        Assert.Single(follower.History());
        File.WriteAllText(file, """{ "log": { "keepDays": 0 } }""");
        replica.Check(follower, CancellationToken.None);
        Assert.NotNull(follower.SyncStatus.Problem);
        Assert.Same(current, follower.Current);
        using var restarted = new ConfigStore(local.Paths, log, replica);
        Assert.Equal(current.Version, restarted.Current.Version);
    }

    [Fact]
    public void A_follower_restarts_with_the_staged_site_policy_then_rejoins_a_reviewed_publisher_rollback()
    {
        using var shared = new TestFolder();
        using var local = new TestFolder();
        var log = NullLogger<ConfigStore>.Instance;
        var source = new ListenSettings { Address = "127.0.0.1", HttpPort = 8050, HttpsPort = 8450, AdminPort = 9950 };
        var edge = new ListenSettings { Address = "127.0.0.2", HttpPort = 8060, HttpsPort = 8460, AdminPort = 9960 };
        var policy = new WafSettings { Mode = WafMode.Block, BlockedPaths = ["/reports"] };
        var portal = TestProxy.Site("Portal", "http://127.0.0.1:18080") with { Waf = policy };
        var payroll = TestProxy.Site("Payroll", "http://127.0.0.1:18081")
            with { Waf = new() { Mode = WafMode.Block, AllowedMethods = ["GET"] } };
        var settings = new ProxyConfig { Listen = source, Sites = [portal, payroll] };
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(settings));
        File.WriteAllBytes(local.Paths.Config, ConfigJson.Write(new ProxyConfig { Listen = edge }));
        using var primary = new ConfigSync("publisher", shared.Path, log);
        using var publisher = new ConfigStore(_folder.Paths, log, primary);
        var original = publisher.Current;

        string Synchronize(ConfigSync sync, ConfigStore store, WafMode mode)
        {
            primary.Check(publisher, CancellationToken.None);
            sync.Check(store, CancellationToken.None);
            Assert.Null(primary.Status.Problem);
            Assert.Null(sync.Status.Problem);
            Assert.Null(sync.Status.PublisherProblem);
            Assert.True(sync.Status.CountryDatabaseVerified);
            Assert.Equal(source, publisher.Current.Config.Listen);
            Assert.Equal(ConfigJson.Write(publisher.Current.Config with { Listen = edge }), store.Export());
            Assert.Equal(mode, store.Current.Config.Sites[0].Waf!.Mode);
            Assert.Equal(WafMode.Block, store.Current.Config.Sites[1].Waf!.Mode);
            var digest = Convert.ToHexStringLower(SHA256.HashData(publisher.Export()));
            Assert.Equal(digest, primary.Status.SettingsSha256);
            Assert.Equal(digest, sync.Status.SettingsSha256);
            return digest;
        }

        string baseline;
        byte[] cached;
        using (var replica = new ConfigSync("follower", shared.Path, log))
        using (var follower = new ConfigStore(local.Paths, log, replica))
        {
            baseline = Synchronize(replica, follower, WafMode.Block);
            var pilot = portal with { Waf = policy with { Mode = WafMode.Detect } };
            Assert.Empty(publisher.Save(settings with { Sites = [pilot, payroll] }, original.Version).Problems);
            var digest = Synchronize(replica, follower, WafMode.Detect);
            Assert.NotEqual(baseline, digest);
            cached = follower.Export();
            File.Delete(Path.Combine(shared.Path, "hyproxy.settings.json"));
            replica.Check(follower, CancellationToken.None);
            Assert.NotNull(replica.Status.Problem);
            Assert.Equal(digest, replica.Status.SettingsSha256);
        }

        using var reconnect = new ConfigSync("follower", shared.Path, log);
        using var restarted = new ConfigStore(local.Paths, log, reconnect);
        reconnect.Check(restarted, CancellationToken.None);
        Assert.NotNull(reconnect.Status.Problem);
        Assert.Equal(cached, restarted.Export());

        var backup = Assert.Single(publisher.History());
        var staged = publisher.Current;
        var preview = publisher.Restore(backup.Id, staged.Version, new(true, null, true));
        var reviewed = Assert.IsType<ConfigSnapshot>(preview.Proposed);
        Assert.Equal(original.Version, reviewed.Version);
        Assert.Same(staged, publisher.Current);
        var restored = publisher.Restore(backup.Id, staged.Version, new(false, reviewed.Version, true));
        Assert.Same(staged, restored.Previous);
        Assert.Equal(baseline, Synchronize(reconnect, restarted, WafMode.Block));
        Assert.Equal(restarted.Export(), File.ReadAllBytes(local.Paths.Config));
    }

    [Fact]
    public void Follow_only_matching_database_and_settings_even_if_the_settings_did_not_change()
    {
        using var shared = new TestFolder();
        using var local = new TestFolder();
        var log = NullLogger<ConfigStore>.Instance;
        using var primary = new ConfigSync("publisher", shared.Path, log);
        using var replica = new ConfigSync("follower", shared.Path, log);
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(new ProxyConfig
        {
            CountryGroups = [new() { Name = "Office", Countries = ["NZ", "AU"] }],
            Sites = [Site with { RequireTrustedCountry = true, TrustedCountryGroups = ["Office"] }],
        }));
        File.WriteAllText(local.Paths.Config, """{"listen":{"httpPort":8060}}""");
        using var publisher = new ConfigStore(_folder.Paths, log, primary);
        using var follower = new ConfigStore(local.Paths, log, replica);
        var previous = follower.Current;
        var manifest = Path.Combine(shared.Path, "hyproxy.country.json");
        primary.Check(publisher, CancellationToken.None);
        var expected = File.ReadAllBytes(manifest);
        foreach (var content in new byte[]?[] { null, "{bad"u8.ToArray(),
            ConfigSync.CountryManifest("different"u8.ToArray(), CountryDatabase.Version.Sha256!),
            ConfigSync.CountryManifest(publisher.Export(), new string('0', 64)) })
        {
            if (content is null) File.Delete(manifest);
            else File.WriteAllBytes(manifest, content);
            replica.Check(follower, CancellationToken.None);
            Assert.NotNull(replica.Status.Problem);
            Assert.False(replica.Status.CountryDatabaseVerified);
            Assert.Same(previous, follower.Current);
            Assert.Empty(follower.History());
        }

        primary.Check(publisher, CancellationToken.None);
        Assert.Equal(expected, File.ReadAllBytes(manifest));
        replica.Check(follower, CancellationToken.None);
        Assert.Null(replica.Status.Problem);
        Assert.True(replica.Status.CountryDatabaseVerified);
        var snapshot = follower.Current;
        Assert.Equal(8060, snapshot.Config.Listen.HttpPort);
        Assert.Equal(["Office"], Assert.Single(snapshot.Config.Sites).TrustedCountryGroups);
        Assert.Equal("Office", Assert.Single(snapshot.Config.CountryGroups).Name);
        File.WriteAllBytes(manifest, ConfigSync.CountryManifest(publisher.Export(), new string('a', 64)));
        replica.Check(follower, CancellationToken.None);
        Assert.Contains("databases differ", replica.Status.Problem);
        Assert.Same(snapshot, follower.Current);
        Assert.Single(follower.History());

        File.Delete(manifest);
        File.WriteAllText(Path.Combine(shared.Path, "hyproxy.settings.json"), "{}");
        replica.Check(follower, CancellationToken.None);
        Assert.Contains("manifest is missing", replica.Status.Problem);
        Assert.Same(snapshot, follower.Current);
        Assert.Single(follower.History());
    }

    [Fact]
    public void A_follower_recovers_after_malformed_preview_settings_are_replaced()
    {
        using var shared = new TestFolder();
        var file = Path.Combine(shared.Path, "hyproxy.settings.json");
        var log = NullLogger<ConfigStore>.Instance;
        using var replica = new ConfigSync("follower", shared.Path, log);
        Edit("""{"listen":{"httpPort":8060},"requireTrustedCountry":true,"trustedCountries":["GB"]}""");
        using var follower = new ConfigStore(_folder.Paths, log, replica);
        var original = follower.Current;
        File.WriteAllText(file, """{"countryMode":"trustedOnly","\ud800":["FR"]}""");
        replica.Check(follower, CancellationToken.None);
        Assert.NotNull(follower.SyncStatus.Problem);
        Assert.Same(original, follower.Current);
        Assert.Empty(follower.History());

        File.WriteAllText(file, """{"countryMode":"TrustedOnly","trustedCountries":["FR"]}""");
        replica.Check(follower, CancellationToken.None);
        Assert.Contains("manifest is missing", follower.SyncStatus.Problem);
        Assert.Same(original, follower.Current);
        File.WriteAllBytes(Path.Combine(shared.Path, "hyproxy.country.json"),
            ConfigSync.CountryManifest(File.ReadAllBytes(file), CountryDatabase.Version.Sha256!));
        replica.Check(follower, CancellationToken.None);
        Assert.Null(follower.SyncStatus.Problem);
        Assert.Equal(8060, follower.Current.Config.Listen.HttpPort);
        Assert.True(follower.Current.Config.RequireTrustedCountry);
        Assert.Equal(["FR"], follower.Current.Config.TrustedCountries);
    }

    [Fact]
    public void A_publisher_with_no_local_settings_cannot_overwrite_an_existing_share()
    {
        using var shared = new TestFolder();
        var file = Path.Combine(shared.Path, "hyproxy.settings.json");
        var original = ConfigJson.Write(new ProxyConfig { Sites = [Site] });
        File.WriteAllBytes(file, original);
        var log = NullLogger<ConfigStore>.Instance;
        using var primary = new ConfigSync("publisher", shared.Path, log);
        using var store = new ConfigStore(_folder.Paths, log, primary);
        primary.Check(store, CancellationToken.None);
        Assert.NotNull(store.FileError);
        Assert.NotNull(store.SyncStatus.Problem);
        Assert.Equal(original, File.ReadAllBytes(file));
        Assert.False(File.Exists(_folder.Paths.Config));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_follower_without_working_local_settings_cannot_guess_its_listener_ports(bool damagedCopy)
    {
        using var shared = new TestFolder();
        var log = NullLogger<ConfigStore>.Instance;
        using var replica = new ConfigSync("follower", shared.Path, log);
        File.WriteAllBytes(Path.Combine(shared.Path, "hyproxy.settings.json"), ConfigJson.Write(new ProxyConfig { Sites = [Site] }));
        if (damagedCopy)
        {
            File.WriteAllText(_folder.Paths.LastGoodConfig, "{broken");
        }

        using var store = new ConfigStore(_folder.Paths, log, replica);
        replica.Check(store, CancellationToken.None);
        Assert.NotNull(store.FileError);
        Assert.Contains("restart", store.SyncStatus.Problem);
        Assert.Empty(store.Current.Config.Sites);
        Assert.False(File.Exists(_folder.Paths.Config));
        if (damagedCopy)
        {
            Assert.Equal("{broken", File.ReadAllText(_folder.Paths.LastGoodConfig));
        }
        else
        {
            Assert.False(File.Exists(_folder.Paths.LastGoodConfig));
        }

        File.WriteAllText(_folder.Paths.Config, """{"listen":{"httpPort":8060}}""");
        using var restarted = new ConfigStore(_folder.Paths, log, replica);
        replica.Check(restarted, CancellationToken.None);
        Assert.Null(restarted.SyncStatus.Problem);
        Assert.Equal(8060, restarted.Current.Config.Listen.HttpPort);
        Assert.Single(restarted.Current.Config.Sites);
    }

    [Fact]
    public void After_missing_files_and_a_share_outage_sync_recovers_without_losing_sites_or_local_ports()
    {
        using var shared = new TestFolder();
        using var local = new TestFolder();
        var log = NullLogger<ConfigStore>.Instance;
        var file = Path.Combine(shared.Path, "hyproxy.settings.json");
        using var primary = new ConfigSync("publisher", shared.Path, log);
        using var replica = new ConfigSync("follower", shared.Path, log);
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(new ProxyConfig { Listen = new() { HttpPort = 8050 }, Sites = [Site] }));
        File.WriteAllText(local.Paths.Config, """{"listen":{"httpPort":8060}}""");
        using (var publisher = new ConfigStore(_folder.Paths, log, primary))
        using (var follower = new ConfigStore(local.Paths, log, replica))
        {
            primary.Check(publisher, CancellationToken.None);
            replica.Check(follower, CancellationToken.None);
            Assert.Single(follower.Current.Config.Sites);
        }

        File.Delete(_folder.Paths.Config);
        File.Delete(local.Paths.Config);
        File.Delete(file);
        using var restarted = new ConfigStore(_folder.Paths, log, primary);
        using var cached = new ConfigStore(local.Paths, log, replica);
        primary.Check(restarted, CancellationToken.None);
        replica.Check(cached, CancellationToken.None);
        Assert.NotNull(restarted.SyncStatus.Problem);
        Assert.NotNull(cached.SyncStatus.Problem);
        Assert.False(File.Exists(file));
        Assert.Equal(8050, restarted.Current.Config.Listen.HttpPort);
        Assert.Equal(8060, cached.Current.Config.Listen.HttpPort);
        Assert.Single(restarted.Current.Config.Sites);
        Assert.Single(cached.Current.Config.Sites);

        File.WriteAllText(file, """{"sites":[],"sites":[]}""");
        replica.Check(cached, CancellationToken.None);
        Assert.NotNull(cached.SyncStatus.Problem);
        Assert.False(File.Exists(local.Paths.Config));
        Assert.Single(cached.Current.Config.Sites);

        File.Copy(_folder.Paths.LastGoodConfig, _folder.Paths.Config);
        restarted.LookForChanges();
        var blocked = Directory.CreateDirectory(file + ".new");
        primary.Check(restarted, CancellationToken.None);
        Assert.NotNull(restarted.SyncStatus.Problem);
        Assert.Equal("""{"sites":[],"sites":[]}""", File.ReadAllText(file));
        blocked.Delete();

        primary.Check(restarted, CancellationToken.None);
        replica.Check(cached, CancellationToken.None);
        Assert.Null(restarted.FileError);
        Assert.Null(restarted.SyncStatus.Problem);
        Assert.Null(cached.FileError);
        Assert.Null(cached.SyncStatus.Problem);
        Assert.Equal(cached.Export(), File.ReadAllBytes(local.Paths.Config));
        Assert.Equal(8060, cached.Current.Config.Listen.HttpPort);
        Assert.Equal("Intranet", Assert.Single(cached.Current.Config.Sites).Name);
    }

    [Fact]
    public void Misconfigured_synchronization_does_not_silently_enable_local_edits()
    {
        var log = NullLogger<ConfigStore>.Instance;
        Assert.Throws<ArgumentException>(() => new ConfigSync("follower", "relative", log));
        Assert.Throws<ArgumentException>(() => new ConfigSync(null, _folder.Path, log));
        Assert.Throws<ArgumentException>(() => new ConfigSync("unknown", _folder.Path, log));
    }

    [Fact]
    public async Task Watchers_propagate_valid_changes_and_stop_with_the_store()
    {
        using var shared = new TestFolder();
        using var local = new TestFolder();
        var log = NullLogger<ConfigStore>.Instance;
        Edit("{}");
        File.WriteAllText(local.Paths.Config, "{}");
        using var publisher = new ConfigStore(_folder.Paths, log, new ConfigSync("publisher", shared.Path, log));
        using var follower = new ConfigStore(local.Paths, log, new ConfigSync("follower", shared.Path, log));
        var publishing = publisher.WatchAsync();
        var following = follower.WatchAsync();
        try
        {
            await Eventually.TrueAsync(() => publisher.SyncStatus.Problem is null && follower.SyncStatus.Problem is null);
            publisher.Save(publisher.Current.Config with { Sites = [Site] }, publisher.Current.Version);
            await Eventually.TrueAsync(() => follower.Current.Version == publisher.Current.Version);
            Assert.Equal("Intranet", Assert.Single(follower.Current.Config.Sites).Name);
        }
        finally
        {
            publisher.Dispose();
            follower.Dispose();
            await Task.WhenAll(publishing, following).WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        }
    }
}
