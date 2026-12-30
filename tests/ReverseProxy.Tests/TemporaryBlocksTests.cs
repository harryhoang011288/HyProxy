using System.Net;
using ReverseProxy.Config;
using ReverseProxy.Waf;

namespace ReverseProxy.Tests;

public sealed class TemporaryBlocksTests
{
    private static readonly DateTimeOffset Start = new(2026, 3, 1, 12, 0, 59, 500, TimeSpan.Zero);
    private static readonly IPAddress Client = IPAddress.Loopback;
    private static readonly WafTemporaryBlock Settings = new() { Strikes = 2, WindowSeconds = 10, DurationSeconds = 5 };

    [Fact]
    public void The_first_strike_starts_a_fixed_window_and_the_threshold_starts_the_block()
    {
        var tracker = new TemporaryBlocks(Settings with { Strikes = 3 });
        tracker.Strike("site", Client, Start);
        tracker.Strike("site", Client, Start.AddSeconds(9));
        tracker.Strike("site", Client, Start.AddSeconds(10));
        Assert.False(tracker.IsBlocked("site", Client, Start.AddSeconds(10)));
        tracker.Strike("site", Client, Start.AddSeconds(11));
        Assert.False(tracker.IsBlocked("site", Client, Start.AddSeconds(11)));
        var blockedAt = Start.AddSeconds(12);
        tracker.Strike("site", Client, blockedAt);
        Assert.True(tracker.IsBlocked("site", Client, blockedAt));
        var expires = blockedAt.AddSeconds(5);
        tracker.Strike("site", Client, expires.AddTicks(-1));
        Assert.True(tracker.IsBlocked("site", Client, expires.AddTicks(-1)));
        Assert.False(tracker.IsBlocked("site", Client, expires));
        tracker.Strike("site", Client, expires);
        Assert.False(tracker.IsBlocked("site", Client, expires));
    }

    [Fact]
    public void Only_the_same_site_and_normalized_peer_share_state_within_one_policy_instance()
    {
        var tracker = new TemporaryBlocks(Settings);
        tracker.Strike("Portal", Client, Start);
        tracker.Strike("portal", Client.MapToIPv6(), Start);
        Assert.True(tracker.IsBlocked("PORTAL", Client, Start));
        Assert.False(tracker.IsBlocked("Other", Client, Start));
        Assert.False(tracker.IsBlocked("Portal", IPAddress.IPv6Loopback, Start));
        Assert.False(new TemporaryBlocks(Settings).IsBlocked("Portal", Client, Start));

        tracker.Strike("Portal", IPAddress.Parse("fe80::1%4"), Start);
        tracker.Strike("Portal", IPAddress.Parse("fe80::1%7"), Start);
        Assert.True(tracker.IsBlocked("Portal", IPAddress.Parse("fe80::1"), Start));
    }

    [Fact]
    public void Capacity_preserves_active_pairs_and_reuses_the_earliest_expired_deadline()
    {
        var tracker = new TemporaryBlocks(Settings);
        tracker.Strike("site", Client, Start);
        for (var i = 1; i < 10_000; i++)
        {
            tracker.Strike("site", new IPAddress(new byte[] { 10, 0, (byte)(i >> 8), (byte)i }), Start);
        }

        var other = IPAddress.IPv6Loopback;
        tracker.Strike("site", other, Start);
        tracker.Strike("site", other, Start);
        Assert.False(tracker.IsBlocked("site", other, Start));
        tracker.Strike("site", Client, Start);
        Assert.True(tracker.IsBlocked("site", Client, Start));
        // The block expires sooner than the other 9,999 strike windows. No lookup clears it first.
        var expiry = Start.AddSeconds(5);
        tracker.Strike("site", other, expiry);
        Assert.False(tracker.IsBlocked("site", other, expiry));
        tracker.Strike("site", other, expiry);
        Assert.True(tracker.IsBlocked("site", other, expiry));
    }

    [Fact]
    public void Concurrent_strikes_count_once_each_and_hits_never_extend_a_longer_block()
    {
        var tracker = new TemporaryBlocks(Settings with { Strikes = 100, DurationSeconds = 60 });
        var options = new ParallelOptions { CancellationToken = TestContext.Current.CancellationToken };
        Parallel.For(0, 99, options, _ => tracker.Strike("site", Client, Start));
        Assert.False(tracker.IsBlocked("site", Client, Start));
        tracker.Strike("site", Client, Start);
        Assert.True(tracker.IsBlocked("site", Client, Start));
        Parallel.For(0, 100, options, _ => tracker.Strike("site", Client, Start.AddSeconds(55)));
        Assert.True(tracker.IsBlocked("site", Client, Start.AddSeconds(59)));
        Assert.False(tracker.IsBlocked("site", Client, Start.AddSeconds(60)));
    }
}
