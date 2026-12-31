using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;
using ReverseProxy.Proxying;
using Yarp.ReverseProxy.Configuration;

namespace ReverseProxy.Tests;

public sealed class RouteReadinessTests : IDisposable
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);
    private readonly TestFolder _folder = new();
    private readonly RouteReadiness _ready = new();
    private readonly ConfigStore _store;
    private readonly InMemoryConfigProvider _provider;
    private IConfigChangeListener Listener => _ready;

    public RouteReadinessTests()
    {
        var log = NullLogger<ConfigStore>.Instance;
        _store = new(_folder.Paths, log, new ConfigSync(null, null, log));
        var active = _store.Current.Active;
        _provider = new(active.Routes, active.Clusters, active.Revision);
    }

    public void Dispose()
    {
        _store.Dispose();
        _folder.Dispose();
    }

    private ConfigSnapshot Change(params SiteConfig[] sites)
    {
        var before = _store.Current;
        var result = _store.Save(before.Config with { Sites = sites }, before.Version);
        Assert.Empty(result.Problems);
        Assert.False(result.Outdated);
        var active = result.Current.Active;
        _provider.Update(active.Routes, active.Clusters, active.Revision);
        return result.Current;
    }

    [Fact]
    public async Task An_empty_table_is_ready_only_after_application()
    {
        var config = _provider.GetConfig();
        Assert.Empty(config.Routes);
        var pending = _ready.WaitAsync(_store, Token);
        Listener.ConfigurationLoaded([config]);
        Assert.False(_ready.IsReady(_store.Current));
        Assert.False(pending.IsCompleted);
        Listener.ConfigurationApplied([config]);
        Assert.Same(_store.Current, await pending.WaitAsync(Timeout, Token));
        Assert.True(_ready.IsReady(_store.Current));
    }

    [Fact]
    public async Task Coalesced_updates_release_waiters_on_the_latest_table_even_if_an_intermediate_one_was_skipped()
    {
        Listener.ConfigurationApplied([_provider.GetConfig()]);
        Change(TestProxy.Site("one", "http://127.0.0.1:8081"));
        var first = _ready.WaitAsync(_store, Token);
        Assert.False(first.IsCompleted);
        var latest = Change(TestProxy.Site("two", "http://127.0.0.1:8082"));
        var second = _ready.WaitAsync(_store, Token);
        Listener.ConfigurationApplied([_provider.GetConfig()]);
        Assert.Same(latest, await first.WaitAsync(Timeout, Token));
        Assert.Same(latest, await second.WaitAsync(Timeout, Token));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Restoring_identical_content_requires_a_fresh_route_revision(bool intermediateFailed)
    {
        var original = _store.Current;
        Listener.ConfigurationApplied([_provider.GetConfig()]);
        Change(TestProxy.Site("one", "http://127.0.0.1:8081"));
        var intermediate = _provider.GetConfig();
        var restored = Change();
        Assert.Equal(original.Version, restored.Version);
        Assert.NotEqual(original.Active.Revision, restored.Active.Revision);
        Assert.False(_ready.IsReady(restored));
        var pending = _ready.WaitAsync(_store, Token);
        if (intermediateFailed)
        {
            Listener.ConfigurationApplyingFailed([intermediate], new InvalidOperationException());
        }
        else
        {
            Listener.ConfigurationApplied([intermediate]);
        }

        Assert.False(_ready.IsReady(restored));
        Assert.False(pending.IsCompleted);
        Listener.ConfigurationApplied([_provider.GetConfig()]);
        Assert.Same(restored, await pending.WaitAsync(Timeout, Token));
    }

    [Fact]
    public async Task Failed_application_releases_waiters_without_an_old_snapshot_and_a_later_change_recovers()
    {
        Listener.ConfigurationApplied([_provider.GetConfig()]);
        var failed = Change(TestProxy.Site("one", "http://127.0.0.1:8081"));
        var pending = _ready.WaitAsync(_store, Token);
        Listener.ConfigurationApplyingFailed([_provider.GetConfig()], new InvalidOperationException());
        Assert.False(_ready.IsReady(failed));
        Assert.Null(await pending.WaitAsync(Timeout, Token));
        Assert.Null(await _ready.WaitAsync(_store, Token).WaitAsync(Timeout, Token));

        var next = Change(TestProxy.Site("one", "http://127.0.0.1:8082"));
        var retry = _ready.WaitAsync(_store, Token);
        Assert.False(retry.IsCompleted);
        Listener.ConfigurationApplied([_provider.GetConfig()]);
        Assert.Same(next, await retry.WaitAsync(Timeout, Token));
    }

    [Fact]
    public async Task Cancelling_one_request_does_not_cancel_other_waiters()
    {
        using var visitor = CancellationTokenSource.CreateLinkedTokenSource(Token);
        var cancelled = _ready.WaitAsync(_store, visitor.Token);
        var other = _ready.WaitAsync(_store, Token);
        await visitor.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled.WaitAsync(Timeout, Token));
        Assert.False(other.IsCompleted);
        Listener.ConfigurationApplied([_provider.GetConfig()]);
        Assert.Same(_store.Current, await other.WaitAsync(Timeout, Token));
    }

    private sealed class QueuedTimers : TimeProvider
    {
        public Queue<Action> Callbacks { get; } = new();

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            Callbacks.Enqueue(() => callback(state));
            return base.CreateTimer(callback, state, global::System.Threading.Timeout.InfiniteTimeSpan, global::System.Threading.Timeout.InfiniteTimeSpan);
        }
    }

    [Fact]
    public void Queued_retries_cannot_replace_a_restored_revision_or_publish_after_stop()
    {
        var time = new QueuedTimers();
        var calls = new List<string>();
        using var publication = new RoutePublication(_store, time, active => calls.Add(active.Revision));
        var first = _store.Current;
        publication.Apply(first);
        publication.Report(first.Active.Revision, false);
        var intermediate = Change(TestProxy.Site("one", "http://127.0.0.1:8081"));
        publication.Apply(intermediate);
        publication.Report(intermediate.Active.Revision, false);
        var restored = Change();
        publication.Apply(restored);
        publication.Report(restored.Active.Revision, false);
        Assert.Equal(first.Version, restored.Version);
        Assert.Equal("retrying", publication.Status(restored).State);
        time.Callbacks.Dequeue()();
        time.Callbacks.Dequeue()();
        Assert.Equal(0, publication.Status(restored).Retries);
        publication.Dispose();
        time.Callbacks.Dequeue()();
        Assert.Equal([first.Active.Revision, intermediate.Active.Revision, restored.Active.Revision], calls);
    }
}
