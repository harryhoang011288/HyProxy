using ReverseProxy.Config;
using Yarp.ReverseProxy.Configuration;

namespace ReverseProxy.Proxying;

/// <summary>Publishing settings and applying the corresponding YARP route table are separate steps.</summary>
internal sealed class RouteReadiness : IConfigChangeListener
{
    private sealed record State(string? Revision, bool Applied)
    {
        public TaskCompletionSource Changed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private State _state = new(null, false);

    public event Action<string?, bool>? Reported;

    public bool IsReady(ConfigSnapshot snapshot) =>
        Volatile.Read(ref _state) is { Applied: true } state && state.Revision == snapshot.Active.Revision;

    public async Task<ConfigSnapshot?> WaitAsync(ConfigStore store, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Read the signal first so a concurrent application cannot strand us on the next signal.
            var state = Volatile.Read(ref _state);
            var snapshot = store.Current;
            if (state.Revision == snapshot.Active.Revision)
            {
                return state.Applied ? snapshot : null;
            }

            // YARP can coalesce edits. Recheck the latest settings after each notification.
            await state.Changed.Task.WaitAsync(cancellationToken);
        }
    }

    public void ConfigurationApplied(IReadOnlyList<IProxyConfig> proxyConfigs) => Publish(proxyConfigs, true);

    public void ConfigurationApplyingFailed(IReadOnlyList<IProxyConfig> proxyConfigs, Exception exception) =>
        Publish(proxyConfigs, false);

    private void Publish(IReadOnlyList<IProxyConfig> configs, bool applied)
    {
        // HyProxy registers a single in-memory provider, including when there are no routes.
        var next = new State(configs.Single().RevisionId, applied);
        Interlocked.Exchange(ref _state, next).Changed.TrySetResult();
        Reported?.Invoke(next.Revision, applied);
    }

    public void ConfigurationLoaded(IReadOnlyList<IProxyConfig> proxyConfigs) { }
    public void ConfigurationLoadingFailed(IProxyConfigProvider configProvider, Exception exception) { }
}
