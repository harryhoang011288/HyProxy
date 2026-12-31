using ReverseProxy.Config;

namespace ReverseProxy.Proxying;

internal sealed record RouteStatus(string CommittedRevision, string? AppliedRevision, string State,
    long PendingMilliseconds, int Retries, string? Failure);

/// <summary>One writer for settings publications and bounded retries of a failed YARP application.</summary>
internal sealed class RoutePublication(ConfigStore store, TimeProvider time, Action<ActiveConfig> update) : IDisposable
{
    private static readonly int[] DelaysMs = [100, 300, 900];
    private readonly Lock _gate = new();
    private string _revision = store.Current.Active.Revision;
    private string? _applied;
    private long _started = time.GetTimestamp();
    private int _retries;
    private ITimer? _timer;
    private bool _failed;
    private bool _stopped;

    public RouteStatus Status(ConfigSnapshot snapshot)
    {
        lock (_gate)
        {
            string revision = snapshot.Active.Revision;
            bool current = revision == _revision;
            bool ready = revision == _applied && !_failed && current;
            bool failed = current && _failed;
            string state = ready ? "ready" : !failed ? "pending" : _timer is null ? "failed" : "retrying";
            return new(revision, _applied, state,
                ready || !current ? 0 : (long)time.GetElapsedTime(_started).TotalMilliseconds,
                current ? _retries : 0, failed ? "The proxy could not apply the current routes." : null);
        }
    }

    public void Apply(ConfigSnapshot snapshot)
    {
        lock (_gate)
        {
            if (_stopped || !ReferenceEquals(snapshot, store.Current)) return;
            CancelTimer();
            _revision = snapshot.Active.Revision;
            _started = time.GetTimestamp();
            _retries = 0;
            _failed = false;
            Publish(snapshot.Active);
        }
    }

    public void Report(string? revision, bool applied)
    {
        lock (_gate)
        {
            if (_stopped) return;
            if (applied) _applied = revision;
            if (revision != _revision) return;
            _failed = !applied;
            if (applied)
            {
                CancelTimer();
            }
            else if (_timer is null && _retries < DelaysMs.Length)
            {
                var attempt = _retries;
                _timer = time.CreateTimer(_ => Retry(revision, attempt), null,
                    TimeSpan.FromMilliseconds(DelaysMs[attempt]), Timeout.InfiniteTimeSpan);
            }
        }
    }

    private void Retry(string revision, int attempt)
    {
        lock (_gate)
        {
            // A disposed timer can already be queued. A restored version also has a new route revision.
            var active = store.Current.Active;
            if (_stopped || !_failed || _revision != revision || active.Revision != revision || attempt != _retries) return;
            CancelTimer();
            _retries++;
            _failed = false;
            Publish(active);
        }
    }

    private void Publish(ActiveConfig active)
    {
        try
        {
            update(active);
        }
        catch (Exception)
        {
            // A synchronous provider failure has no YARP completion callback. Never leak its exception.
            Report(active.Revision, false);
        }
    }

    private void CancelTimer()
    {
        _timer?.Dispose();
        _timer = null;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _stopped = true;
            CancelTimer();
        }
    }
}
