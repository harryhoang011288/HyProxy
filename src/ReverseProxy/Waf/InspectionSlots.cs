using System.Diagnostics;
using System.Threading.RateLimiting;

namespace ReverseProxy.Waf;

internal sealed record InspectionQueueStatus(int Permits, int Active, int QueueLimit, int Depth, int PeakDepth,
    long Waits, double TotalWaitMs, double MaxWaitMs, long Full, long Expired, long Cancelled);

/// <summary>Share evaluation capacity across sites. Bound both queued requests and their wait.</summary>
internal sealed class InspectionSlots(int permits, int queueLimit, TimeSpan wait) : IDisposable
{
    private readonly ConcurrencyLimiter _limiter = new(new()
    {
        PermitLimit = permits,
        QueueLimit = queueLimit,
        QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
    });
    private readonly Lock _metrics = new();
    private int _peakDepth;
    private long _waits, _full, _expired, _cancelled;
    private double _totalWaitMs, _maxWaitMs;

    public InspectionQueueStatus Status()
    {
        lock (_metrics)
        {
            var stats = _limiter.GetStatistics()!; // ConcurrencyLimiter always supplies statistics.
            int depth = (int)stats.CurrentQueuedCount;
            _peakDepth = Math.Max(_peakDepth, depth);
            return new(permits, permits - (int)stats.CurrentAvailablePermits, queueLimit, depth, _peakDepth,
                _waits, _totalWaitMs, _maxWaitMs, _full, _expired, _cancelled);
        }
    }

    public async ValueTask<RateLimitLease> EnterAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var lease = _limiter.AttemptAcquire();
        if (lease.IsAcquired)
        {
            return lease;
        }
        lease.Dispose();

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(wait);
        long started = Stopwatch.GetTimestamp();
        bool queued = false;
        try
        {
            var pending = _limiter.AcquireAsync(cancellationToken: deadline.Token);
            queued = !pending.IsCompleted;
            if (queued)
            {
                // Observe the limiter itself. A granted visitor can still be waiting for its continuation.
                int depth = (int)_limiter.GetStatistics()!.CurrentQueuedCount;
                lock (_metrics) _peakDepth = Math.Max(_peakDepth, Math.Max(1, depth));
            }
            lease = await pending;
            if (lease.IsAcquired)
            {
                return lease;
            }
            lease.Dispose();
            lock (_metrics) _full++;
        }
        catch (OperationCanceledException)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                lock (_metrics) _cancelled++;
                throw;
            }
            // A capacity deadline is distinct from the engine's regex timeout.
            lock (_metrics) _expired++;
        }
        finally
        {
            // Only completed waits contribute to the duration statistics. Full queues reject immediately.
            if (queued)
            {
                var ms = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                lock (_metrics)
                {
                    _waits++;
                    _totalWaitMs += ms;
                    _maxWaitMs = Math.Max(_maxWaitMs, ms);
                }
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        throw new CoreRules.IncompleteException("busy");
    }

    public void Dispose() => _limiter.Dispose();
}
