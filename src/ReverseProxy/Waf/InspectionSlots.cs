using System.Threading.RateLimiting;

namespace ReverseProxy.Waf;

/// <summary>Share evaluation capacity across sites. Bound both queued requests and their wait.</summary>
internal sealed class InspectionSlots(int permits, int queueLimit, TimeSpan wait) : IDisposable
{
    private readonly ConcurrencyLimiter _limiter = new(new()
    {
        PermitLimit = permits,
        QueueLimit = queueLimit,
        QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
    });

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
        try
        {
            lease = await _limiter.AcquireAsync(cancellationToken: deadline.Token);
            if (lease.IsAcquired)
            {
                return lease;
            }
            lease.Dispose();
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // A capacity deadline is distinct from the engine's regex timeout.
        }

        cancellationToken.ThrowIfCancellationRequested();
        throw new CoreRules.IncompleteException("busy");
    }

    public void Dispose() => _limiter.Dispose();
}
