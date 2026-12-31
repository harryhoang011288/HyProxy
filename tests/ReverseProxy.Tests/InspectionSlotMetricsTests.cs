using System.Threading.RateLimiting;
using ReverseProxy.Waf;

namespace ReverseProxy.Tests;

public class InspectionSlotMetricsTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Waits_count_completed_queue_entries_and_distinguish_full_queues_from_cancellations()
    {
        using var slots = new InspectionSlots(1, 2, TimeSpan.FromSeconds(30));
        using var visitor = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task<RateLimitLease> second;
        using (var active = await slots.EnterAsync(Token))
        {
            var first = slots.EnterAsync(visitor.Token).AsTask();
            second = slots.EnterAsync(Token).AsTask();
            Assert.Equal(new InspectionQueueStatus(1, 1, 2, 2, 2, 0, 0, 0, 0, 0, 0), slots.Status());
            var full = await Assert.ThrowsAsync<CoreRules.IncompleteException>(() => slots.EnterAsync(Token).AsTask());
            Assert.Equal("busy", full.Category);
            Assert.Equal(1, slots.Status().Full);
            Assert.Equal(0, slots.Status().Waits);

            await visitor.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(TimeSpan.FromSeconds(5), Token));
            var cancelled = slots.Status();
            Assert.Equal(1, cancelled.Active);
            Assert.Equal(1, cancelled.Depth);
            Assert.Equal(1, cancelled.Waits);
            Assert.Equal(1, cancelled.Cancelled);
            Assert.Equal(0, cancelled.Expired);
            Assert.Equal(cancelled.MaxWaitMs, cancelled.TotalWaitMs);
        }

        using (var granted = await second.WaitAsync(TimeSpan.FromSeconds(5), Token))
        {
            Assert.True(granted.IsAcquired);
            Assert.Equal(1, slots.Status().Active);
        }
        var done = slots.Status();
        Assert.Equal(0, done.Active);
        Assert.Equal(0, done.Depth);
        Assert.Equal(2, done.PeakDepth);
        Assert.Equal(2, done.Waits);
        Assert.True(done.TotalWaitMs >= done.MaxWaitMs);
        Assert.True(done.MaxWaitMs > 0);
        using (var immediate = await slots.EnterAsync(Token)) Assert.True(immediate.IsAcquired);
        Assert.Equal(done, slots.Status());
    }

    [Fact]
    public async Task Expiry_counts_one_wait_without_consuming_the_next_permit()
    {
        using var slots = new InspectionSlots(1, 1, TimeSpan.FromMilliseconds(100));
        using (var active = await slots.EnterAsync(Token))
        {
            var expiry = await Assert.ThrowsAsync<CoreRules.IncompleteException>(
                () => slots.EnterAsync(Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), Token));
            Assert.Equal("busy", expiry.Category);
            var result = slots.Status();
            Assert.Equal(1, result.Active);
            Assert.Equal(1, result.Expired);
            Assert.Equal(1, result.Waits);
            Assert.Equal(0, result.Full);
            Assert.Equal(0, result.Cancelled);
            Assert.Equal(0, result.Depth);
            Assert.Equal(result.MaxWaitMs, result.TotalWaitMs);
            Assert.True(result.MaxWaitMs > 0);
        }
        using var next = await slots.EnterAsync(Token);
        Assert.True(next.IsAcquired);
        Assert.Equal(1, slots.Status().Waits);
    }
}
