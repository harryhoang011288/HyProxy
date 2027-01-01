namespace ReverseProxy.Hosting;

/// <summary>Orders actions within this process even if clocks repeat or move backwards.</summary>
internal readonly record struct ActionStamp(DateTimeOffset Time, long Sequence)
{
    private static long _sequence;

    public static ActionStamp Capture(TimeProvider time) => new(time.GetUtcNow(), Interlocked.Increment(ref _sequence));
}
