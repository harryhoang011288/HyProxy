namespace ReverseProxy.Waf;

internal sealed record InspectionStatus(bool Enabled, string Preparation, string Engine, string LastEvaluation,
    long Completed, long EngineErrors, long Timeouts, InspectionQueueStatus Queue);

/// <summary>Process lifetime, across all sites. Preparation and visitor evaluations have separate outcomes.</summary>
internal sealed class InspectionHealth
{
    private string _last = "none";
    private long _completed;
    private long _engineErrors;
    private long _timeouts;

    public void Record(string outcome)
    {
        switch (outcome)
        {
            case "succeeded": Interlocked.Increment(ref _completed); break;
            case "engine": Interlocked.Increment(ref _engineErrors); break;
            case "timeout": Interlocked.Increment(ref _timeouts); break;
            case "inputLimit" or "invalidUri": break;
            default: return;
        }
        Volatile.Write(ref _last, outcome);
    }

    public InspectionStatus Status(bool enabled, bool? preparation, bool built, InspectionQueueStatus queue) =>
        new(enabled, preparation switch { null => "unused", true => "succeeded", false => "failed" },
            built ? "ready" : preparation == false ? "unavailable" : "uninitialized",
            Volatile.Read(ref _last), Interlocked.Read(ref _completed), Interlocked.Read(ref _engineErrors),
            Interlocked.Read(ref _timeouts), queue);
}
