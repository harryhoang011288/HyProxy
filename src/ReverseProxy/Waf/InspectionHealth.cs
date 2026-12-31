namespace ReverseProxy.Waf;

internal sealed record InspectionStatus(bool Enabled, string Preparation, string Engine, string LastEvaluation,
    long Completed, long EngineErrors, long Timeouts, InspectionQueueStatus Queue, double TotalEvaluationMs);

/// <summary>Process lifetime, across all sites. Preparation and visitor evaluations have separate outcomes.</summary>
internal sealed class InspectionHealth
{
    // Keep the completed count and its cumulative duration consistent in each snapshot.
    private readonly Lock _metrics = new();
    private string _last = "none";
    private long _completed;
    private TimeSpan _totalEvaluation;
    private long _engineErrors;
    private long _timeouts;

    public void Record(string outcome, TimeSpan elapsed = default)
    {
        lock (_metrics)
        {
            switch (outcome)
            {
                case "succeeded":
                    _completed++;
                    _totalEvaluation += elapsed;
                    break;
                case "engine": _engineErrors++; break;
                case "timeout": _timeouts++; break;
                case "inputLimit" or "invalidUri": break;
                default: return;
            }
            _last = outcome;
        }
    }

    public InspectionStatus Status(bool enabled, bool? preparation, bool built, InspectionQueueStatus queue)
    {
        lock (_metrics)
        {
            return new(enabled, preparation switch { null => "unused", true => "succeeded", false => "failed" },
                built ? "ready" : preparation == false ? "unavailable" : "uninitialized",
                _last, _completed, _engineErrors, _timeouts, queue, _totalEvaluation.TotalMilliseconds);
        }
    }
}
