using Microsoft.Extensions.Logging;

namespace ReverseProxy.Tests;

/// <summary>Observe or fail a selected event without changing the behavior of the other providers.</summary>
internal sealed class EventObserver(EventId observed) : ILoggerProvider, ILogger
{
    private int _count;
    public int Count => Volatile.Read(ref _count);
    public Action? OnEvent { get; set; }

    public static EventObserver Failing(EventId observed) =>
        new(observed) { OnEvent = () => throw new InvalidOperationException("Test provider failed.") };

    public ILogger CreateLogger(string categoryName) => this;
    public void Dispose() { }
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel level, EventId id, TState state, Exception? error, Func<TState, Exception?, string> formatter)
    {
        if (id != observed) return;
        Interlocked.Increment(ref _count);
        OnEvent?.Invoke();
    }
}
