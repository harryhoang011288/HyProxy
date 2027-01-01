namespace ReverseProxy.Config;

/// <summary>Isolate change diagnostics from commits, watcher polls and ordered notifications.</summary>
internal static class ConfigLog
{
    public static void TryWrite(Action write)
    {
        try
        {
            write();
        }
        catch (Exception)
        {
            // A formatter or provider can throw. Calling the same logger again risks recursion.
        }
    }
}
