using Microsoft.Extensions.Logging;

namespace ReverseProxy.Hosting;

/// <summary>
/// Event IDs, as they appear in the Windows Application log under the source "ReverseProxy".
/// They are listed in the README so monitoring tools can watch for them; don't renumber them.
/// </summary>
public static class AppEvents
{
    public static readonly EventId Started = new(100, nameof(Started));
    public static readonly EventId Stopped = new(101, nameof(Stopped));
    public static readonly EventId PortOpen = new(110, nameof(PortOpen));
    public static readonly EventId PortUnavailable = new(111, nameof(PortUnavailable));
    public static readonly EventId PortShared = new(112, nameof(PortShared));
    public static readonly EventId PortCheckFailed = new(113, nameof(PortCheckFailed));
    public static readonly EventId PortCheckRecovered = new(114, nameof(PortCheckRecovered));
    public static readonly EventId ConfigChanged = new(120, nameof(ConfigChanged));
    public static readonly EventId ConfigInvalid = new(121, nameof(ConfigInvalid));
    public static readonly EventId PublisherUnhealthy = new(122, nameof(PublisherUnhealthy));
    public static readonly EventId PublisherRecovered = new(123, nameof(PublisherRecovered));
    public static readonly EventId SyncFailed = new(124, nameof(SyncFailed));
    public static readonly EventId SyncRecovered = new(125, nameof(SyncRecovered));
    public static readonly EventId RecoveryCopyFailed = new(126, nameof(RecoveryCopyFailed));
    public static readonly EventId RecoveryCopyRestored = new(127, nameof(RecoveryCopyRestored));
    public static readonly EventId ServerDown = new(200, nameof(ServerDown));
    public static readonly EventId ServerUp = new(201, nameof(ServerUp));
    public static readonly EventId WindowsSignIn = new(210, nameof(WindowsSignIn));
    public static readonly EventId RequestLoop = new(211, nameof(RequestLoop));
    public static readonly EventId WafMatch = new(212, nameof(WafMatch));
    public static readonly EventId CertificateMissing = new(300, nameof(CertificateMissing));
    public static readonly EventId CertificateExpiring = new(301, nameof(CertificateExpiring));
    public static readonly EventId CertificateUnusable = new(302, nameof(CertificateUnusable));
    public static readonly EventId SignedIn = new(400, nameof(SignedIn));
    public static readonly EventId SignInFailed = new(401, nameof(SignInFailed));
    public static readonly EventId PasswordChanged = new(402, nameof(PasswordChanged));
    public static readonly EventId AccountChanged = new(403, nameof(AccountChanged));
    public static readonly EventId AuditFailed = new(404, nameof(AuditFailed));
    public static readonly EventId SettingsCommitted = new(405, nameof(SettingsCommitted));
    public static readonly EventId SettingsExportPrepared = new(406, nameof(SettingsExportPrepared));
    public static readonly EventId TrafficLogFailed = new(500, nameof(TrafficLogFailed));
    public static readonly EventId TrafficDropped = new(501, nameof(TrafficDropped));
    public static readonly EventId RetentionFailed = new(502, nameof(RetentionFailed));
    public static readonly EventId RetentionRecovered = new(503, nameof(RetentionRecovered));

    /// <summary>Guard only diagnostics. A failed provider must not interrupt recovery or cleanup.</summary>
    internal static void TryWrite(Action write)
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
