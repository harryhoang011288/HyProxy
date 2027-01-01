using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using ReverseProxy.Hosting;

namespace ReverseProxy.Tls;

/// <summary>
/// Finds the certificate for each host name in the Windows certificate store (Local Computer, Personal).
/// The store is read again every minute, so a renewed certificate is used without a restart.
/// </summary>
public sealed class CertificateCatalog : IDisposable
{
    public static readonly TimeSpan RefreshInterval = TimeSpan.FromMinutes(1);
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    private readonly Func<X509Store> _openStore;
    private readonly TimeProvider _time;
    private readonly ILogger _log;
    private readonly Lock _refreshing = new();
    private readonly CancellationTokenSource _stopping = new();
    private readonly Dictionary<string, DateTimeOffset> _reportedMissing = new(StringComparer.OrdinalIgnoreCase);
    private volatile Snapshot _snapshot = Snapshot.Empty;

    public CertificateCatalog(StoreLocation location, TimeProvider time, ILogger<CertificateCatalog> log)
        : this(() => new X509Store(StoreName.My, location, OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly), time, log)
    {
    }

    internal CertificateCatalog(Func<X509Store> openStore, TimeProvider time, ILogger<CertificateCatalog> log)
    {
        (_openStore, _time, _log) = (openStore, time, log);
        Refresh();
    }

    /// <summary>Every certificate in the store that has a private key, including unusable ones.</summary>
    public IReadOnlyList<CertificateEntry> All => _snapshot.Entries;

    /// <summary>Why the store could not be read, or null.</summary>
    public string? StoreError { get; private set; }

    /// <summary>
    /// The certificate for a host name: an exact match first, then a wildcard. Among several, one that this
    /// server trusts, then the one issued last, which after a renewal is the new one.
    /// </summary>
    public CertificateEntry? Find(string host)
    {
        var now = _time.GetUtcNow();
        var snapshot = _snapshot;
        return Best(snapshot.ByName.GetValueOrDefault(host)) ?? Best(snapshot.ByName.GetValueOrDefault(WildcardFor(host)));

        CertificateEntry? Best(CertificateEntry[]? candidates) => candidates?.FirstOrDefault(entry => entry.IsValidAt(now));
    }

    /// <summary>Logs once an hour per name that visitors ask for a name without a certificate.</summary>
    public void ReportMissing(string host)
    {
        lock (_reportedMissing)
        {
            var now = _time.GetUtcNow();
            if (_reportedMissing.TryGetValue(host, out var last) && now - last < TimeSpan.FromHours(1))
            {
                return;
            }

            if (_reportedMissing.Count >= 1000)
            {
                _reportedMissing.Clear();
            }

            _reportedMissing[host] = now;
        }

        AppEvents.TryWrite(() => _log.LogWarning(AppEvents.CertificateMissing,
            "A visitor asked for https://{Host}, but the Windows certificate store has no valid certificate for that name.", host));
    }

    public async Task WatchAsync()
    {
        using var timer = new PeriodicTimer(RefreshInterval, _time);
        try
        {
            while (await timer.WaitForNextTickAsync(_stopping.Token))
            {
                Refresh();
            }
        }
        catch (OperationCanceledException)
        {
            // Stopping.
        }
    }

    /// <summary>Reads the store again and picks up new, renewed and removed certificates.</summary>
    public void Refresh()
    {
        lock (_refreshing)
        {
            var known = _snapshot.Entries.ToDictionary(entry => entry.Certificate.Thumbprint);
            var entries = new List<CertificateEntry>();
            try
            {
                using var store = _openStore();
                foreach (var certificate in store.Certificates)
                {
                    if (known.TryGetValue(certificate.Thumbprint, out var entry))
                    {
                        entries.Add(entry);
                        certificate.Dispose();
                    }
                    else if (certificate.HasPrivateKey && IsForServers(certificate))
                    {
                        entries.Add(Inspect(certificate));
                    }
                    else
                    {
                        certificate.Dispose();
                    }
                }

                StoreError = null;
            }
            catch (CryptographicException ex)
            {
                // Keep using the certificates that are already loaded.
                var wasAvailable = StoreError is null;
                StoreError = ex.Message;
                if (wasAvailable)
                {
                    AppEvents.TryWrite(() => _log.LogError(AppEvents.CertificateUnusable,
                        "The Windows certificate store can't be read: {Problem}", StoreError));
                }

                return;
            }

            // Replaced entries are not disposed: connections being set up right now may still use them.
            _snapshot = new Snapshot(entries);
        }
    }

    public void Dispose() => _stopping.Cancel();

    private CertificateEntry Inspect(X509Certificate2 certificate)
    {
        string? problem = null;
        SslStreamCertificateContext? context = null;
        try
        {
            using AsymmetricAlgorithm? key = certificate.GetRSAPrivateKey() ?? (AsymmetricAlgorithm?)certificate.GetECDsaPrivateKey();
            if (key is null)
            {
                problem = "Its key type is not supported";
            }
            else
            {
                context = SslStreamCertificateContext.Create(certificate, additionalCertificates: null, offline: true);
            }
        }
        catch (CryptographicException ex)
        {
            problem = $"Its private key can't be read: {ex.Message}";
        }

        var entry = new CertificateEntry(certificate, NamesOf(certificate), IsTrusted(certificate), context, problem);
        if (problem is not null)
        {
            var subject = certificate.Subject;
            AppEvents.TryWrite(() => _log.LogWarning(AppEvents.CertificateUnusable,
                "The certificate {Subject} can't be used. {Problem}", subject, problem));
        }

        return entry;
    }

    private static bool IsForServers(X509Certificate2 certificate) =>
        certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault() is not { } usage
        || usage.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == ServerAuthentication);

    private static string[] NamesOf(X509Certificate2 certificate)
    {
        var names = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault()?.EnumerateDnsNames().ToArray();
        if (names is null or { Length: 0 })
        {
            // Old certificates carry the name only in the subject.
            names = [certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false)];
        }

        return [.. names.Select(name => name.ToLowerInvariant()).Distinct()];
    }

    private static bool IsTrusted(X509Certificate2 certificate)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
        return chain.Build(certificate);
    }

    private static string WildcardFor(string host) => host.IndexOf('.') is > 0 and var dot ? "*" + host[dot..] : host;

    private sealed class Snapshot
    {
        public static readonly Snapshot Empty = new([]);

        public Snapshot(IReadOnlyList<CertificateEntry> entries)
        {
            Entries = entries;
            ByName = entries.Where(entry => entry.Context is not null)
                .SelectMany(entry => entry.Names.Select(name => (name, entry)))
                .GroupBy(pair => pair.name, pair => pair.entry, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(
                    group => group.Key,
                    group => group.OrderByDescending(entry => entry.Trusted)
                        .ThenByDescending(entry => entry.Certificate.NotBefore)
                        .ThenByDescending(entry => entry.Certificate.NotAfter)
                        .ToArray(),
                    StringComparer.OrdinalIgnoreCase);
        }

        public IReadOnlyList<CertificateEntry> Entries { get; }
        public Dictionary<string, CertificateEntry[]> ByName { get; }
    }
}

/// <param name="Trusted">Whether this server itself trusts the issuer.</param>
/// <param name="Context">The certificate with its chain, ready for use; null if it can't be used.</param>
/// <param name="Problem">Why it can't be used, or null.</param>
public sealed record CertificateEntry(
    X509Certificate2 Certificate, IReadOnlyList<string> Names, bool Trusted, SslStreamCertificateContext? Context, string? Problem)
{
    public bool IsValidAt(DateTimeOffset moment) =>
        moment.UtcDateTime >= Certificate.NotBefore.ToUniversalTime() && moment.UtcDateTime <= Certificate.NotAfter.ToUniversalTime();
}
