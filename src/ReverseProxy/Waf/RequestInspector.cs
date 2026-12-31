using System.Collections.Frozen;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.WebUtilities;
using ReverseProxy.Access;
using ReverseProxy.Config;

namespace ReverseProxy.Waf;

/// <summary>One decision. Only scored matches carry a threshold and bounded contributing rule IDs.</summary>
internal readonly record struct WafMatch(string Rule, int Status = StatusCodes.Status403Forbidden, int? Score = null,
    int? Threshold = null, IReadOnlyList<string>? Contributors = null, bool ContributorsTruncated = false,
    string? FailureCategory = null)
{
    public static readonly WafMatch BodySize = new("bodySize", StatusCodes.Status413PayloadTooLarge);
}

/// <summary>Compiled once per policy. Inspect the incoming request without changing what YARP forwards.</summary>
internal sealed class RequestInspector(WafSettings policy)
{
    private readonly FrozenSet<string> _methods = policy.AllowedMethods.ToFrozenSet(StringComparer.Ordinal);
    private readonly PathPattern[] _paths = [.. policy.BlockedPaths.Select(path => new PathPattern(path))];
    private readonly FrozenSet<string> _query = policy.BlockedQueryNames.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public ProtectionInspector? Protection { get; } = policy.Protection is { } protection
        ? new(protection, policy.Mode == WafMode.Block) : null;
    public AdvancedInspector? Advanced { get; } = policy.Advanced is { } advanced ? new(advanced) : null;
    public bool Blocking => policy.Mode == WafMode.Block;
    public int BodyLimit => policy.MaxBodyBytes;

    public static RequestInspector? Create(WafSettings? settings) =>
        settings is null or { Mode: WafMode.Off } ? null : new(settings);

    // First match wins. Any body of unknown length is handled separately, after these cheap checks.
    public WafMatch? Inspect(HttpRequest request, RequestPath path)
    {
        if (_methods.Count != 0 && !_methods.Contains(request.Method))
        {
            return new("method");
        }

        if (policy.MaxUrlBytes > 0 &&
            Encoding.UTF8.GetByteCount(request.HttpContext.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget) > policy.MaxUrlBytes)
        {
            return new("urlSize", StatusCodes.Status414UriTooLong);
        }

        if (policy.MaxHeaderBytes > 0 && HeaderBytes(request.Headers) > policy.MaxHeaderBytes)
        {
            return new("headerSize", StatusCodes.Status431RequestHeaderFieldsTooLarge);
        }

        if (BodyLimit > 0 && request.ContentLength > BodyLimit)
        {
            return WafMatch.BodySize;
        }

        foreach (var pattern in _paths)
        {
            if (pattern.Matches(path.Literal) || pattern.Matches(path.Lenient))
            {
                return new("path");
            }
        }

        if (_query.Count != 0 && request.QueryString.HasValue)
        {
            // Decode names once, including repeated and bare keys. Never decode or retain the values.
            var keys = _query.GetAlternateLookup<ReadOnlySpan<char>>();
            foreach (var pair in new QueryStringEnumerable(request.QueryString.Value))
            {
                if (!ValidEscapes(pair.EncodedName.Span))
                {
                    return new("queryEncoding");
                }

                if (keys.Contains(pair.DecodeName().Span))
                {
                    return new("queryName");
                }
            }
        }

        foreach (var name in policy.BlockedHeaderNames)
        {
            if (request.Headers.ContainsKey(name))
            {
                return new("headerName");
            }
        }

        return null;
    }

    internal static bool ValidEscapes(ReadOnlySpan<char> name)
    {
        while (name.IndexOf('%') is >= 0 and var start)
        {
            name = name[start..];
            if (name.Length < 3 || !Uri.IsHexDigit(name[1]) || !Uri.IsHexDigit(name[2]))
            {
                return false;
            }

            name = name[3..];
        }

        return true;
    }

    private static int HeaderBytes(IHeaderDictionary headers)
    {
        // ProxyApp configures Latin-1. Count parsed names once and every value, excluding wire framing.
        var total = 0;
        foreach (var header in headers)
        {
            total += header.Key.Length;
            foreach (var value in header.Value)
            {
                total += value?.Length ?? 0;
            }
        }

        return total;
    }
}
