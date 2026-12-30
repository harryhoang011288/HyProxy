using System.Net;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Access;
using ReverseProxy.Config;

namespace ReverseProxy.Waf;

/// <summary>Compiled on activation. Only the direct peer and the original request participate.</summary>
internal sealed class ProtectionInspector(WafProtectionSettings settings, bool blocking)
{
    private readonly AddressList _networks = AddressList.Parse(settings.ThreatNetworks);
    private readonly (WafPatch Patch, PathPattern Scope)[] _patches =
        [.. settings.Patches.Select(patch => (patch, new PathPattern(patch.Path)))];

    public TemporaryBlocks? Blocks { get; } = blocking && settings.TemporaryBlock is { } options ? new(options) : null;

    public WafMatch? Inspect(HttpRequest request, RequestPath path, string site, IPAddress peer, DateTimeOffset now)
    {
        if (Blocks?.IsBlocked(site, peer, now) == true)
        {
            return new("temporaryBlock");
        }

        if (_networks.Contains(peer))
        {
            return new("threatNetwork");
        }

        foreach (var (patch, scope) in _patches)
        {
            if ((patch.ExpiresUtc is null || patch.ExpiresUtc > now)
                && (patch.Method.Length == 0 || patch.Method == request.Method)
                && (scope.Matches(path.Literal) || scope.Matches(path.Lenient)))
            {
                return new($"patch.{patch.Id}");
            }
        }

        var agents = request.Headers.UserAgent;
        if (settings.MatchMissingAgent && (agents.Count == 0 || agents.All(string.IsNullOrWhiteSpace)))
        {
            return new("missingAgent");
        }

        foreach (var agent in agents)
        {
            if (agent is not null && settings.BotAgents.Any(bot => agent.Contains(bot, StringComparison.OrdinalIgnoreCase)))
            {
                return new("botAgent");
            }
        }

        return null;
    }
}
