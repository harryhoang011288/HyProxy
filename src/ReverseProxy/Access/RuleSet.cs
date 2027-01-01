using System.Net;
using ReverseProxy.Config;

namespace ReverseProxy.Access;

/// <summary>The allow/block rules, ready to be checked for every request.</summary>
public sealed class RuleSet
{
    private readonly Rule[] _rules;
    private readonly HashSet<string>? _serverSites;
    private readonly bool _serverRulesForAllSites;

    public RuleSet(IEnumerable<RuleConfig> rules)
    {
        _rules = [.. rules.Where(rule => rule.Enabled).Select(rule => new Rule(rule))];
        // Scope only the decision to enumerate servers. Always evaluate the original ordered rules.
        foreach (var rule in _rules)
        {
            if (rule.Servers is null) continue;
            if (rule.Sites is null)
            {
                _serverRulesForAllSites = true;
                _serverSites = null;
                break;
            }
            _serverSites ??= new(StringComparer.OrdinalIgnoreCase);
            _serverSites.UnionWith(rule.Sites);
        }
    }

    /// <summary>False when no rule mentions a server, so one check covers all servers of a site.</summary>
    public bool DependsOnServer => _serverRulesForAllSites || _serverSites is not null;

    /// <summary>Filter eligible servers before health and balancing. The preview uses addresses in place of YARP objects.</summary>
    internal (RuleResult Result, IReadOnlyList<T> Allowed) CheckServers<T>(
        IPAddress client, string site, RequestPath path, IReadOnlyList<T> servers, Func<T, string> address)
    {
        if ((!_serverRulesForAllSites && _serverSites?.Contains(site) != true) || servers.Count == 0)
        {
            return (Check(client, site, path, ""), servers);
        }

        // Only mixed decisions need a new list. Preserve the original order for retries.
        List<T>? allowed = null;
        RuleResult? firstAllowed = null;
        RuleResult? firstBlocked = null;
        for (var i = 0; i < servers.Count; i++)
        {
            var server = servers[i];
            var result = Check(client, site, path, address(server));
            if (result.Allowed)
            {
                firstAllowed ??= result;
                if (firstBlocked.HasValue)
                {
                    (allowed ??= new List<T>()).Add(server);
                }
            }
            else if (!firstBlocked.HasValue)
            {
                firstBlocked = result;
                if (i > 0)
                {
                    allowed = new List<T>(servers.Count - 1);
                    for (var previous = 0; previous < i; previous++)
                    {
                        allowed.Add(servers[previous]);
                    }
                }
            }
        }

        return firstAllowed is { } decision
            ? (decision, allowed ?? servers)
            : (firstBlocked!.Value, Array.Empty<T>());
    }

    /// <summary>May this client reach this path of the site on this particular server?</summary>
    public RuleResult Check(IPAddress client, string site, RequestPath path, string server)
    {
        foreach (var rule in _rules)
        {
            if (rule.Matches(client, site, path, server))
            {
                return new RuleResult(rule.Action == RuleAction.Allow, rule.Name);
            }
        }

        return new RuleResult(Allowed: true, Rule: null);
    }

    private sealed class Rule(RuleConfig config)
    {
        private readonly AddressList? _clients = config.Clients.Count > 0 ? AddressList.Parse(config.Clients) : null;
        private readonly PathPattern[]? _paths = config.Paths.Count > 0 ? [.. config.Paths.Select(path => new PathPattern(path))] : null;

        public string Name { get; } = config.Name;
        public RuleAction Action { get; } = config.Action;
        public HashSet<string>? Sites { get; } = SetOrNull(config.Sites);
        public HashSet<string>? Servers { get; } = SetOrNull(config.Servers);

        public bool Matches(IPAddress client, string site, RequestPath path, string server) =>
            _clients?.Contains(client) != false
            && Sites?.Contains(site) != false
            && Servers?.Contains(server) != false
            && (_paths is null || MatchesPath(path));

        // When the two readings of a path differ, take the safe side:
        // block if either one is covered, allow only if both are.
        private bool MatchesPath(RequestPath path) => Action == RuleAction.Block
            ? Covers(path.Literal) || Covers(path.Lenient)
            : Covers(path.Literal) && Covers(path.Lenient);

        private bool Covers(string path)
        {
            foreach (var pattern in _paths!)
            {
                if (pattern.Matches(path))
                {
                    return true;
                }
            }

            return false;
        }

        private static HashSet<string>? SetOrNull(IReadOnlyList<string> items) =>
            items.Count > 0 ? new HashSet<string>(items, StringComparer.OrdinalIgnoreCase) : null;
    }
}

/// <param name="Rule">The rule that decided, or null when none matched.</param>
public readonly record struct RuleResult(bool Allowed, string? Rule);
