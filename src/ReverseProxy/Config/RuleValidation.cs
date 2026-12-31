namespace ReverseProxy.Config;

public sealed partial class ConfigCheck
{
    private RuleConfig CheckRule(RuleConfig rule, string field, List<SiteConfig> sites)
    {
        var name = rule.Name.Trim();
        if (name.Length is 0 or > 60)
        {
            Problem($"{field}.name", "Give the rule a name of up to 60 characters. It appears in the traffic log.");
        }

        if (!Enum.IsDefined(rule.Action))
        {
            Problem($"{field}.action", "Choose block or allow.");
        }

        var ruleSites = rule.Sites.Select(site => site?.Trim() ?? "").ToList();
        for (var i = 0; i < ruleSites.Count; i++)
        {
            if (sites.FirstOrDefault(site => Same(site.Name, ruleSites[i])) is { } match)
            {
                ruleSites[i] = match.Name;
            }
            else
            {
                Problem($"{field}.sites[{i}]", $"The rule \"{name}\" refers to the site \"{ruleSites[i]}\", which doesn't exist.");
            }
        }

        // Compare addresses in their tidy form, so "10.0.0.11:8080" finds "http://10.0.0.11:8080".
        var ruleServers = rule.Servers.Select(server => TidyAddress(server ?? "")).ToList();
        for (var i = 0; i < ruleServers.Count; i++)
        {
            if (sites.SelectMany(site => site.Servers).FirstOrDefault(server => Same(server.Address, ruleServers[i])) is { } match)
            {
                ruleServers[i] = match.Address;
            }
            else
            {
                Problem($"{field}.servers[{i}]", $"The rule \"{name}\" refers to the server {ruleServers[i]}, which no site uses.");
            }
        }

        var paths = rule.Paths.Select(path => path?.Trim() ?? "").ToList();
        for (var i = 0; i < paths.Count; i++)
        {
            var path = paths[i];
            if (!(path.StartsWith('/') || path.StartsWith('*')) || path.Contains("//")
                || !path.All(c => char.IsLetterOrDigit(c) || c is '*' or ' ' || PathCharacters.Contains(c)))
            {
                Problem($"{field}.paths[{i}]", $"\"{path}\" is not a path. Use /admin for that folder and everything in it, or * as a wildcard, as in *.bak.");
            }
        }

        return rule with
        {
            Name = name,
            Clients = CheckAddresses(rule.Clients, $"{field}.clients"),
            Sites = ruleSites,
            Paths = paths,
            Servers = ruleServers,
        };
    }

    private static string TidyAddress(string address)
    {
        address = address.Trim();
        var full = address.Contains("://") ? address : "http://" + address;
        return Uri.TryCreate(full, UriKind.Absolute, out var uri) ? uri.GetLeftPart(UriPartial.Path).TrimEnd('/') : address;
    }
}
