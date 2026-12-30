namespace ReverseProxy.Config;

public sealed partial class ConfigCheck
{
    private WafSettings? CheckWaf(WafSettings? policy, string field)
    {
        if (policy is null)
        {
            return null;
        }

        if (!Enum.IsDefined(policy.Mode))
        {
            Problem($"{field}.mode", "Choose off, detect or block.");
        }

        void Limit(string name, int value, int maximum)
        {
            if (value < 0 || value > maximum)
            {
                Problem($"{field}.{name}", $"Use 0 for unlimited or 1 to {maximum} bytes.");
            }
        }

        Limit("maxBodyBytes", policy.MaxBodyBytes, 16 * 1024 * 1024);
        Limit("maxHeaderBytes", policy.MaxHeaderBytes, 64 * 1024);
        Limit("maxUrlBytes", policy.MaxUrlBytes, 16 * 1024);

        return policy with
        {
            AllowedMethods = Entries("allowedMethods", policy.AllowedMethods, Token, uppercase: true),
            BlockedPaths = Entries("blockedPaths", policy.BlockedPaths, Path, maxLength: 256),
            BlockedQueryNames = Entries("blockedQueryNames", policy.BlockedQueryNames, QueryName),
            BlockedHeaderNames = Entries("blockedHeaderNames", policy.BlockedHeaderNames, Token),
        };

        IReadOnlyList<string> Entries(string name, IReadOnlyList<string> items, Func<string, string, string> check,
            int maxLength = 128, bool uppercase = false)
        {
            if (items.Count > 64)
            {
                Problem($"{field}.{name}", "Use at most 64 entries.");
                return [];
            }

            var tidy = new List<string>();
            for (var i = 0; i < items.Count; i++)
            {
                var key = $"{field}.{name}[{i}]";
                var value = items[i]?.Trim() ?? "";
                if (value.Length == 0 || value.Length > maxLength)
                {
                    Problem(key, $"Enter a value of 1 to {maxLength} characters.");
                    continue;
                }

                var normalized = check(value, key);
                tidy.Add(uppercase ? normalized.ToUpperInvariant() : normalized);
            }

            return [.. tidy.Distinct(StringComparer.OrdinalIgnoreCase)];
        }

        string Token(string value, string key)
        {
            // RFC 9110 token syntax applies to both methods and header names.
            if (!value.All(c => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c)))
            {
                Problem(key, "Enter a single HTTP token without spaces, separators or values.");
            }

            return value;
        }

        string QueryName(string value, string key)
        {
            if (!value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'))
            {
                Problem(key, "Use only ASCII letters, digits, dots, hyphens and underscores in a query name.");
            }

            return value;
        }

        string Path(string value, string key)
        {
            if (!value.StartsWith('/') || value.Contains("//"))
            {
                Problem(key, "Enter a path starting with / and without empty segments.");
                return value;
            }

            return CheckSitePath(value, key);
        }
    }
}
