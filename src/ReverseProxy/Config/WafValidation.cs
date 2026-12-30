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
            Protection = CheckProtection(policy.Protection, $"{field}.protection"),
            Advanced = CheckAdvanced(policy.Advanced, $"{field}.advanced"),
            AllowedMethods = Entries("allowedMethods", policy.AllowedMethods, Token, uppercase: true),
            BlockedPaths = Entries("blockedPaths", policy.BlockedPaths, WafPath, maxLength: 256),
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
    }

    private static bool RuleId(string id) => id.Length is > 0 and <= 32 && char.IsAsciiLetter(id[0])
        && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');

    private string Token(string value, string key)
    {
        // RFC 9110 token syntax applies to both methods and header names.
        if (!value.All(c => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c)))
        {
            Problem(key, "Enter a single HTTP token without spaces, separators or values.");
        }

        return value;
    }

    private string QueryName(string value, string key)
    {
        if (!value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'))
        {
            Problem(key, "Use only ASCII letters, digits, dots, hyphens and underscores in a query name.");
        }

        return value;
    }

    private string WafPath(string value, string key)
    {
        if (!value.StartsWith('/') || value.Contains("//"))
        {
            Problem(key, "Enter a path starting with / and without empty segments.");
            return value;
        }

        return CheckSitePath(value, key);
    }

    private WafAdvancedSettings? CheckAdvanced(WafAdvancedSettings? advanced, string key)
    {
        if (advanced is null)
        {
            return null;
        }

        if (advanced.InspectionBytes is < 0 or > 262144)
        {
            Problem($"{key}.inspectionBytes", "Use 0 to skip body inspection or 1 to 262144 bytes.");
        }

        if (advanced.Threshold is < 1 or > 100)
        {
            Problem($"{key}.threshold", "Use a threshold of 1 to 100.");
        }

        if (advanced.Rules.Count > 32 || advanced.Exclusions.Count > 64)
        {
            Problem(key, "Use at most 32 rules and 64 exclusions.");
            return advanced;
        }

        var rules = new List<WafCustomRule>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < advanced.Rules.Count; i++)
        {
            var rule = advanced.Rules[i] ?? new WafCustomRule();
            var field = $"{key}.rules[{i}]";
            var id = rule.Id.Trim();
            var target = rule.Target.Trim().ToLowerInvariant();
            var method = rule.Method.Trim().ToUpperInvariant();
            var name = rule.Name.Trim();
            if (!RuleId(id) || !ids.Add(id))
            {
                Problem($"{field}.id", "Use a unique ID starting with a letter and up to 32 ASCII letters, digits, underscores or hyphens.");
            }

            if (target is not ("path" or "query" or "header" or "body") || target == "body" && advanced.InspectionBytes == 0)
            {
                Problem($"{field}.target", "Choose path, query, header or body. Body requires a positive inspection limit.");
            }

            if (name.Length > 128 || name.Any(char.IsControl) || target == "path" && name.Length > 0)
            {
                Problem($"{field}.name", "Use up to 128 characters for the field name. Leave blank for paths.");
            }
            else if (target == "header")
            {
                Token(name, $"{field}.name");
            }

            if (string.IsNullOrWhiteSpace(rule.Contains) || rule.Contains.Length > 128 || rule.Contains.Any(char.IsControl))
            {
                Problem($"{field}.contains", "Enter 1 to 128 characters without control characters.");
            }

            if (rule.Score is < 1 or > 100)
            {
                Problem($"{field}.score", "Use a score of 1 to 100.");
            }

            if (method.Length > 128)
            {
                Problem($"{field}.method", "Use up to 128 characters for the HTTP method.");
            }

            rules.Add(rule with
            {
                Id = id, Target = target, Name = name,
                Method = Token(method, $"{field}.method"),
                Path = Prefix(rule.Path, $"{field}.path"),
            });
        }

        var exclusions = new List<WafExclusion>();
        for (var i = 0; i < advanced.Exclusions.Count; i++)
        {
            var item = advanced.Exclusions[i] ?? new WafExclusion();
            var field = $"{key}.exclusions[{i}]";
            var id = item.RuleId.Trim();
            if (!ids.Contains(id) && !(advanced.CoreRuleSet && id.Length == 6 && id.All(char.IsAsciiDigit)
                && int.Parse(id, System.Globalization.CultureInfo.InvariantCulture) is >= 910000 and < 949000))
            {
                Problem($"{field}.ruleId", "Enter a custom rule ID or the number of an enabled core rule.");
            }

            exclusions.Add(new() { RuleId = id, Path = Prefix(item.Path, $"{field}.path") });
        }

        return advanced with { Rules = rules, Exclusions = exclusions };

        string Prefix(string value, string field)
        {
            if (value.Length > 256)
            {
                Problem(field, "Use up to 256 characters for the path.");
            }

            return WafPath(value.Trim(), field);
        }
    }
}
