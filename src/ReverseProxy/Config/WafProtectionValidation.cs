namespace ReverseProxy.Config;

public sealed partial class ConfigCheck
{
    private WafProtectionSettings? CheckProtection(WafProtectionSettings? update, string key)
    {
        if (update is null)
        {
            return null;
        }

        var revision = update.Revision.Trim();
        if (revision.Length is 0 or > 40 || !revision.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.'))
        {
            Problem($"{key}.revision", "Use 1 to 40 ASCII letters, digits, dots, underscores or hyphens.");
        }

        if (update.ThreatNetworks.Count > 4096 || update.BotAgents.Count > 64 || update.Patches.Count > 32)
        {
            Problem(key, "Use up to 4096 networks, 64 bot patterns and 32 virtual patches.");
            return update;
        }

        var bots = new List<string>();
        for (var i = 0; i < update.BotAgents.Count; i++)
        {
            var value = update.BotAgents[i]?.Trim() ?? "";
            if (value.Length is 0 or > 128 || value.Any(char.IsControl))
            {
                Problem($"{key}.botAgents[{i}]", "Use 1 to 128 characters without control characters.");
            }

            bots.Add(value);
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        var patches = new List<WafPatch>();
        for (var i = 0; i < update.Patches.Count; i++)
        {
            var patch = update.Patches[i] ?? new WafPatch();
            var field = $"{key}.patches[{i}]";
            var id = patch.Id.Trim();
            if (!RuleId(id) || !ids.Add(id))
            {
                Problem($"{field}.id", "Use a unique ID starting with a letter and up to 32 ASCII letters, digits, underscores or hyphens.");
            }

            var method = patch.Method.Trim().ToUpperInvariant();
            if (method.Length > 128)
            {
                Problem($"{field}.method", "Use up to 128 characters for the HTTP method.");
            }

            if (patch.Path.Length > 256)
            {
                Problem($"{field}.path", "Use up to 256 characters for the path.");
            }

            patches.Add(patch with
            {
                Id = id,
                Method = Token(method, $"{field}.method"),
                Path = WafPath(patch.Path.Trim(), $"{field}.path"),
            });
        }

        if (update.TemporaryBlock is { } block)
        {
            if (block.Strikes is < 2 or > 1000)
            {
                Problem($"{key}.temporaryBlock.strikes", "Use 2 to 1000 blocks.");
            }

            if (block.WindowSeconds is < 1 or > 3600)
            {
                Problem($"{key}.temporaryBlock.windowSeconds", "Count blocks over 1 to 3600 seconds.");
            }

            if (block.DurationSeconds is < 1 or > 86400)
            {
                Problem($"{key}.temporaryBlock.durationSeconds", "Block the address for 1 to 86400 seconds.");
            }
        }

        return update with
        {
            Revision = revision,
            BotAgents = [.. bots.Distinct(StringComparer.OrdinalIgnoreCase)],
            ThreatNetworks = CheckAddresses(update.ThreatNetworks, $"{key}.threatNetworks"),
            Patches = patches,
        };
    }
}
