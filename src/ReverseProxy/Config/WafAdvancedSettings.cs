namespace ReverseProxy.Config;

/// <summary>Opt in to request signatures and scoring. Omit to keep the basic checks only.</summary>
public sealed record WafAdvancedSettings
{
    public bool CoreRuleSet { get; init; } = true;
    public int InspectionBytes { get; init; } = 65536;
    public int Threshold { get; init; } = 5;
    public IReadOnlyList<WafCustomRule> Rules { get; init; } = [];
    public IReadOnlyList<WafExclusion> Exclusions { get; init; } = [];
}

public sealed record WafCustomRule
{
    public string Id { get; init; } = "";
    public string Target { get; init; } = "";
    public string Name { get; init; } = "";
    public string Contains { get; init; } = "";
    public int Score { get; init; } = 5;
    public string Path { get; init; } = "/";
    public string Method { get; init; } = "";
}

public sealed record WafExclusion
{
    public string RuleId { get; init; } = "";
    public string Path { get; init; } = "";
}
