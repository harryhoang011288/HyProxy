using System.Security.Cryptography;

namespace ReverseProxy.Config;

/// <summary>One normalized candidate. Hash the same bytes that would be written. Build runtime state only when needed.</summary>
internal sealed class ConfigCandidate
{
    private readonly ProxyConfig _config;

    public ConfigCandidate(ProxyConfig config)
    {
        _config = config;
        Bytes = ConfigJson.Write(config);
        Version = Convert.ToHexStringLower(SHA256.HashData(Bytes))[..16];
    }

    public byte[] Bytes { get; }
    public string Version { get; }

    public ConfigSnapshot Activate() => new(_config, Version, new ActiveConfig(_config));
}

/// <param name="Version">Identifies this exact content, so two people editing at once can't overwrite each other.</param>
public sealed record ConfigSnapshot(ProxyConfig Config, string Version, ActiveConfig Active)
{
    internal static ConfigSnapshot Create(ProxyConfig config) => new ConfigCandidate(config).Activate();

    internal static bool TryRead(byte[] bytes, out ConfigSnapshot snapshot, out string error)
    {
        snapshot = null!;
        if (!ConfigCheck.TryRead(bytes, out var config, out error)) return false;
        snapshot = Create(config);
        return true;
    }
}
