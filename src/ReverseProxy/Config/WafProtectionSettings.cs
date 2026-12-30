using System.Text.Json;
using System.Text.Json.Serialization;

namespace ReverseProxy.Config;

/// <summary>An offline, operator-reviewed update. It cannot change the receiving policy's mode or basic checks.</summary>
public sealed record WafProtectionSettings
{
    public string Revision { get; init; } = "";
    public IReadOnlyList<string> ThreatNetworks { get; init; } = [];
    public IReadOnlyList<string> BotAgents { get; init; } = [];
    public bool MatchMissingAgent { get; init; }
    public IReadOnlyList<WafPatch> Patches { get; init; } = [];

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public WafTemporaryBlock? TemporaryBlock { get; init; }
}

public sealed record WafTemporaryBlock
{
    public int Strikes { get; init; } = 5;
    public int WindowSeconds { get; init; } = 60;
    public int DurationSeconds { get; init; } = 300;
}

public sealed record WafPatch
{
    public string Id { get; init; } = "";
    public string Path { get; init; } = "";
    public string Method { get; init; } = "";

    [JsonConverter(typeof(ExpiryConverter))]
    public DateTimeOffset? ExpiresUtc { get; init; }

    // Never infer a host's local time zone. A synced patch must expire at the same instant on every node.
    private sealed class ExpiryConverter : JsonConverter<DateTimeOffset?>
    {
        public override DateTimeOffset? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.String && reader.GetString() is { } text &&
                (text.EndsWith('Z') || text.EndsWith("+00:00", StringComparison.Ordinal)) &&
                reader.TryGetDateTimeOffset(out var expiry))
            {
                return expiry;
            }

            throw new JsonException("Use a UTC time such as 2030-01-01T00:00:00Z or null.");
        }

        public override void Write(Utf8JsonWriter writer, DateTimeOffset? value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value!.Value.ToUniversalTime());
    }
}
