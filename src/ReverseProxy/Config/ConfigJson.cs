using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using ReverseProxy.Access;

namespace ReverseProxy.Config;

public static class ConfigJson
{
    public static JsonSerializerOptions Options { get; } = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        AllowDuplicateProperties = false,
        // A misspelled setting must be reported, not silently ignored: it could be an access restriction.
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
        RespectNullableAnnotations = true,
        NumberHandling = JsonNumberHandling.Strict,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters =
        {
            new SingleChoiceConverter<RuleAction>("Choose one rule action (block or allow)."),
            new SingleChoiceConverter<LoadBalancing>("Choose one load balancing policy (roundRobin, leastBusy or firstAvailable)."),
            new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false),
        },
    };

    // JsonStringEnumConverter combines comma-separated names even for enums without [Flags].
    private sealed class SingleChoiceConverter<T>(string error) : JsonConverter<T> where T : struct, Enum
    {
        private static readonly Dictionary<string, T> Choices =
            Enum.GetValues<T>().ToDictionary(value => value.ToString(), StringComparer.OrdinalIgnoreCase);

        public override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            reader.TokenType == JsonTokenType.String && Choices.TryGetValue(reader.GetString()!.Trim(), out var value)
                ? value : throw new JsonException(error);

        public override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options) =>
            writer.WriteStringValue(JsonNamingPolicy.CamelCase.ConvertName(Enum.GetName(value) ?? throw new JsonException(error)));
    }

    /// <summary>Reads a config, or explains in one sentence why it can't be read.</summary>
    public static bool TryRead(ReadOnlySpan<byte> json, out ProxyConfig config, out string error)
    {
        config = new ProxyConfig();
        error = "";
        if (json.StartsWith("\uFEFF"u8))
        {
            json = json[3..]; // Notepad adds a byte order mark.
        }

        try
        {
            config = ReadConfig(json);
            return true;
        }
        catch (JsonException ex)
        {
            error = Explain(ex);
            return false;
        }
    }

    public static byte[] Write(ProxyConfig config) => JsonSerializer.SerializeToUtf8Bytes(config, Options);

    private static ProxyConfig ReadConfig(ReadOnlySpan<byte> json)
    {
        try
        {
            return JsonSerializer.Deserialize<ProxyConfig>(json, Options) ?? throw new JsonException("The file is empty.");
        }
        catch (JsonException ex) when (ex.Path is "$.countryMode" or "$.blockedCountries")
        {
            return ReadPreviewConfig(json);
        }
    }

    // Read files from the two-mode preview. Never expose its settings in the editor or exports.
    private static ProxyConfig ReadPreviewConfig(ReadOnlySpan<byte> json)
    {
        try
        {
            var document = new JsonDocumentOptions
            {
                AllowDuplicateProperties = Options.AllowDuplicateProperties,
                AllowTrailingCommas = Options.AllowTrailingCommas,
                CommentHandling = Options.ReadCommentHandling,
            };
            if (JsonNode.Parse(json, documentOptions: document) is not JsonObject root ||
                root.ContainsKey("requireTrustedCountry") || root.ContainsKey("trustedCountryGroups"))
            {
                throw new JsonException("Do not combine requireTrustedCountry or trustedCountryGroups with the earlier countryMode or blockedCountries settings.");
            }

            var mode = root.Remove("countryMode", out var value) ? value?.ToString().Trim() : "blockSelected";
            var trustedOnly = string.Equals(mode, "trustedOnly", StringComparison.OrdinalIgnoreCase);
            if (!trustedOnly && !string.Equals(mode, "blockSelected", StringComparison.OrdinalIgnoreCase))
            {
                throw new JsonException("Invalid countryMode in the earlier settings.");
            }

            string[] blocked = [];
            if (root.Remove("blockedCountries", out var list))
            {
                blocked = list?.Deserialize<string[]>(Options) ?? throw new JsonException("Invalid blockedCountries list.");
                if (blocked.Any(code => !CountryDatabase.IsSupported(code?.Trim() ?? "")))
                {
                    throw new JsonException("Invalid country code in blockedCountries.");
                }
            }

            var config = root.Deserialize<ProxyConfig>(Options)!;
            if (trustedOnly || blocked.Length == 0)
            {
                return config with { RequireTrustedCountry = trustedOnly };
            }

            // Preserve exclusions as an explicit allowlist. Unmapped addresses are now denied too.
            var trusted = CountryDatabase.Codes.Except(blocked.Select(code => code.Trim()), StringComparer.OrdinalIgnoreCase).ToArray();
            if (trusted.Length == 0)
            {
                throw new JsonException("blockedCountries excludes every supported country. To deny all clients, set allowedClients to [] and remove countryMode and blockedCountries.");
            }

            return config with { RequireTrustedCountry = true, TrustedCountries = trusted };
        }
        catch (InvalidOperationException ex)
        {
            // JsonNode may decode a malformed Unicode escape while checking keys or reading a value.
            // Report it like a normal JSON error so the store can keep the last working settings.
            throw new JsonException("The earlier settings contain invalid text. Check Unicode escapes in property names and values.", ex);
        }
    }

    private static string Explain(JsonException ex)
    {
        var where = ex.LineNumber is { } line ? $"Line {line + 1}: " : "";
        var path = ex.Path is { Length: > 1 } p ? $" (at {p[2..]})" : "";
        var message = ex.Message;
        if (message.StartsWith("Duplicate ", StringComparison.Ordinal))
        {
            return $"{where}a setting is repeated{path}.";
        }

        const string unmapped = "The JSON property '";
        if (message.StartsWith(unmapped, StringComparison.Ordinal))
        {
            var name = message[unmapped.Length..message.IndexOf('\'', unmapped.Length)];
            return $"{where}\"{name}\" is not a known setting.";
        }

        // The rest of the runtime's message repeats the path and line in its own notation.
        var cut = message.IndexOf(" Path: ", StringComparison.Ordinal);
        if (cut > 0)
        {
            message = message[..cut];
        }

        return message.StartsWith("The JSON value could not be converted", StringComparison.Ordinal)
            ? $"{where}the value has the wrong type or is not one of the allowed choices{path}."
            : $"{where}{message.TrimEnd('.')}{path}.";
    }
}
