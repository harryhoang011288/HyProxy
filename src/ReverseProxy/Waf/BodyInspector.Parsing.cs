using System.Buffers.Text;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Net.Http.Headers;

namespace ReverseProxy.Waf;

internal static partial class BodyInspector
{
    private const int MaxFields = 256;
    private const int MaxName = 256;
    private const int MaxDepth = 32;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    [InlineArray(MaxDepth)]
    private struct JsonNames
    {
        private string _first;
    }

    private static async ValueTask<BodyInspection> ParseAsync(HttpRequest request, MemoryStream body, CancellationToken aborted)
    {
        aborted.ThrowIfCancellationRequested();
        if (body.Length == 0)
        {
            return Empty;
        }

        if (request.Headers.ContentEncoding.Count > 0 &&
            !string.Equals(request.Headers.ContentEncoding, "identity", StringComparison.OrdinalIgnoreCase))
        {
            return Unsupported;
        }

        if (!MediaTypeHeaderValue.TryParse(request.ContentType, out var media) || !IsUtf8(media))
        {
            return Unsupported;
        }

        try
        {
            var type = media.MediaType.Value!;
            if (type.Equals("multipart/form-data", StringComparison.OrdinalIgnoreCase))
            {
                var boundary = HeaderUtilities.RemoveQuotes(media.Boundary).Value;
                if (string.IsNullOrWhiteSpace(boundary) || boundary.Length > 70 || boundary.Any(c => !char.IsAscii(c) || char.IsControl(c)))
                {
                    return Invalid;
                }

                body.Position = 0;
                return await MultipartAsync(body, boundary, aborted);
            }

            var bytes = body.GetBuffer().AsSpan(0, (int)body.Length);
            if (type.Equals("application/json", StringComparison.OrdinalIgnoreCase) || type.EndsWith("+json", StringComparison.OrdinalIgnoreCase))
            {
                return Json(bytes, aborted);
            }

            if (type.Equals("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
            {
                return Form(bytes, aborted);
            }

            return type.Equals("text/plain", StringComparison.OrdinalIgnoreCase)
                ? new BodyInspection([new("", Utf8.GetString(bytes))])
                : Unsupported;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or JsonException or DecoderFallbackException or FormatException or InvalidOperationException)
        {
            // Parser exceptions can contain request text. Discard partial results as well.
            return Invalid;
        }
    }

    private static bool IsUtf8(MediaTypeHeaderValue media) => !media.Charset.HasValue ||
        string.Equals(HeaderUtilities.RemoveQuotes(media.Charset).Value, "utf-8", StringComparison.OrdinalIgnoreCase);

    private static BodyInspection Json(ReadOnlySpan<byte> bytes, CancellationToken aborted)
    {
        if (bytes.StartsWith(Encoding.UTF8.Preamble))
        {
            bytes = bytes[Encoding.UTF8.Preamble.Length..];
        }

        var reader = new Utf8JsonReader(bytes, new JsonReaderOptions { MaxDepth = MaxDepth + 1 });
        var fields = new List<KeyValuePair<string, string>>();
        JsonNames names = default;
        var name = "";
        var properties = 0;
        while (reader.Read())
        {
            aborted.ThrowIfCancellationRequested();
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject or JsonTokenType.StartArray:
                    if (reader.CurrentDepth >= MaxDepth)
                    {
                        return Limit;
                    }

                    names[reader.CurrentDepth] = name;
                    break;
                case JsonTokenType.EndObject or JsonTokenType.EndArray:
                    // Scalar array entries share their owning property's name. Avoid expanding
                    // every ancestor into a new path for each scalar in a deeply nested object.
                    name = reader.CurrentDepth > 0 ? names[reader.CurrentDepth - 1] : "";
                    break;
                case JsonTokenType.PropertyName:
                    name = reader.GetString()!;
                    if (++properties > MaxFields || name.Length > MaxName)
                    {
                        return Limit;
                    }

                    break;
                default:
                    if (fields.Count == MaxFields)
                    {
                        return Limit;
                    }

                    var value = reader.TokenType == JsonTokenType.String ? reader.GetString()! : Utf8.GetString(reader.ValueSpan);
                    fields.Add(new(name, value));
                    break;
            }
        }

        return new(fields);
    }

    private static BodyInspection Form(ReadOnlySpan<byte> bytes, CancellationToken aborted)
    {
        var fields = new List<KeyValuePair<string, string>>();
        foreach (var range in bytes.Split((byte)'&'))
        {
            aborted.ThrowIfCancellationRequested();
            var pair = bytes[range];
            if (pair.IsEmpty)
            {
                continue;
            }

            var equals = pair.IndexOf((byte)'=');
            var key = Decode(equals < 0 ? pair : pair[..equals]);
            if (fields.Count == MaxFields || key.Length > MaxName)
            {
                return Limit;
            }

            fields.Add(new(key, equals < 0 ? "" : Decode(pair[(equals + 1)..])));
        }

        return new(fields);
    }

    // Decode form components exactly once. Never change the buffer replayed to the backend.
    private static string Decode(ReadOnlySpan<byte> input)
    {
        if (!input.ContainsAny((byte)'%', (byte)'+'))
        {
            return Utf8.GetString(input);
        }

        var decoded = new byte[input.Length];
        var count = 0;
        for (var i = 0; i < input.Length; i++)
        {
            var value = input[i];
            if (value == '%')
            {
                if (i + 2 >= input.Length || !Utf8Parser.TryParse(input.Slice(i + 1, 2), out value, out var used, 'X') || used != 2)
                {
                    throw new FormatException();
                }

                i += 2;
            }
            else if (value == '+')
            {
                value = (byte)' ';
            }

            decoded[count++] = value;
        }

        return Utf8.GetString(decoded.AsSpan(0, count));
    }

    private static async ValueTask<BodyInspection> MultipartAsync(Stream body, string boundary, CancellationToken aborted)
    {
        var reader = new MultipartReader(boundary, body) { HeadersCountLimit = 16, HeadersLengthLimit = 4096 };
        var fields = new List<KeyValuePair<string, string>>();
        while (await reader.ReadNextSectionAsync(aborted) is { } section)
        {
            aborted.ThrowIfCancellationRequested();
            var disposition = section.GetContentDispositionHeader();
            if (disposition is null || !disposition.Name.HasValue)
            {
                return Invalid;
            }

            var name = HeaderUtilities.RemoveQuotes(disposition.Name).Value!;
            if (fields.Count == MaxFields || name.Length > MaxName)
            {
                return Limit;
            }

            if (disposition.IsFileDisposition())
            {
                // MultipartReader drains each file before reading the next section.
                var filename = disposition.FileNameStar.HasValue ? disposition.FileNameStar : disposition.FileName;
                fields.Add(new(name, HeaderUtilities.RemoveQuotes(filename).Value ?? ""));
                continue;
            }

            if (!disposition.IsFormDisposition() || section.Headers?.ContainsKey("Content-Transfer-Encoding") == true ||
                section.Headers?.ContainsKey(HeaderNames.ContentEncoding) == true ||
                section.ContentType is { } type && (!MediaTypeHeaderValue.TryParse(type, out var media) ||
                    !IsUtf8(media) || !string.Equals(media.MediaType.Value, "text/plain", StringComparison.OrdinalIgnoreCase)))
            {
                return Unsupported;
            }

            using var text = new StreamReader(section.Body, Utf8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
            fields.Add(new(name, await text.ReadToEndAsync(aborted)));
        }

        return new(fields);
    }
}
