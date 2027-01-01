using System.Security.Cryptography;
using System.Text.Json;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Admin;

/// <summary>
/// The built-in admin password keeps its original file so the installer and set-password still work.
/// Named accounts use the same password format, separate from config.json.
/// </summary>
public sealed class AdminPassword(AppPaths paths)
{
    public const int MinLength = 12;
    private const int Iterations = 600_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;
    internal AppPaths Paths => paths;

    /// <summary>Changes whenever the password does. Null when no password is set.</summary>
    public string? Stamp => Read()?.Hash;

    public bool IsSet => Read() is not null;

    public static string? FindProblem(string password) => password.Length < MinLength
        ? $"Use at least {MinLength} characters."
        : password.Distinct().Count() < 5 ? "Use more different characters." : null;

    public void Set(string password) => Save(Create(password));

    internal static Stored Create(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        return new Stored(Iterations, Convert.ToBase64String(salt), Convert.ToBase64String(Hash(password, salt, Iterations)));
    }

    internal void Save(Stored stored)
    {
        Directory.CreateDirectory(paths.Data);
        ConfigStore.WriteSafely(paths.Password, JsonSerializer.SerializeToUtf8Bytes(stored, ConfigJson.Options));
    }

    public bool Verify(string password) => Read() is { } stored && Verify(password, stored);

    // Offline review checks the file format only. Older records carry their own positive iteration count.
    internal static bool HasValidShape(Stored? stored)
    {
        Span<byte> buffer = stackalloc byte[HashBytes];
        return stored is { Iterations: > 0, Salt: not null, Hash: not null }
            && Convert.TryFromBase64String(stored.Salt, buffer, out var salt) && salt == SaltBytes
            && Convert.TryFromBase64String(stored.Hash, buffer, out var hash) && hash == HashBytes;
    }

    internal static bool Verify(string password, Stored stored)
    {
        try
        {
            var actual = Hash(password, Convert.FromBase64String(stored.Salt), stored.Iterations);
            return CryptographicOperations.FixedTimeEquals(actual, Convert.FromBase64String(stored.Hash));
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return false;
        }
    }

    private static byte[] Hash(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, HashBytes);

    internal Stored? Read()
    {
        try
        {
            return JsonSerializer.Deserialize<Stored>(ConfigStore.WhenFree(() => File.ReadAllBytes(paths.Password)), ConfigJson.Options);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    internal sealed record Stored(int Iterations, string Salt, string Hash);
}
