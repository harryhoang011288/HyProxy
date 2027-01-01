using System.Text.Json;
using ReverseProxy.Config;
using Stored = ReverseProxy.Admin.AdminPassword.Stored;

namespace ReverseProxy.Admin;

/// <summary>Local administrators. Only the built-in account manages the others, and it cannot be removed.</summary>
internal sealed class AdminAccounts(AdminPassword owner)
{
    internal const string Owner = "admin";
    private readonly Lock _changes = new();
    private readonly string _file = Path.Combine(owner.Paths.Data, "admin-accounts.json");

    internal static string Normalize(string name) => name.Trim().ToLowerInvariant();

    internal static bool Valid(string name) => name.Length is > 0 and <= 40
        && char.IsAsciiLetterOrDigit(name[0])
        && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');

    public string[] Names() => [Owner, .. Read().Keys.Order(StringComparer.Ordinal)];

    // Keep the offline result free of account names, credential data and file error text.
    internal string? RosterProblem(string[] expected)
    {
        if (!AdminPassword.HasValidShape(owner.Read()))
        {
            return "ownerRecord";
        }

        try
        {
            var named = Read();
            if (named.Values.Any(record => !AdminPassword.HasValidShape(record)))
            {
                return "namedRecord";
            }

            return named.Count == expected.Length && expected.All(name => named.ContainsKey(Normalize(name)))
                ? null : "rosterMismatch";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return "namedRecord";
        }
    }

    public Stored? Find(string name)
    {
        if (name == Owner)
        {
            return owner.Read();
        }

        try
        {
            return Read().GetValueOrDefault(name);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    public bool Add(string name, string password)
    {
        if (!Valid(name) || name == Owner || AdminPassword.FindProblem(password) is not null)
        {
            return false;
        }

        var stored = AdminPassword.Create(password);
        lock (_changes)
        {
            var accounts = Read();
            if (!accounts.TryAdd(name, stored))
            {
                return false;
            }

            Save(accounts);
            return true;
        }
    }

    public bool Remove(string name)
    {
        lock (_changes)
        {
            var accounts = Read();
            if (name == Owner || !accounts.Remove(name))
            {
                return false;
            }

            Save(accounts);
            return true;
        }
    }

    /// <summary>A concurrent removal or password reset must win over a stale browser form.</summary>
    public bool Replace(string name, string previousStamp, Stored replacement)
    {
        lock (_changes)
        {
            if (name == Owner)
            {
                if (owner.Stamp != previousStamp)
                {
                    return false;
                }

                owner.Save(replacement);
                return true;
            }

            var accounts = Read();
            if (accounts.GetValueOrDefault(name)?.Hash != previousStamp)
            {
                return false;
            }

            accounts[name] = replacement;
            Save(accounts);
            return true;
        }
    }

    private Dictionary<string, Stored> Read()
    {
        try
        {
            var bytes = ConfigStore.WhenFree(() => File.ReadAllBytes(_file));
            return JsonSerializer.Deserialize<Dictionary<string, Stored>>(bytes, ConfigJson.Options) ?? throw new JsonException();
        }
        catch (FileNotFoundException)
        {
            return [];
        }
    }

    private void Save(Dictionary<string, Stored> accounts) =>
        ConfigStore.WriteSafely(_file, JsonSerializer.SerializeToUtf8Bytes(accounts, ConfigJson.Options));
}
