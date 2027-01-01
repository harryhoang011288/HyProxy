using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Admin;

/// <summary>Admin authentication and account management. The original password-only API signs in as admin.</summary>
internal sealed class AccountApi(AdminPassword password, AdminSessions sessions, AdminAudit audit, ILogger<AccountApi> log)
{
    private const string Hello = "/hello";
    private const string SignIn = "/sign-in";

    public void Map(RouteGroupBuilder routes)
    {
        routes.MapGet(Hello, () => new { passwordSet = password.IsSet, version = ProxyServer.Version });
        routes.MapPost(SignIn, SignInAsync);
        routes.MapPost("/sign-out", SignOut);
        routes.MapPost("/password", ChangePasswordAsync);
        routes.MapGet("/accounts", (HttpContext context) => WithAccountFile(() =>
            Results.Ok(new { Current = Name(context), Names = sessions.Accounts.Names(), Audit = audit.History() }), reading: true));
        routes.MapPost("/accounts", Add);
        routes.MapDelete("/accounts/{name}", Remove);
    }

    public bool IsAuthorized(HttpContext context)
    {
        var request = context.Request;
        if ((request.Method == HttpMethods.Get && request.Path.Value == AdminApi.Prefix + Hello) ||
            (request.Method == HttpMethods.Post && request.Path.Value == AdminApi.Prefix + SignIn))
        {
            return true;
        }

        // Background reads validate the session without extending an unattended sign-in.
        var renew = request.Method is "POST" or "PUT" or "DELETE" || request.Headers["X-HyProxy-Activity"] == "1";
        if (sessions.NameOf(KeyOf(context), renew) is not { } name)
        {
            return false;
        }

        context.Features.Set(new Identity(name));
        return true;
    }

    public void RecordSettingsChange(HttpContext context, string action, ConfigSnapshot before, ConfigSnapshot after, ActionStamp committed)
    {
        var changes = ChangeReview.DescribeCountries(before.Config, after.Config).ToArray();
        var waf = ChangeReview.DescribeWaf(before.Config, after.Config).ToArray();
        var summary = SettingsAudit.Describe(action, before, after, changes.Length, waf.Length);
        var name = Name(context);
        audit.Record(name, summary, changes.Length > 0 ? changes : null, waf.Length > 0 ? waf : null, committed);
        AppEvents.TryWrite(() => log.LogInformation(AppEvents.SettingsCommitted,
            "Administrator {Name} completed an action. {Action}.", name, summary));
    }

    public void RecordPreparedExport(HttpContext context, string version)
    {
        var name = Name(context);
        audit.Record(name, SettingsAudit.Prepared(version));
        AppEvents.TryWrite(() => log.LogInformation(AppEvents.SettingsExportPrepared,
            "Administrator {Name} prepared a settings export for version {Version}.", name, version));
    }

    private static string Name(HttpContext context) => context.Features.GetRequiredFeature<Identity>().Name;

    private static string KeyOf(HttpContext context)
    {
        const string scheme = "Bearer ";
        var header = context.Request.Headers.Authorization.ToString();
        return header.StartsWith(scheme, StringComparison.Ordinal) ? header[scheme.Length..] : "";
    }

    private async Task<IResult> SignInAsync(SignInRequest request)
    {
        if (!password.IsSet)
        {
            return Results.Conflict(new { Message = "No password has been set yet." });
        }

        var name = AdminAccounts.Normalize(request.Name);
        var result = await sessions.SignInAsync(request.Password, name);
        if (result.Key is not null)
        {
            audit.Record(name, "Signed in");
            AppEvents.TryWrite(() => log.LogInformation(AppEvents.SignedIn, "{Name} signed in to the admin page.", name));
            return Results.Ok(new { result.Key, Name = name });
        }

        if (result.Wait is { } wait)
        {
            AppEvents.TryWrite(() => log.LogWarning(AppEvents.SignInFailed, "Too many attempts to sign in to the admin page."));
            return Results.Json(new { Message = $"Too many attempts. Try again in {Math.Ceiling(wait.TotalSeconds)} seconds." },
                statusCode: StatusCodes.Status429TooManyRequests);
        }

        // A mistyped user name may be a password. Do not put it in the audit log.
        audit.Record("—", "Sign-in failed");
        AppEvents.TryWrite(() => log.LogWarning(AppEvents.SignInFailed,
            "Somebody tried to sign in to the admin page with a wrong password."));
        return Results.Json(new { Message = "The account name or password is not right." }, statusCode: StatusCodes.Status401Unauthorized);
    }

    private void SignOut(HttpContext context)
    {
        sessions.End(KeyOf(context));
        audit.Record(Name(context), "Signed out");
    }

    private async Task<IResult> ChangePasswordAsync(HttpContext context, PasswordRequest request)
    {
        var name = Name(context);
        var (stamp, wait) = await sessions.CheckAsync(name, request.Current);
        if (stamp is null)
        {
            return Results.BadRequest(new { Message = wait is null ? "The current password is not right." : "Too many attempts. Wait a minute, then try again." });
        }

        if (AdminPassword.FindProblem(request.New) is { } problem)
        {
            return Results.BadRequest(new { Message = problem });
        }

        var replacement = await Task.Run(() => AdminPassword.Create(request.New));
        return WithAccountFile(() =>
        {
            if (!sessions.Accounts.Replace(name, stamp, replacement))
            {
                return Results.Conflict(new { Message = "This account changed. Sign in again." });
            }

            audit.Record(name, "Changed own password");
            var key = sessions.Start(name, replacement.Hash);
            AppEvents.TryWrite(() => log.LogInformation(AppEvents.PasswordChanged,
                "{Name} changed their password. Other sessions for this account have ended.", name));
            return Results.Ok(new { Key = key });
        });
    }

    private IResult Add(HttpContext context, CreateRequest request)
    {
        var owner = Name(context);
        if (owner != AdminAccounts.Owner)
        {
            return OwnerOnly();
        }

        var name = AdminAccounts.Normalize(request.Name);
        if (!AdminAccounts.Valid(name))
        {
            return Results.BadRequest(new { Message = "Use up to 40 letters, digits, underscores, hyphens or dots. Start with a letter or digit." });
        }

        if (AdminPassword.FindProblem(request.Password) is { } problem)
        {
            return Results.BadRequest(new { Message = problem });
        }

        return WithAccountFile(() =>
        {
            if (!sessions.Accounts.Add(name, request.Password))
            {
                return Results.Conflict(new { Message = "That account name is already in use." });
            }

            audit.Record(owner, $"Created administrator {name}");
            AppEvents.TryWrite(() => log.LogInformation(AppEvents.AccountChanged,
                "{Owner} created administrator {Name}.", owner, name));
            return Results.NoContent();
        });
    }

    private IResult Remove(HttpContext context, string name)
    {
        var owner = Name(context);
        if (owner != AdminAccounts.Owner)
        {
            return OwnerOnly();
        }

        name = AdminAccounts.Normalize(name);
        if (name == AdminAccounts.Owner)
        {
            return Results.BadRequest(new { Message = "The built-in admin account cannot be removed." });
        }

        return WithAccountFile(() =>
        {
            if (!sessions.Accounts.Remove(name))
            {
                return Results.NotFound(new { Message = "No such account." });
            }

            audit.Record(owner, $"Removed administrator {name}");
            AppEvents.TryWrite(() => log.LogInformation(AppEvents.AccountChanged,
                "{Owner} removed administrator {Name}.", owner, name));
            return Results.NoContent();
        });
    }

    private IResult WithAccountFile(Func<IResult> action, bool reading = false)
    {
        try
        {
            return action();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            AppEvents.TryWrite(() => log.LogError("Could not {Operation} admin accounts. Error type {Type}.",
                reading ? "read" : "update", ex.GetType().Name));
            var message = reading
                ? "The account file could not be read. Check Events for details."
                : "The change could not be saved. Check Events for details.";
            return Results.Json(new { Message = message }, statusCode: StatusCodes.Status500InternalServerError);
        }
    }

    private static IResult OwnerOnly() => Results.Json(new { Message = "Only admin can manage accounts." },
        statusCode: StatusCodes.Status403Forbidden);

    private sealed record Identity(string Name);
    private sealed record SignInRequest(string Password, string Name = AdminAccounts.Owner);
    private sealed record CreateRequest(string Name, string Password);
    private sealed record PasswordRequest(string Current, string New);
}
