using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using ReverseProxy.Config;

namespace ReverseProxy.Admin;

internal sealed class ConfigApi(ConfigStore store, AccountApi accounts)
{
    public void Map(IEndpointRouteBuilder routes)
    {
        routes.MapGet("/api/config", () => Response(store.Current));
        routes.MapPut("/api/config", (HttpContext context, SaveRequest request) => Change(context, "Saved settings", () =>
            store.Save(request.Config, request.BasedOn, new ChangeReview(false, request.ReviewedVersion, false))));
        routes.MapPost("/api/waf/protection/preview", PreviewProtection);
        routes.MapGet("/api/config/history", () => store.History());
        routes.MapGet("/api/config/export", (HttpContext context) => Export(context));
        routes.MapPost("/api/config/import/preview", (HttpContext context, ImportRequest request) => Import(context, request, true));
        routes.MapPost("/api/config/restore/preview", (HttpContext context, RestoreRequest request) => Restore(context, request, true));
        routes.MapPost("/api/config/import", (HttpContext context, ImportRequest request) => Import(context, request, false));
        routes.MapPost("/api/config/restore", (HttpContext context, RestoreRequest request) => Restore(context, request, false));
    }

    private IResult Export(HttpContext context)
    {
        // A concurrent edit must not give the audit entry a different version from the file.
        var snapshot = store.Current;
        var content = ConfigJson.Write(snapshot.Config);
        accounts.RecordPreparedExport(context, snapshot.Version);
        return Results.File(content, "application/json", "config.json");
    }

    private sealed record ProtectionRequest(string Json);

    // Validate the section in isolation. Applying an update still goes through normal versioned config saving.
    private static IResult PreviewProtection(ProtectionRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Json) || Encoding.UTF8.GetByteCount(request.Json) > 512 * 1024)
        {
            return Results.BadRequest(new { Message = "Choose a protection JSON file up to 512 KiB." });
        }

        WafProtectionSettings? update;
        try
        {
            update = JsonSerializer.Deserialize<WafProtectionSettings>(request.Json, ConfigJson.Options);
        }
        catch (JsonException)
        {
            return Results.BadRequest(new { Message = "Check the protection JSON syntax, field names, duplicate keys and UTC times." });
        }

        if (update is null)
        {
            return Results.BadRequest(new { Message = "Supply a protection object with a revision." });
        }

        var (config, problems) = ConfigCheck.Run(new ProxyConfig { Waf = new() { Protection = update } });
        return problems.Count > 0
            ? Results.BadRequest(new { Message = "Check the protection settings.", Problems = problems })
            : Results.Json(new { config.Waf!.Protection }, ConfigJson.Options);
    }

    private IResult Import(HttpContext context, ImportRequest request, bool preview) => Change(context, "Imported settings", () =>
        store.Import(request.Json, request.BasedOn, new(preview, request.ReviewedVersion, true)), preview);

    private IResult Restore(HttpContext context, RestoreRequest request, bool preview) => Change(context, "Restored settings from a backup", () =>
        store.Restore(request.Id, request.BasedOn, new(preview, request.ReviewedVersion, true)), preview);

    private static IResult Response(ConfigSnapshot snapshot) =>
        Results.Json(new { snapshot.Config, snapshot.Version }, ConfigJson.Options);

    private IResult Change(HttpContext context, string action, Func<SaveResult> save, bool preview = false)
    {
        SaveResult result;
        try
        {
            result = save();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Results.Json(new { Message = $"The change could not be saved, so nothing has changed. {ex.Message}" },
                ConfigJson.Options, statusCode: StatusCodes.Status500InternalServerError);
        }

        if (result.Outdated)
        {
            return Results.Conflict(new { Message = "The settings were changed somewhere else in the meantime. Reload the page and make your change again." });
        }

        if (result.Proposed is { } proposed)
        {
            var review = new
            {
                ReviewedVersion = proposed.Version,
                Changes = ChangeReview.Describe(result.Current.Config, proposed.Config).ToArray(),
                SettingsChanges = SettingsComparison.Describe(result.Current.Config, proposed.Config),
                Unavailable = ChangeReview.NewlyUnavailable(result.Current.Config, proposed.Config).ToArray(),
                Warnings = proposed.Active.CountryWarnings,
            };
            return preview ? Results.Ok(review) :
                Results.UnprocessableEntity(new { Message = "Review the access changes before saving.", Review = review });
        }

        if (result.Problems.Count > 0)
        {
            return Results.BadRequest(new { Message = "Some settings need attention.", result.Problems });
        }

        if (result.Previous is { } previous)
        {
            accounts.RecordSettingsChange(context, action, previous, result.Current);
        }

        return Response(result.Current);
    }

    private sealed record SaveRequest(ProxyConfig Config, string BasedOn, string? ReviewedVersion = null);
    private sealed record ImportRequest(string Json, string BasedOn, string? ReviewedVersion = null);
    private sealed record RestoreRequest(string Id, string BasedOn, string? ReviewedVersion = null);
}
