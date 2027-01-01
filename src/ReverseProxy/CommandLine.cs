using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Access;
using ReverseProxy.Admin;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Tls;

namespace ReverseProxy;

internal static class CommandLine
{
    private const string Help = """
        Reverse proxy for Windows Server

          ReverseProxy.exe                 Runs the proxy: as a service, or in this window until Ctrl+C
          ReverseProxy.exe set-password    Sets the password of the admin page
          ReverseProxy.exe check           Checks config.json and lists what is wrong with it
          ReverseProxy.exe show            Shows the settings the way the proxy understands them
          ReverseProxy.exe verify-access --cases <json> --traffic <csv> --data <folder>
                                           Checks staged allow and deny results offline for each active site
          ReverseProxy.exe review-operations --plan <json> --traffic <folder> --data <folder> [--strict-sample]
                                           Reviews local settings, administrators, quotas and reload 503s
          ReverseProxy.exe country-db      Shows the country database for the next start
              --file <mmdb> --sha256 <hex> Verifies and installs a local update for the next start
          ReverseProxy.exe country-db-reset
                                           Uses the bundled database on the next start
          ReverseProxy.exe certificate --host <name>
                                           Shows the selected exact-name certificate thumbprint as JSON
          ReverseProxy.exe init            Creates config.json in a new installation
              --allow <addresses>          Who may connect, separated by commas: 10.0.0.0/8,192.168.1.20
              --http-port <port>           Default 80; 0 turns HTTP off
              --https-port <port>          Default 443; 0 turns HTTPS off
              --admin-port <port>          Default 9900
              --address <address>          The only IP address to listen on, instead of all of them
          ReverseProxy.exe version         Shows the version

          --data <folder>                  Uses another folder instead of C:\ProgramData\ReverseProxy
        """;

    // A script that reads the output sees it through the console's old character set, which would damage some letters
    // and turn curly quotes into plain ones. The standard encoder writes those as \u201C and so on.
    private static readonly JsonSerializerOptions ShowOptions = new(ConfigJson.Options)
    {
        Encoder = Console.IsOutputRedirected ? JavaScriptEncoder.Default : ConfigJson.Options.Encoder,
    };

    private static readonly string[] KnownOptions = ["data", "allow", "http-port", "https-port", "admin-port", "address"];

    public static async Task<int> RunAsync(string[] args)
    {
        if (!TryParse(args, out var command, out var options, out var error))
        {
            Console.Error.WriteLine(error);
            Console.Error.WriteLine();
            Console.Error.WriteLine(Help);
            return 2;
        }

        if (command is "review-operations" or "verify-access" && string.IsNullOrWhiteSpace(options.GetValueOrDefault("data")))
        {
            Console.Error.WriteLine("Specify a local --data folder.");
            return 2;
        }

        var paths = new AppPaths(options.GetValueOrDefault("data") ?? AppPaths.DefaultData);
        try
        {
            switch (command)
            {
                case "run":
                    CountryDatabase.Configure(paths);
                    await RunServerAsync(paths);
                    return 0;
                case "verify-access":
                    if (!options.TryGetValue("cases", out var cases) || !options.TryGetValue("traffic", out var traffic) ||
                        !options.ContainsKey("data"))
                    {
                        Console.Error.WriteLine("Specify --cases, --traffic and --data for offline verification.");
                        return 2;
                    }

                    return AccessVerification.Run(paths, cases, traffic);
                case "review-operations":
                    if (!options.TryGetValue("plan", out var plan) || !options.TryGetValue("traffic", out var logs) ||
                        !options.ContainsKey("data"))
                    {
                        Console.Error.WriteLine("Specify --plan, --traffic and --data for a local operations review.");
                        return 2;
                    }

                    return OperationsReview.Run(paths, plan, logs, options.ContainsKey("strict-sample"));
                case "country-db":
                    return CountryData(paths, options.GetValueOrDefault("file"), options.GetValueOrDefault("sha256"));
                case "country-db-reset":
                    CountryFile.Reset(paths);
                    Console.WriteLine("Restart HyProxy to use the bundled country database.");
                    return 0;
                case "set-password":
                    return SetPassword(paths);
                case "check":
                    return Check(paths, show: false);
                case "show":
                    return Check(paths, show: true);
                case "certificate":
                    return ShowCertificate(options.GetValueOrDefault("host"));
                case "init":
                    return Initialize(paths, options);
                case "version":
                    Console.WriteLine(ProxyServer.Version);
                    return 0;
                default:
                    Console.WriteLine(Help);
                    return 0;
            }
        }
        // Nobody sees the text of a service. There, the unhandled exception ends up in the Windows event log instead.
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && !WindowsServiceHelpers.IsWindowsService())
        {
            Console.Error.WriteLine(ex is UnauthorizedAccessException ? $"{ex.Message} Run this as an administrator." : ex.Message);
            return 1;
        }
    }

    private static bool TryParse(string[] args, out string command, out Dictionary<string, string> options, out string error)
    {
        (command, options, error) = ("run", [], "");
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] is "-h" or "--help" or "/?" or "help")
            {
                command = "help";
                return true;
            }

            if (args[i].StartsWith("--", StringComparison.Ordinal))
            {
                var name = args[i][2..];
                if (command == "review-operations" && name == "strict-sample")
                {
                    if (!options.TryAdd(name, "true"))
                    {
                        error = "Specify --strict-sample only once.";
                        return false;
                    }

                    continue;
                }

                var known = command switch
                {
                    "verify-access" => name is "data" or "cases" or "traffic",
                    "review-operations" => name is "data" or "plan" or "traffic",
                    _ => KnownOptions.Contains(name) || (command == "certificate" && name == "host") ||
                        (command == "country-db" && name is "file" or "sha256"),
                };
                if (!known || i + 1 == args.Length)
                {
                    error = known ? $"{args[i]} needs a value." : $"{args[i]} is not a known option.";
                    return false;
                }

                options[name] = args[++i];
            }
            else if (i == 0 && args[i] is "run" or "set-password" or "check" or "show" or "init" or "version"
                     or "certificate" or "country-db" or "country-db-reset" or "verify-access" or "review-operations")
            {
                command = args[i];
            }
            else
            {
                error = $"\"{args[i]}\" is not a known command.";
                return false;
            }
        }

        return true;
    }

    private static int CountryData(AppPaths paths, string? file, string? sha256)
    {
        if (file is null && sha256 is null)
        {
            using var current = CountryFile.Open(paths);
            Console.WriteLine(JsonSerializer.Serialize(current.Version, ShowOptions));
            return current.Version.Problem is null ? 0 : 1;
        }

        if (string.IsNullOrWhiteSpace(file) || sha256?.Length != 64 || !sha256.All(char.IsAsciiHexDigit))
        {
            Console.Error.WriteLine("Specify --file and the expected 64-digit hexadecimal --sha256 together.");
            return 2;
        }

        try
        {
            var installed = CountryFile.Install(paths, file, sha256);
            Console.WriteLine($"Verified {installed.Updated:yyyy-MM-dd} · SHA-256 {installed.Sha256}. Restart HyProxy to activate the update.");
            return 0;
        }
        catch (InvalidDataException ex)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    private static int ShowCertificate(string? host)
    {
        if (host is null || Uri.CheckHostName(host) != UriHostNameType.Dns)
        {
            Console.Error.WriteLine("Use certificate --host with an exact DNS name.");
            return 2;
        }

        using var catalog = new CertificateCatalog(StoreLocation.LocalMachine, TimeProvider.System, NullLogger<CertificateCatalog>.Instance);
        if (catalog.StoreError is { } error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }

        Console.WriteLine(JsonSerializer.Serialize(new { thumbprint = ExactCertificateThumbprint(catalog, host) }, ShowOptions));
        return 0;
    }

    // Enrollment manages exact names only. A matching wildcard must never suppress a renewal.
    internal static string? ExactCertificateThumbprint(CertificateCatalog catalog, string host) =>
        catalog.Find(host) is { } entry && entry.Names.Contains(host, StringComparer.OrdinalIgnoreCase)
            ? entry.Certificate.Thumbprint : null;

    private static async Task RunServerAsync(AppPaths paths)
    {
        var events = new EventBuffer(TimeProvider.System);
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings { ApplicationName = "ReverseProxy" });
        builder.Logging.AddProvider(events);
        builder.Logging.AddSimpleConsole(console => (console.SingleLine, console.TimestampFormat) = (true, "HH:mm:ss "));
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.Logging.AddFilter("ReverseProxy", LogLevel.Information);
        // YARP reports every failed request with a stack trace. The traffic log and the server-down events cover those.
        builder.Logging.AddFilter("Yarp", LogLevel.Error);
        builder.Logging.AddFilter("Microsoft.AspNetCore.DataProtection", LogLevel.Error);

        // Does nothing in a console window. As a service, it also sends the log to the Windows event log.
        builder.Services.AddWindowsService(service => service.ServiceName = "ReverseProxy");
        if (OperatingSystem.IsWindows() && WindowsServiceHelpers.IsWindowsService())
        {
            // Keep informational changes and recoveries visible to the Application log collector.
            builder.Logging.AddFilter<Microsoft.Extensions.Logging.EventLog.EventLogLoggerProvider>("ReverseProxy", LogLevel.Information);
        }
        builder.Services.Configure<HostOptions>(host => host.ShutdownTimeout = TimeSpan.FromSeconds(20));
        builder.Services.AddSingleton(provider =>
            new ProxyServer(paths, events, provider.GetRequiredService<ILoggerFactory>(), TimeProvider.System));
        builder.Services.AddHostedService<Service>();
        await RunHostAsync(builder.Build());
    }

    internal static async Task RunHostAsync(IHost host)
    {
        var lifetime = host.Services.GetRequiredService<IHostApplicationLifetime>();
        var started = lifetime.ApplicationStarted;
        var stopping = lifetime.ApplicationStopping;
        try
        {
            await host.RunAsync();
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested && !started.IsCancellationRequested)
        {
            // A service stop or Ctrl+C during startup also cancels StartAsync. RunAsync
            // has already disposed the host and released any partially opened listeners.
        }
    }

    private static int SetPassword(AppPaths paths)
    {
        string password;
        if (Console.IsInputRedirected)
        {
            using var input = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8);
            password = input.ReadLine() ?? "";
        }
        else
        {
            Console.WriteLine($"Choose a password for the admin page, at least {AdminPassword.MinLength} characters.");
            password = Prompt("New password: ");
            if (password != Prompt("Repeat it:    "))
            {
                Console.Error.WriteLine("The two passwords are different. Nothing was changed.");
                return 1;
            }
        }

        if (AdminPassword.FindProblem(password) is { } problem)
        {
            Console.Error.WriteLine($"{problem} Nothing was changed.");
            return 1;
        }

        new AdminPassword(paths).Set(password);
        Console.WriteLine("The password is set.");
        return 0;
    }

    private static string Prompt(string label)
    {
        Console.Write(label);
        var typed = new StringBuilder();
        while (Console.ReadKey(intercept: true) is { Key: not ConsoleKey.Enter } key)
        {
            if (key.Key == ConsoleKey.Backspace)
            {
                typed.Length = Math.Max(0, typed.Length - 1);
            }
            else if (!char.IsControl(key.KeyChar))
            {
                typed.Append(key.KeyChar);
            }
        }

        Console.WriteLine();
        return typed.ToString();
    }

    private static int Check(AppPaths paths, bool show)
    {
        if (!File.Exists(paths.Config))
        {
            Console.Error.WriteLine($"{paths.Config} does not exist.");
            return 1;
        }

        if (!ConfigJson.TryRead(File.ReadAllBytes(paths.Config), out var config, out var error))
        {
            Console.Error.WriteLine($"{paths.Config}: {error}");
            return 1;
        }

        var (tidy, problems) = ConfigCheck.Run(config);
        if (!Report(problems))
        {
            return 1;
        }

        Console.WriteLine(show ? JsonSerializer.Serialize(tidy, ShowOptions) : $"{paths.Config} is fine.");
        return 0;
    }

    private static int Initialize(AppPaths paths, Dictionary<string, string> options)
    {
        if (File.Exists(paths.Config))
        {
            Console.WriteLine($"{paths.Config} already exists and stays as it is.");
            return 0;
        }

        if (ConfigFile.HasRecoveryData(paths))
        {
            Console.Error.WriteLine($"{paths.Config} is missing. Restore config.last-good.json or a backup before continuing.");
            return 1;
        }

        var config = new ProxyConfig();
        var allow = options.GetValueOrDefault("allow")?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? [];
        config = config with
        {
            AllowedClients = [.. config.AllowedClients, .. allow],
            Listen = config.Listen with
            {
                Address = options.GetValueOrDefault("address") ?? config.Listen.Address,
                HttpPort = Number("http-port", config.Listen.HttpPort),
                HttpsPort = Number("https-port", config.Listen.HttpsPort),
                AdminPort = Number("admin-port", config.Listen.AdminPort) ?? config.Listen.AdminPort,
            },
        };

        var (tidy, problems) = ConfigCheck.Run(config);
        if (!Report(problems))
        {
            return 1;
        }

        Directory.CreateDirectory(paths.Data);
        ConfigFile.WriteSafely(paths.Config, ConfigJson.Write(tidy), overwrite: false);
        Console.WriteLine($"{paths.Config} was created.");
        return 0;

        // Text that isn't a number becomes -1, which the check then rejects with an explanation.
        int? Number(string name, int? fallback) =>
            !options.TryGetValue(name, out var text) ? fallback : int.TryParse(text, out var number) ? number : -1;
    }

    /// <returns>True if there are no problems.</returns>
    private static bool Report(IReadOnlyList<ConfigProblem> problems)
    {
        foreach (var problem in problems)
        {
            Console.Error.WriteLine($"{problem.Field}: {problem.Message}");
        }

        return problems.Count == 0;
    }

    private sealed class Service(ProxyServer server) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken) => server.StartAsync(cancellationToken);
        public Task StopAsync(CancellationToken cancellationToken) => server.StopAsync(cancellationToken);
    }
}
