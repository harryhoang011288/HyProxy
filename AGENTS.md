# HyProxy development

HyProxy ships as a single self-contained Windows x64 executable. The application lives in `src/ReverseProxy`. Keep the public YARP proxy and loopback admin server separate. `Hosting/ProxyServer.cs` assembles them and owns their lifetime.

## Working conventions

- Start with the relevant code and tests. Check `git status` first and preserve unrelated work. Use a feature branch and a pull request for publication. A request for code changes alone does not authorize pushing, merging, deploying or publishing a release.
- Keep the .NET 10 nullable and warnings-as-errors settings in `Directory.Build.props`. Prefer existing ASP.NET Core and YARP facilities. The dashboard uses embedded ES modules in `Admin/Ui`. Rebuild the application to exercise UI changes.
- Preserve existing JSON files, the CLI contract used by `scripts/install.ps1` and the ability to recover from invalid settings. Never store account credentials in exported or synchronized configuration.
- Test behavior changes at the smallest relevant boundary. Add regression coverage for fixes and update operator documentation when behavior changes. Check `docs/sync.md` when changing which data is shared.
- Use isolated temporary data, loopback ports and test certificates. Do not use an installed service, a real shared folder or production credentials for development tests.

## Choosing a workflow

Use only the workflows relevant to the request. Each entry lives under `.agents/skills/<name>/SKILL.md`.

| Skill | Use it for |
| --- | --- |
| `$hyproxy-feature` | Planning and delivering a change across multiple components |
| `$hyproxy-proxy` | Request handling, forwarding, routing, access and failover |
| `$hyproxy-waf` | Designing, implementing and reviewing web application firewall policies, inspection and security events |
| `$hyproxy-country` | Trusted countries, groups, access previews, traffic by country and offline database updates |
| `$hyproxy-config` | Settings, validation, versioning, recovery and synchronization |
| `$hyproxy-admin` | Local admin API, sessions and embedded dashboard |
| `$hyproxy-review` | Reviewing a diff or subsystem and prioritizing findings |
| `$hyproxy-test` | Focused tests, complete verification and failure diagnosis |
| `$hyproxy-release` | Versioning, packaging, PR checks and authorized publication |
| `$hyproxy-diagnose` | Read-only diagnosis of an installation or offline data folder |

## Verification

For a .NET change, `dotnet test ReverseProxy.slnx -c Release --filter FullyQualifiedName~RoutingTests` illustrates a focused run. Choose the class that covers the change. For full verification use the commands in [README.md](README.md#development-checks). Report platform skips separately. The Windows suite and Linux-only TCP backlog test together cover the supported test matrix.

When a workflow changes, update its skill and examples. For skill changes, run the [skill validator, regression and wrapper checks](README.md#project-skills) from the repository root and exercise any changed helper scripts on their supported platforms.
