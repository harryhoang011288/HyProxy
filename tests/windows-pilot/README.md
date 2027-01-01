# HyProxy 1.1.0 Windows WAF pilot

Use a disposable Windows Server x64 host, a private local folder and a session without HyProxy sync settings. The kit contains an **unsigned test build** of `fc8071fee572263d48915455ea6f011ddd520d9b`. It uses synthetic loopback traffic, temporary credentials and isolated settings. It never installs a service or applies the candidate policy to an existing site.

The historical kit is self-contained with its adjacent HTTPS test. Current [candidate measurements](../windows-candidate/README.md#versioned-fixtures) use their own versioned inputs. They do not import the scripts in this directory. Keep this kit independent so the historical workflow can run with its original sparse checkout.

## Run in GitHub Actions

Choose **Actions → Windows WAF pilot (fc8071f) → Run workflow**. The selected ref provides the test scripts and HTTPS fixture. The application stays pinned to `fc8071f` so that changes to the test harness can be checked against a fixed baseline. The workflow also runs for pull requests that change the pilot scripts, its workflow or the shared HTTPS test. Use **Verify HyProxy** for the current application revision.

The Windows Server 2025 job builds its own unsigned package and runs the optional IIS Express check when available. Download `hyproxy-windows-pilot-fc8071f` within seven days. It includes the build identity, summary and synthetic JSON evidence. No executable or credentials are uploaded.

## Run the portable kit

Use PowerShell 7.2+ and Python 3.12+ with `psutil`. To prepare a test environment with the same dependency as the rehearsal, run `python -m pip install --only-binary=:all: psutil==7.2.2`. Compare the outer ZIP with the independently supplied SHA-256 before running any scripts. Extract the outer ZIP to a short, private path on a fixed drive. Leave its inner ZIP intact.

From the extracted `windows-pilot` directory, run

```powershell
pwsh -NoProfile -File .\Invoke-WindowsPilot.ps1
```

The default run needs neither Git nor the .NET SDK. The launcher checks the two helper scripts, archive hash, six extracted files, CLI settings, bundled country database and rollback with temporary files. SHA-256 checks establish byte identity. The test package has no Authenticode signature.

Use a new destination for each run, such as `-Results C:\Staging\pass2`. Its parent must already exist. Use local paths without junctions or symbolic links, including for TEMP. The launcher stops on failure. Discard partial results and use a new folder after correcting the cause.

## Read the results in order

1. Review `windows-results/native.json` and `staging/stage.json`. Check the archive identity, rollback, loopback forwarding, redaction, security events and restored policy. The marked inputs are synthetic controls.
2. Review `performance/performance.json` for Off, Basic, Detect and Block at one and four concurrent clients. Timings cover successful GETs and small JSON POSTs. Warmup traffic is excluded from throughput.
3. Review `baseline`, `tuning`, `confirmation` and `paired`. These compare 64 and 96 KiB inspection budgets, repeat held-out examples, check multipart boundaries and alternate the two limits. Only `tuning/candidate-site.json` omits the pilot markers and keeps detection mode. Consider this candidate only for workloads that need the extra bytes. Check real upload sizes, resource use and representative traffic before deciding whether to change any site.

Require a successful process exit, `Fixtures` equal to `Passed` in `native.json` and a reconciled `summary.md`. To recompute the report from the JSON, run `python -B .\summarize.py .\windows-results`. The separate `Linux-rehearsal` folder in the kit records a run of the managed assembly under Linux. It provides no evidence of Windows execution.

## Optional source and IIS Express checks

These modes require Git and a clean trusted checkout of the exact commit above. The .NET 10 SDK and package restore access are needed for source builds or IIS Express tests. Use a checkout separate from the harness. To build an independent unsigned package from that checkout, run

```powershell
pwsh -NoProfile -File .\Invoke-WindowsPilot.ps1 -RepoRoot C:\Trusted\HyProxy -BuildFromSource -Results C:\Staging\source-run
```

For a local harness checkout without the kit, use `-RepoRoot` and either `-BuildFromSource` or `-Archive` with the original test ZIP. Its SHA-256 is `a0257eddf195254370cd256b9e9b7266359a9d4a285c3dcc33e32d0dbf4d7d93`. A native source build has its own hash, recorded in the results.

To add the repository's independent IIS Express fixture, include `-RepoRoot C:\Trusted\HyProxy -IisExpressPath 'C:\Program Files\IIS Express\iisexpress.exe'`. This needs a Microsoft-signed installation and port 443 free on 127.0.0.1, 127.0.0.2 and 127.0.0.3. It uses a temporary origin and test certificates. Check `IISExpress` in `native.json` to see whether this ran.

The IIS check uses a private export of the pinned source with the adjacent `ReverseProxy.Tests/SharedHttpsTests.cs` fixture. Keep that folder beside `windows-pilot`. The fixture expects canonical HTTPS addresses without the default port 443 and preserves explicit nondefault ports. The launcher records its SHA-256 in `native.json`. The packaged application and source checkout stay unchanged.

The isolated checks leave service account permissions, production TLS, IIS bindings, DNS, firewall policy, actual recovery and live workload capacity unverified.
