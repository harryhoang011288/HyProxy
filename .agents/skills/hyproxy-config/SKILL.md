---
name: hyproxy-config
description: Develop HyProxy's JSON schema, migrations, validation, live reload, change previews, conflict handling, backups, restore and publisher or follower synchronization.
---

# Change configuration safely

Work from `src/ReverseProxy/Config`. Identify which input paths the change affects. Local files, dashboard saves, imports, restores and follower updates can reach the same runtime settings through different code.

## Schema and validation

1. Define the setting and its absent-field behavior in `ProxyConfig.cs`. Read a fixture from the older format before changing serialization. `ConfigJson` accepts comments and trailing commas but rejects unknown or repeated properties and numeric enum values. Check `AdminApp` JSON options too. Document any downgrade constraint.
2. Put normalization and field errors in the relevant `ConfigCheck` partial, such as `SiteValidation.cs` or `RuleValidation.cs`. Use indexed JSON field paths that the dashboard can highlight. Resolve references to configured names and addresses while preserving rule order and scope.
3. Trace the value through `ActiveConfig` or its direct runtime consumer. Check whether the CLI, admin editor, export and synchronization should expose it. Credentials and private keys stay outside the shared configuration.

For site conflicts, index normalized names and paths with ordinal case-insensitive comparisons. Compare canonical host patterns exactly. Report matching earlier sites in input order, with the name error before the host error for each pair. Use the first shared host from the earlier list. Verify the normalized JSON and the complete ordered field and message list in `ConfigScaleTests`.

For `$hyproxy-waf` settings, test absent fields, global policy inheritance, site overrides and explicit Off. Validate names, paths and limits in `WafValidation.cs`. Check `ChangeReview.DescribeWaf` for policy changes. Show changes to effective enforcement in import and restore comparisons, including any protection lost when restoring an older file.

For country migrations, keep `countryMode` and `blockedCountries` input-only in `ConfigJson.ReadPreviewConfig`. Reject conflicts with `requireTrustedCountry` or `trustedCountryGroups`. Test both old modes, empty and nonempty block lists, malformed text and a current-format export. A nonempty legacy block list in `blockSelected` becomes an explicit trusted list that also denies unknown locations. See `$hyproxy-country` for country policy and database changes.

## Review dashboard changes

- Trace `Admin/ConfigApi.cs` through `ConfigStore.Save`. Import and restore previews validate against the current snapshot without reconciling pending file edits, writing files, changing history or recording a successful change. Resolve backup IDs through `ConfigHistory`.
- Include access changes in `ChangeReview` and other settings in `SettingsComparison`. Keep header values and probe queries hidden. Check HTTP 422 when an unconfirmed replacement changes access or an ordinary edit makes global and site country lists newly disjoint.
- On commit, reconcile disk edits before checking `basedOn` against the active version. Check `reviewedVersion` against the normalized candidate when supplied. A change to either version requires HTTP 409 and fresh review. Test a backup edited under the same ID between preview and confirmation. Audit only committed changes.

## Persistence and publication

- For saves, imports and restores, keep a backup and check the expected file contents again before replacement. After conflict and confirmation checks, identical healthy settings must return success without a write, audit, route reload or reset of temporary blocks. Repair damaged or missing files even at the same version. Before a repair changes the active version, back up the previous working settings separately from damaged bytes. Exercise follower cache repair too. Fill all 20 history slots, interrupt cache writes across a restart, then verify the same rollback points remain available. Prune only after successful replacement.
- Use `ConfigCheck.TryRead` for offline validation and `ConfigCandidate` for the normalized bytes and version. Build runtime state before a changed write. Keep the current snapshot on a same-version repair. Pair configuration and version from one `ConfigSnapshot`. Its content hash tests equality. Preserve commit order through `ConfigPublisher`, which queues under the writer lock and delivers outside it. Check both listener and YARP consumers if delivery changes. Supply the distinct routing revision to YARP even when restoring identical content after another edit. Release requests on the applied revision only. Test coalesced edits and interrupted publication with `RouteReadinessTests` and `TrafficReloadTests`.
- Keep the event 120 level check and summary inside `AppEvents.TryWrite`. Skip the summary when information logging is disabled. Compare site and group names with exact spelling for this event. Preserve subscriber order and verify later commits after a logger or subscriber fails.
- Preserve the last working settings on invalid edits and startup recovery. Only a fresh standalone instance creates settings automatically. Check `ConfigFile.HasRecoveryData`, CLI `init` and `scripts/install.ps1` together. A deliberate repair should retain a backup of the damaged file.
- For synchronization, read `docs/sync.md`. Keep the single writer lease, follower write restrictions, machine-local listener settings and restart cache. Use temporary folders in tests. A local folder test covers the protocol but cannot establish network-share permissions or availability.
- In `ConfigSync`, bind `hyproxy.country.json` to the exact exported bytes and the active country database. Followers check both hashes on every poll, even with unchanged settings. Keep the last valid snapshot on mismatches, malformed manifests or partial updates and retry. A missing manifest permits an unverified legacy export only when all global and site country checks are off in both current and incoming settings. A damaged local database pauses synchronization.
- Keep publisher health independent of successful reads and country verification. Match `hyproxy.heartbeat.json` to the shared export and database. Refresh every 10 seconds and on change. Flag ages over 30 seconds and clocks ahead by more than 5 seconds. A missing or invalid heartbeat must leave the current synchronization policy intact. Run `SyncHealthTests` with the manual clock, including a stopped publisher and readable export, stalled share, recovery and different local listeners.
- Restart both roles without `config.json`. A publisher must suspend publication until repair. A follower can recover its own listeners from `config.last-good.json` and rebuild the cache. Without a valid local copy, it must wait for repair and restart.

## Verify the affected paths

Use `ConfigCheckTests` and `SettingsTests` for defaults, invalid values and round trips. Use `ConfigStoreTests` for migration, stale versions, edits before the next poll, delayed subscribers, failed writes, recovery and synchronization. Check country rollback in `CountryRecoveryTests`, redaction in `SettingsComparisonTests` and field errors, review and conflicts in `AdminPageTests`. For runtime effects, verify routing or bound ports after reload.

For duplicate properties, send raw JSON through the API and test file edits, imports, restores and follower updates. Confirm the active version and sites stay unchanged. For conflicts, race a valid manual edit against a save and verify the later writer sees the updated version. For synchronization, interrupt both reads and writes, then verify recovery with different publisher and follower ports.
