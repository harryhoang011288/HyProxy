# Independent Windows staging assessment

Before the assessment, agree a written scope with the service owner and a reviewer independent of the implementation team. Record the approved staging hosts, sites, test identities, time window, exclusions, contacts, stop conditions and recovery owner. Agree which findings count as high impact and who can accept the residual risk. Use isolated test data. Keep the report and evidence in restricted storage outside the repository.

Give the reviewer the exact Git revision, approved ZIP digest and signer identity. Include the results of `scripts/verify-package.ps1 -Promotion -ExpectedSignerSha256 $approvedSigner` with the approved archive, digest and extracted folder. Ask the reviewer to check the release signatures, service and key permissions, loopback administration, IIS access, TLS renewal, monitoring, logs and recovery. Include the synchronization share and publisher outage behavior when enabled. Record any exclusions explicitly.

Pilot `install.ps1 -VirtualServiceAccount` on a clean Windows staging node. Retain evidence of scoped key access, certificate renewal with the replacement key, successful service restart, sharing where used and a return to the prior working version and settings. A dated exception defers migration. It does not demonstrate that the service can run under the new identity.

## Reconcile the evidence

Obtain the independent report and its SHA-256 through the agreed review process. Check the author's independence, scope, artifact identities and dates directly. Match each high-impact finding to independent retest evidence or a documented acceptance with an accountable owner, active safeguards, approval reference and expiry. Include previously reported findings closed during retest. Record a zero count and an empty array only when the reviewer confirms none apply.

Save this template as a protected UTF-8 JSON file, replacing every placeholder with a value from the records. Keep the literal field names shown and use unique finding IDs. Duplicate fields cause the review to fail. Dates are UTC calendar dates. Exceptions expire at the **start** of the stated date.

```json
{
  "revision": "<40 hex digits>",
  "zipSha256": "<64 hex digits>",
  "reportSha256": "<64 hex digits>",
  "reportDate": "YYYY-MM-DD",
  "scope": "<approved staging scope reference>",
  "implementer": "<implementer ID>",
  "reviewer": "<independent reviewer ID>",
  "sharedSettings": true,
  "servicePilot": {
    "account": "NT SERVICE\\ReverseProxy",
    "status": "passed", "keyAccess": "passed", "renewal": "passed",
    "restart": "passed", "sharing": "passed", "rollback": "passed",
    "evidence": "<pilot record reference>"
  },
  "highImpactCount": 2,
  "highImpact": [
    { "id": "H1", "status": "fixed", "retestEvidence": "<independent retest reference>" },
    { "id": "H2", "status": "accepted", "owner": "<owner>", "safeguards": "<controls>",
      "approval": "<acceptance reference>", "expires": "YYYY-MM-DD" }
  ]
}
```

When shared settings are disabled, set `sharedSettings` to `false` and `sharing` to `"not-applicable"`. For a formally approved pilot exception, replace the entire `servicePilot` object with the following fields.

```json
{
  "status": "exception", "owner": "<owner>", "safeguards": "<controls>",
  "approval": "<exception reference>", "expires": "YYYY-MM-DD"
}
```

From a trusted checkout, supply the expected values from the approved release record and the independent reviewer separately from the checklist.

```powershell
& .\scripts\review-assessment.ps1 -Checklist C:\Review\assessment.json -Report C:\Review\independent.pdf -ExpectedRevision $revision -ExpectedZipSha256 $approvedHash -ExpectedReportSha256 $reportHash
```

The read-only script hashes the report bytes, compares the recorded identifiers, checks required fields and dates, and throws on inconsistencies. It reports counts, the pilot outcome and the earliest expiry. Schedule a review before each expiry. Repeat the review if the release, scope or report changes.

The script cannot interpret the report, authenticate a reviewer, confirm that all findings were included, verify signatures or authorize deployment. The service owner must review the original evidence and record the decision separately.
