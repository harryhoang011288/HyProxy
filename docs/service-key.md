# Limit TLS key access for the virtual service account

Use this procedure on each isolated Windows staging node in the [virtual account pilot](../README.md#pilot-a-virtual-service-account). Keep the node drained until the service presents the expected certificates. The installer and enrollment script leave private key permissions to the certificate administrator.

## Grant access to one key at a time

1. Agree the exact frontend names and certificate thumbprints with the PKI owner. Verify the issuance record, Server Authentication usage, chain, validity and provider. Use a dedicated machine key for each certificate. Keep the enrollment identity separate from the proxy. The virtual account needs no enrollment or key export rights.
2. In `certlm.msc`, open **Personal → Certificates**, match the approved thumbprint and record the current key permissions in a protected recovery record. Use **All Tasks → Manage Private Keys** for this certificate. Choose the local computer, add `NT SERVICE\ReverseProxy`, clear **Full control** and grant only **Read**. Verify the resolved identity. Leave SYSTEM, built-in Administrators and the parent directory unchanged. If key management is unavailable or the key serves other workloads, pause for PKI review.
3. From an elevated Windows PowerShell session in a trusted checkout, check the exact selection. Supply each 40-digit hexadecimal thumbprint once, without spaces. To check several certificates, pass a PowerShell string array.

```powershell
$active = Read-Host 'Approved frontend certificate thumbprint'
.\scripts\check-service-key.ps1 -Thumbprint $active
```

The check opens the selected key handles for provider metadata and reads the corresponding file ACLs. It exports no key material and changes nothing. The result reports the account, number of keys and direct grant status. It throws if any selected key fails. Do not use this check for hardware, smart card, third-party or interactive providers. Arrange review with their operators instead.

The supported paths are Microsoft software RSA CSP keys under `%ProgramData%\Microsoft\Crypto\RSA\MachineKeys` and Microsoft Software Key Storage Provider RSA or ECDSA keys under `%ProgramData%\Microsoft\Crypto\Keys`. Each file needs a protected ACL owned by SYSTEM or Administrators, with explicit read access for the service. Synchronize is allowed alongside Read. Other trustees, extra service rights, inherited or conditional grants, denies, links and key reuse within the selection require review. Keep the store stable during the check. Never grant access across these directories or change their permissions to satisfy a file check.

Review effective access separately, including groups, parent permissions, provider policy, keys shared with other certificates and access to unrelated keys. A passing result covers only the supplied files. It cannot establish which identity is running, which certificate will be selected or whether a client trusts it.

## Prove renewal, restart and rollback

1. Record the working leaf and chain from a fresh TLS connection for every hostname. Rehearse [enrollment](../README.md#optional-windows-certificate-enrollment) with the authorized enrollment identity. Preserve the old certificate, key and grant. Compare the replacement with its issuance record, grant the service Read only on that key and check both during the overlap.

   ```powershell
   $replacement = Read-Host 'Approved replacement thumbprint'
   .\scripts\check-service-key.ps1 -Thumbprint $active,$replacement
   ```

2. Restart the drained pilot after permission changes. A certificate seen before its grant can remain cached as unusable, and removing a grant may leave an open handle. Run the matching installer's `-VirtualServiceAccount -CheckInstallation` and confirm the running account. Inspect **Certificates** and events 300–302. Investigate inaccessible pilot keys individually. An unrelated machine certificate warning does not justify wider access.
3. Confirm the new leaf thumbprint, hostname, chain, health and forwarding on fresh client connections. An administrator's successful enrollment or `-CheckOnly` lookup cannot establish access by the service. Keep interactive sign-in disabled for the virtual account.
4. Rehearse restoring the previous selection with the PKI owner. Remove only the new service grant if needed, restart, repeat the ACL and live checks and confirm the old leaf. Restore the replacement, repeat verification and retain the approved rollback path through the agreed recovery window.
5. Once the new selection is accepted and retirement approved, remove only the service grant on the retired key, restart and verify the current selection. Confirm the old grant is gone and review revocation and retention with the issuer. If the pilot is abandoned, remove all pilot-specific grants before removing the service. Recreating the same service name reuses its service SID.

Record the node, review time, identity, approved thumbprints, ACL results, live observations, recovery result and reviewer in protected staging evidence. Keep key material and raw security descriptors out of shared reports.
