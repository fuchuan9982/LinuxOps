# LinuxOps Security and Release Notes

## What the application does

LinuxOps is a Windows desktop SSH/SFTP administration client. Network connections are initiated only when the operator starts an SSH inspection, command, package, service, reboot, upload, or download task against hosts entered or imported by the operator.

The current source reviewed for this release contains no application telemetry, advertising SDK, browser extension, automatic updater, remote-control listener, or automatic upload of SSH credentials.

## Credential handling

- SSH passwords are held in short-lived character arrays and copied per task; task snapshots are cleared when tasks complete.
- Public-key authentication uses the SSH client's configured key discovery.
- SSH host keys are loaded from the user's known_hosts file. Do not disable host-key verification to work around connection errors.
- Do not use the application with private keys or passwords you do not trust.

## Scope and limitations

This is a source-level review of the application files and build workflow, not a formal penetration test, independent malware certification, or guarantee that every third-party dependency is vulnerability-free. The dependency tree is included with each CI artifact to support independent review.

The Windows package is currently unsigned because no trusted code-signing certificate has been configured. Browsers and endpoint protection may block an unsigned or low-reputation download. Do not disable security controls or bypass browser warnings to install it.

## Verify the downloaded package

1. Download the ZIP and the accompanying SHA256SUMS.txt from the same GitHub Actions artifact.
2. In PowerShell, run: Get-FileHash .\\LinuxOps-Windows-x64.zip -Algorithm SHA256
3. Compare the resulting SHA256 value with the value in SHA256SUMS.txt.
4. A matching hash confirms file integrity relative to the published manifest; it does not by itself prove the file is harmless.
5. Review dependency-tree.txt for the exact third-party dependency versions used by that build.

## Reporting a suspected false positive

If Chrome, Edge, Microsoft Defender, or another security product flags the package, keep the warning details and submit the file/hash through that vendor's official false-positive reporting process. Do not ask users to whitelist the file.