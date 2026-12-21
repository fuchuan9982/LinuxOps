# LinuxOps Go rebuild

This branch is the Windows-native Go rebuild. It is intentionally separate from the Java implementation on main.

## Current preview scope
- Native Windows desktop window (no browser runtime)
- SSH password authentication
- Command execution with bounded connection timeout
- Strict OpenSSH known_hosts verification (no automatic trust of unknown hosts)
- Single-file Windows EXE build via GitHub Actions

## Build
GitHub Actions workflow: `.github/workflows/go-windows.yml`
Artifact: `LinuxOps-Go-Windows-x64`

## Security and roadmap
The current UI is an early preview, not a production release. SSH private-key authentication, saved host inventory, server groups, bounded batch concurrency, SFTP, inspection reports, monitoring, and guarded maintenance actions are planned next. Destructive operations must require explicit confirmation. Credentials must not be written to logs or committed to the repository.
