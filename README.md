# LinuxOps

LinuxOps is being rebuilt as a native Windows desktop application delivered as a single self-contained `LinuxOps.exe`.

## Direction
- Go implementation; no user-installed Java or Python runtime.
- Native Windows desktop UI.
- SSH command execution with strict host-key verification.
- Ubuntu-first Linux operations, with Rocky Linux and Debian support planned.
- Staged, bounded concurrency targeting 100–500 servers.

## Build
GitHub Actions: **Go Windows EXE**  
Workflow: `.github/workflows/go-windows.yml`  
Artifact: `LinuxOps-Go-Windows-x64`

This is an early development preview, not a production release. Planned milestones: SSH private-key login, saved server inventory and groups, batch execution, inspection reports, monitoring, SFTP, and guarded maintenance actions.

## Security
Unknown SSH host keys are not silently trusted. Credentials must not be committed or written to logs. Destructive operations require explicit confirmation.

See [GO-REBUILD.md](GO-REBUILD.md) for scope and roadmap.
