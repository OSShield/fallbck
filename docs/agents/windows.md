# Windows

`fallbck-agent` runs on Windows (x64 and arm64) as a regular Windows service.

## Install

Grab the MSI from the [releases page](https://github.com/OSShield/fallbck/releases). Double-click it and it asks for the server URL, the enrollment key and, optionally, a CA bundle. It then enrolls and starts the service.

With winget, add the OSShield source once and install from it. Winget runs the MSI silently, so pass the server URL and the enrollment key as MSI properties with `--custom`:

```powershell
winget source add --name "osshield" --arg "https://win.osshield.eu" --type "Microsoft.Rest"
winget source update
winget install --source osshield OSShield.FallbckAgent --custom "SERVER_URL=https://backup.example.com TOKEN=<enrollment token>"
```

For unattended installs without winget, use the PowerShell one-liner that the onboarding flow prints (*Files* → *Windows*), or pass the MSI properties yourself:

```powershell
& ([scriptblock]::Create((iwr -useb https://backup.example.com/install-agent.ps1).Content)) -Token <enrollment token>

# or by hand
msiexec /i fallbck-agent_Windows_x86_64.msi /qn SERVER_URL=https://backup.example.com TOKEN=<token>
```

The service runs as LocalSystem and keeps its state (`agent.yaml`, caches, logs) in `%ProgramData%\fallbck\agent`. If you enrolled by hand, `fallbck-agent.exe service install|uninstall|start|stop|status` manages the service.

## What gets backed up

Paths are Windows paths: `C:\Users`, `D:\data`, or a whole volume like `C:\`. In the archive they show up as `C`, `D-data` and so on.

**Shadow copies.** Each run takes a Volume Shadow Copy of every volume it touches first, so open and locked files come out consistent. If another program is busy making a shadow copy, the agent waits and retries for up to five minutes. Leftover shadow copies get cleaned up the next time the agent starts. To read the live filesystem instead, set `vss: false` in `agent.yaml` or `FALLBCK_AGENT_VSS=false`.

**System files.** When a backup path is a whole drive (`D:\`), the agent skips what Windows keeps at the drive's root: `System Volume Information`, `$RECYCLE.BIN`, `pagefile.sys`, `hiberfil.sys`, `swapfile.sys` and `DumpStack.log.tmp`. You can't turn this off, and it doesn't apply to folders with those names deeper down.

**Metadata.** File types, sizes, mtimes, hardlinks and symlinks/junctions are recorded, with made-up POSIX modes (read-only files become `0444`). NTFS ACLs and alternate data streams **aren't** included yet.

Incremental runs with [metadata change detection](index.md#incremental-runs-on-pxar-v2) work the same as on Linux.

!!! note "No self-update on Windows"
    Windows agents don't [update themselves](../operations/agent-status.md#agent-updates). Roll out the new MSI when you upgrade the server, or run `winget upgrade --source osshield OSShield.FallbckAgent` on hosts installed through winget.
