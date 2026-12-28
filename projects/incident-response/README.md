# CyberIntel IR Kit (prototype v0.1.0)

An **independently implemented Windows live-response triage collector**, informed by the categories and operational approach in [NovaTrace IR Kit](https://github.com/alankalix/NovaTrace-IR-Kit). It is **not** a rebranded copy, an official NovaTrace release, or a validated forensic acquisition tool.

**Status:** prototype / lab validation required. This package was prepared on Linux and **has not been executed on Windows**.

## Features

- One PowerShell 5.1-compatible script, no external modules or internet connection required.
- Standard inventory: operating system, disks, patches, users, processes, services, TCP/UDP endpoints, DNS cache, routes, Run keys, scheduled tasks, startup entries, WMI event subscriptions, Defender status and recent selected logs.
- Extended opt-in: selected Security, Sysmon and Task Scheduler events; Prefetch and LNK **metadata**.
- Sensitive opt-in: Chrome/Edge history files; SYSTEM and SOFTWARE registry hive exports. Requires an explicit confirmation switch.
- A ZIP of CSV evidence, SHA-256 manifest, collector statuses, warnings and UTC summary. Separate SHA-256 of the final archive.
- Bounded event counts, per-browser-file 20 MiB cap; no exfiltration or remote upload.

## Safety and limitations

Run only on systems you own or have explicit permission to investigate. Evidence may contain usernames, network addresses, process command lines, user activity, configuration data and privileged details. **Never publish real collected ZIP files to a public website or GitHub.** Store them encrypted with restricted access and follow organisational retention requirements.

The tool **intentionally does not collect** SAM or SECURITY registry hives, credentials, DPAPI keys, saved passwords, private keys or memory dumps. It does not make forensic write-blocking guarantees. Windows live execution inherently touches the system (process, file I/O, event log activity and temporary files). Some collectors may fail without elevation or when services are unavailable. Warnings and failures are recorded rather than silently reported as successes.

This v0.1.0 differs materially from NovaTrace: it uses temporary staging and `Compress-Archive`, supports a smaller default artifact set, collects event summaries rather than full EVTX, and does not implement locked-file extraction or Microsoft Defender Live Response packaging. Do not advertise feature parity.

## Use on a lab Windows machine

Open Windows PowerShell 5.1 as Administrator when appropriate. Inspect the script before running it. Do not bypass script execution policies or corporate controls without authorisation.

```powershell
# Standard triage
.\CyberIntel-IR.ps1 -OutputDirectory C:\IR-Evidence

# More event coverage (still no browser history or registry exports)
.\CyberIntel-IR.ps1 -Profile Extended -MaxEvents 250 -OutputDirectory C:\IR-Evidence

# Sensitive options only with informed approval
.\CyberIntel-IR.ps1 -IncludeBrowserHistory -ConfirmSensitiveCollection -OutputDirectory C:\IR-Evidence
```

Output: `CyberIntelIR_HOST_YYYYMMDD_HHMMSS_RANDOM.zip` plus a `.sha256.txt` sidecar. Inside the ZIP: per-category CSV files, `SHA256-manifest.csv`, `Collection-status.csv`, `Collection-summary.json`, and `Warnings.txt`.

**Important**: Hashes cover collected staging bytes and the final ZIP. They do not prove an untampered endpoint, capture a disk image, or establish chain of custody on their own. Verify the ZIP SHA256 before transferring evidence, and keep an independent chain-of-custody log.

## Website integration

This package includes `website/incident-response.astro`, an Astro page draft. Copy it into your CyberIntel repository as `src/pages/incident-response.astro` and copy the PowerShell script to `public/tools/CyberIntel-IR.ps1` if you want to offer the reviewed version for download. Add a navigation link separately after reviewing existing layouts. Do not add evidence archives, tokens, or private case materials to your public repo.

When the PowerShell file is updated by an approved PR to `main`, Cloudflare Pages will automatically publish the new static download through the existing deployment pipeline. This **does not** mean the tool self-updates on incident endpoints; that should remain an explicit, reviewed decision.

## Quality gates before a public v1.0 release

1. Test PowerShell syntax and all profiles on Windows 10/11 and appropriate Windows Server builds.
2. Validate ZIP contents and hash manifest reproducibly; compare sidecar hash to actual ZIP bytes.
3. Test non-admin, missing Sysmon/Defender, access-denied and large-file conditions.
4. Review sensitivity and data minimisation (especially command lines and browser data).
5. Perform independent code review; add Pester tests and a Windows CI runner.

## Attribution

Inspired by NovaTrace IR Kit, authored by Prasanth and distributed under BSD-3-Clause: https://github.com/alankalix/NovaTrace-IR-Kit. CyberIntel IR Kit is a separate implementation and is not affiliated with or endorsed by NovaTrace. See the local `LICENSE` file.
