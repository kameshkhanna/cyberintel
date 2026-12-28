<#
.SYNOPSIS
    CyberIntel IR Kit - Windows incident response triage collector.
.DESCRIPTION
    Locally collects system, user, process, network, persistence, security and
    selected event-log metadata into a SHA-256 manifested ZIP for offline review.
    No external dependencies, no network uploads, no password/hash extraction.
    Inspired by NovaTrace IR Kit (Prasanth, BSD-3-Clause); independent implementation.
.PARAMETER OutputDirectory
    Existing directory or directory to create for the final ZIP.
.PARAMETER Profile
    Standard: inventory and recent event summaries. Extended: adds selected
    filesystem execution artifacts and wider log coverage.
.PARAMETER MaxEvents
    Maximum recent events to collect per event log (10-2000).
.PARAMETER IncludeBrowserHistory
    Opt-in: copies raw browser history databases; may contain personal data.
.PARAMETER IncludeRegistryHives
    Opt-in: exports SYSTEM and SOFTWARE hives; excludes SAM and SECURITY.
.PARAMETER ConfirmSensitiveCollection
    Mandatory switch when using either sensitive collection option.
.EXAMPLE
    .\CyberIntel-IR.ps1 -OutputDirectory C:\IR-Evidence
.EXAMPLE
    .\CyberIntel-IR.ps1 -Profile Extended -MaxEvents 200
.NOTES
    For authorised investigation only. This is a live-response triage tool,
    not a substitute for a write-blocked forensic acquisition.
    Test on Windows PowerShell 5.1 / Windows 10+ before use in production.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory = (Get-Location).Path,
    [ValidateSet('Standard','Extended')][string]$Profile = 'Standard',
    [ValidateRange(10,2000)][int]$MaxEvents = 150,
    [switch]$IncludeBrowserHistory,
    [switch]$IncludeRegistryHives,
    [switch]$ConfirmSensitiveCollection
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (($IncludeBrowserHistory -or $IncludeRegistryHives) -and -not $ConfirmSensitiveCollection) {
    throw 'Sensitive collection requires -ConfirmSensitiveCollection; read the README first.'
}
if (-not $env:OS -or $env:OS -ne 'Windows_NT') { throw 'CyberIntel IR Kit supports Windows only.' }

$started = [DateTimeOffset]::UtcNow
$hostSafe = ($env:COMPUTERNAME -replace '[^A-Za-z0-9_-]','_')
$stamp = $started.ToString('yyyyMMdd_HHmmss')
$runId = [Guid]::NewGuid().ToString('N').Substring(0,8)
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("CyberIntelIR_{0}_{1}" -f $stamp,$runId)
$zipName = "CyberIntelIR_{0}_{1}_{2}.zip" -f $hostSafe,$stamp,$runId
$warnings = New-Object 'System.Collections.Generic.List[string]'
$results = New-Object 'System.Collections.Generic.List[object]'
$created = $false

function Add-Warning([string]$name, [string]$message) {
    $clean = ($message -replace '[\r\n]+',' ').Trim()
    if ($clean.Length -gt 300) { $clean = $clean.Substring(0,300) }
    $script:warnings.Add(("{0}: {1}" -f $name,$clean))
    Write-Warning ("{0}: {1}" -f $name,$clean)
}

function Save-Data {
    param([string]$Name,[string]$RelativePath,[scriptblock]$Collector)
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $data = @(& $Collector)
        if ($data.Count -eq 0 -or ($data.Count -eq 1 -and $null -eq $data[0])) {
            $script:results.Add([pscustomobject]@{Collector=$Name;Status='empty';Records=0;Milliseconds=$timer.ElapsedMilliseconds})
            return
        }
        $target = Join-Path $script:work $RelativePath
        $parent = Split-Path -Parent $target
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
        $data | Export-Csv -LiteralPath $target -NoTypeInformation -Encoding UTF8
        $script:results.Add([pscustomobject]@{Collector=$Name;Status='ok';Records=$data.Count;Milliseconds=$timer.ElapsedMilliseconds})
    } catch {
        Add-Warning $Name $_.Exception.Message
        $script:results.Add([pscustomobject]@{Collector=$Name;Status='failed';Records=0;Milliseconds=$timer.ElapsedMilliseconds})
    } finally { $timer.Stop() }
}

function Copy-Evidence {
    param([string]$Name,[string]$Source,[string]$RelativePath,[int64]$MaxBytes = 20971520)
    try {
        if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { return }
        $item = Get-Item -LiteralPath $Source -Force
        if ($item.Length -gt $MaxBytes) { Add-Warning $Name 'Artifact exceeds configured size cap'; return }
        $target = Join-Path $script:work $RelativePath
        New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force | Out-Null
        Copy-Item -LiteralPath $Source -Destination $target -ErrorAction Stop
    } catch { Add-Warning $Name $_.Exception.Message }
}

function Read-RegValues([string]$keyPath) {
    if (Test-Path -LiteralPath $keyPath) {
        $key = Get-Item -LiteralPath $keyPath -ErrorAction Stop
        foreach ($valueName in $key.GetValueNames()) {
            [pscustomobject]@{Key=$keyPath;ValueName=$valueName;Value=[string]$key.GetValue($valueName)}
        }
    }
}

function Get-RecentEvents([string]$logName,[int]$limit) {
    Get-WinEvent -FilterHashtable @{LogName=$logName;StartTime=(Get-Date).AddDays(-7)} -MaxEvents $limit -ErrorAction Stop |
        Select-Object TimeCreated,Id,LevelDisplayName,ProviderName,MachineName,RecordId,
            @{Name='Message';Expression={ if ($_.Message) { $_.Message.Substring(0,[Math]::Min(500,$_.Message.Length)) } else { '' } }}
}

try {
    $fullOut = [System.IO.Path]::GetFullPath($OutputDirectory)
    New-Item -ItemType Directory -Path $fullOut -Force | Out-Null
    $zipPath = Join-Path $fullOut $zipName
    if (Test-Path -LiteralPath $zipPath) { throw 'Output archive already exists.' }
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $created = $true

    # Host and user inventory
    Save-Data 'OS' 'System/OperatingSystem.csv' { Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,InstallDate,LastBootUpTime }
    Save-Data 'Computer' 'System/Computer.csv' { Get-CimInstance Win32_ComputerSystem | Select-Object Name,Domain,Manufacturer,Model,TotalPhysicalMemory }
    Save-Data 'Disks' 'System/Disks.csv' { Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID,DriveType,Size,FreeSpace,FileSystem }
    Save-Data 'Hotfixes' 'System/Hotfixes.csv' { Get-HotFix | Select-Object HotFixID,Description,InstalledOn,InstalledBy }
    Save-Data 'LocalUsers' 'Users/LocalUsers.csv' { Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Select-Object Name,SID,Disabled,Lockout,Status }
    Save-Data 'LocalGroups' 'Users/LocalGroups.csv' { Get-CimInstance Win32_Group -Filter 'LocalAccount=True' | Select-Object Name,SID,Description }
    Save-Data 'Sessions' 'Users/LogonSessions.csv' { Get-CimInstance Win32_LogonSession | Select-Object LogonId,LogonType,StartTime,AuthenticationPackage }

    # Processes, services and network telemetry
    Save-Data 'Processes' 'Processes/Processes.csv' { Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate }
    Save-Data 'Services' 'Processes/Services.csv' { Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName,StartName }
    Save-Data 'TCP' 'Network/TCP.csv' { Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess,CreationTime }
    Save-Data 'UDP' 'Network/UDP.csv' { Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess }
    Save-Data 'IPConfig' 'Network/IPConfig.csv' { Get-NetIPConfiguration | Select-Object InterfaceAlias,InterfaceDescription,IPv4Address,IPv6Address,IPv4DefaultGateway,DNSServer }
    Save-Data 'DNSCache' 'Network/DNSCache.csv' { Get-DnsClientCache | Select-Object Entry,Name,Type,Data,TimeToLive,Status }
    Save-Data 'Routes' 'Network/Routes.csv' { Get-NetRoute | Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric,Protocol }

    # Persistence: current live configuration, with user context where possible.
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    Save-Data 'RunKeys' 'Persistence/RunKeys.csv' { foreach ($k in $runKeys) { Read-RegValues $k } }
    Save-Data 'ScheduledTasks' 'Persistence/ScheduledTasks.csv' {
        Get-ScheduledTask | ForEach-Object {
            [pscustomobject]@{TaskName=$_.TaskName;TaskPath=$_.TaskPath;State=[string]$_.State;Actions=($_.Actions | ForEach-Object { "{0} {1}" -f $_.Execute,$_.Arguments }) -join ' | ';Triggers=($_.Triggers | Out-String).Trim()}
        }
    }
    Save-Data 'StartupFolders' 'Persistence/StartupItems.csv' {
        $folders = @([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'))
        foreach ($folder in ($folders | Select-Object -Unique)) {
            if ($folder -and (Test-Path -LiteralPath $folder)) {
                Get-ChildItem -LiteralPath $folder -Force -File | Select-Object FullName,Name,Length,CreationTimeUtc,LastWriteTimeUtc
            }
        }
    }
    Save-Data 'WMIEventFilters' 'Persistence/WMIEventFilters.csv' { Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | Select-Object Name,Query,QueryLanguage }
    Save-Data 'WMIConsumers' 'Persistence/WMIConsumers.csv' { Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer | Select-Object Name,CommandLineTemplate,ExecutablePath }
    Save-Data 'WMIBindings' 'Persistence/WMIBindings.csv' { Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Select-Object Filter,Consumer }

    # Security configuration and time-bounded event evidence.
    Save-Data 'Firewall' 'Security/FirewallProfiles.csv' { Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,LogFileName }
    Save-Data 'Defender' 'Security/DefenderStatus.csv' { Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntispywareEnabled,NISEnabled,QuickScanAge,FullScanAge }
    Save-Data 'DefenderDetections' 'Security/DefenderDetections.csv' { Get-MpThreatDetection | Select-Object ThreatID,InitialDetectionTime,LastThreatStatusChangeTime,ActionSuccess,Resources }
    foreach ($logName in @('System','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-PowerShell/Operational')) {
        $friendly = $logName -replace '[^A-Za-z0-9_-]','_'
        Save-Data "Events_$friendly" "EventLogs/$friendly.csv" { Get-RecentEvents $logName $MaxEvents }
    }

    if ($Profile -eq 'Extended') {
        foreach ($logName in @('Security','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-TaskScheduler/Operational')) {
            $friendly = $logName -replace '[^A-Za-z0-9_-]','_'
            Save-Data "Events_$friendly" "EventLogs/$friendly.csv" { Get-RecentEvents $logName $MaxEvents }
        }
        # Metadata only, not Prefetch file contents by default.
        Save-Data 'PrefetchInventory' 'Execution/PrefetchInventory.csv' {
            Get-ChildItem -LiteralPath "$env:SystemRoot\Prefetch" -Filter '*.pf' -File -ErrorAction Stop |
                Select-Object Name,Length,CreationTimeUtc,LastWriteTimeUtc
        }
        Save-Data 'RecentShortcuts' 'Execution/RecentShortcuts.csv' {
            Get-ChildItem -Path "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Recent\*.lnk" -File -ErrorAction Stop |
                Select-Object FullName,Length,CreationTimeUtc,LastWriteTimeUtc
        }
    }

    if ($IncludeBrowserHistory) {
        $profiles = Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction Stop
        foreach ($profile in $profiles) {
            $userSegment = $profile.Name -replace '[^A-Za-z0-9_-]','_'
            $browserBases = @(
                @{Name='Chrome';Relative='AppData\Local\Google\Chrome\User Data'},
                @{Name='Edge';Relative='AppData\Local\Microsoft\Edge\User Data'}
            )
            foreach ($browser in $browserBases) {
                $base = Join-Path $profile.FullName $browser.Relative
                if (-not (Test-Path -LiteralPath $base)) { continue }
                Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -match '^Profile \d+$' } | ForEach-Object {
                    $profileSegment = $_.Name -replace '[^A-Za-z0-9_-]','_'
                    Copy-Evidence 'BrowserHistory' (Join-Path $_.FullName 'History') ("Browser/{0}/{1}/{2}/History" -f $userSegment,$browser.Name,$profileSegment)
                }
            }
        }
    }

    if ($IncludeRegistryHives) {
        foreach ($hive in @('SYSTEM','SOFTWARE')) {
            # Reg save is an export of a live hive, not a read-only disk image.
            $destination = Join-Path $work "Registry/$hive.hiv"
            New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force | Out-Null
            $null = & reg.exe save "HKLM\$hive" "$destination" /y 2>&1
            if ($LASTEXITCODE -ne 0) { Add-Warning "Registry_$hive" 'Hive export requires an elevated process.' }
        }
    }

    # Hash the actual staged evidence bytes, then create final archive.
    $manifest = @(
        Get-ChildItem -LiteralPath $work -File -Recurse | Sort-Object FullName | ForEach-Object {
            $relative = $_.FullName.Substring($work.Length).TrimStart('\','/') -replace '\\','/'
            [pscustomobject]@{
                Path=$relative; Bytes=$_.Length; SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
    )
    $manifest | Export-Csv -LiteralPath (Join-Path $work 'SHA256-manifest.csv') -NoTypeInformation -Encoding UTF8
    $results | Export-Csv -LiteralPath (Join-Path $work 'Collection-status.csv') -NoTypeInformation -Encoding UTF8
    $warnings | Set-Content -LiteralPath (Join-Path $work 'Warnings.txt') -Encoding UTF8
    $summary = [ordered]@{
        Tool='CyberIntel IR Kit';Version='0.1.0'; Hostname=$env:COMPUTERNAME
        StartedUtc=$started.ToString('o');CompletedUtc=[DateTimeOffset]::UtcNow.ToString('o')
        Profile=$Profile; MaxEvents=$MaxEvents; BrowserHistory=$IncludeBrowserHistory.IsPresent
        RegistryHives=$IncludeRegistryHives.IsPresent; Status='completed-with-possible-partial-collection'
        CollectedFiles=$manifest.Count; WarningCount=$warnings.Count
        Note='Live collection changes host state (logs, cache and output files). This is not a forensic disk image.'
    }
    $summary | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $work 'Collection-summary.json') -Encoding UTF8

    # Compress-Archive may write temporary data to disk; no cloud transmission.
    Compress-Archive -Path (Join-Path $work '*') -DestinationPath $zipPath -CompressionLevel Optimal -ErrorAction Stop
    $finalHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    @(
        "Archive: $zipName",
        "Archive SHA256: $finalHash",
        "Evidence files: $($manifest.Count)",
        "Warnings: $($warnings.Count)",
        'Keep the archive and hash record together; control access to sensitive evidence.'
    ) | Set-Content -LiteralPath "$zipPath.sha256.txt" -Encoding UTF8
    Write-Host "Created: $zipPath"
    Write-Host "SHA256:  $finalHash"
    Write-Host "Evidence files: $($manifest.Count); warnings: $($warnings.Count)"
} finally {
    if ($created -and (Test-Path -LiteralPath $work)) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
