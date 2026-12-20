#requires -Version 5.1
#requires -RunAsAdministrator

<#
.SYNOPSIS
    Sets up the lab domain controller DC01 in one run.

.DESCRIPTION
    Runs the DC scripts in order:
      1. Deploy-server.ps1           network, rename, AD forest, users, logging
                                     (restarts up to twice and continues by itself)
      2. New-WorkstationLoggingGpo.ps1  logging GPO for the workstations
      3. Install-SysmonClient.ps1    Sysmon, only if Windows' built-in Sysmon
                                     could not be enabled (not every Server 2025
                                     build has it); otherwise only re-applies
                                     the config
      4. Install-SplunkForwarder.ps1 forwards the DC logs to Splunk

    Steps 2-4 run automatically when Deploy-server.ps1 finishes, also after
    its restarts. Start this script once and wait until
    C:\Lab\Setup-DC01.log ends with "DC01 setup finished".

    Safe to run again: on a finished DC it re-applies the settings and skips
    what is already in place. Existing users and passwords are not changed.

    All files of the lab ZIP must be next to this script. They are copied to
    C:\Lab, because setup continues from there after each restart. A
    splunkforwarder-*.msi next to this script is copied too and used
    instead of downloading the forwarder.

.PARAMETER IPAddress
    Static IPv4 address of the DC. Default: 10.10.10.10 (README network plan).

.PARAMETER PrefixLength
    Subnet prefix length. Default: 24.

.PARAMETER DefaultGateway
    Default gateway. Default: 10.10.10.1.

.PARAMETER SplunkServer
    IP address or name of the Splunk server. Default: 10.10.10.201.

.PARAMETER SkipNetwork
    Keep the current network settings instead of setting the static IP.

.PARAMETER DomainName
    DNS name of the domain. Default: lab.local.

.PARAMETER NetBIOSName
    NetBIOS name of the domain. Default: LAB.

.PARAMETER ServerName
    Computer name of the DC. Default: DC01.

.PARAMETER TimeZone
    Windows time zone ID (see Get-TimeZone -ListAvailable). Default:
    Romance Standard Time (Brussels). Use the same zone on every lab
    machine, so the timelines in Splunk line up.

.PARAMETER NtpServer
    NTP servers the DC takes its time from. The clients take their time
    from the DC. Default: 0.pool.ntp.org, 1.pool.ntp.org, 2.pool.ntp.org.
    Needs outgoing UDP 123.

.EXAMPLE
    .\Setup-DC01.ps1

.EXAMPLE
    .\Setup-DC01.ps1 -IPAddress 192.168.50.10 -DefaultGateway 192.168.50.1 -SplunkServer 192.168.50.201

.EXAMPLE
    .\Setup-DC01.ps1 -TimeZone 'UTC' -NtpServer be.pool.ntp.org
#>

[CmdletBinding()]
param(
    [ValidateScript({ [System.Net.IPAddress]::TryParse($_, [ref]$null) })]
    [string]$IPAddress = '10.10.10.10',

    [ValidateRange(1, 32)]
    [int]$PrefixLength = 24,

    [ValidateScript({ [System.Net.IPAddress]::TryParse($_, [ref]$null) })]
    [string]$DefaultGateway = '10.10.10.1',

    [ValidateNotNullOrEmpty()]
    [string]$SplunkServer = '10.10.10.201',

    [switch]$SkipNetwork,

    [ValidatePattern('^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')]
    [string]$DomainName = 'lab.local',

    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$NetBIOSName = 'LAB',

    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$ServerName = 'DC01',

    [ValidateScript({ [bool][TimeZoneInfo]::FindSystemTimeZoneById($_) })]
    [string]$TimeZone = 'Romance Standard Time',

    [ValidateNotNullOrEmpty()]
    [string[]]$NtpServer = @('0.pool.ntp.org', '1.pool.ntp.org', '2.pool.ntp.org'),

    # Internal: set by Deploy-server.ps1 when the domain setup has finished.
    [Parameter(DontShow)]
    [switch]$PostSetup
)

$ErrorActionPreference = 'Stop'

$LabRoot      = 'C:\Lab'
$LogFile      = Join-Path $LabRoot 'Setup-DC01.log'
$SettingsFile = Join-Path $LabRoot 'Setup-DC01.settings.json'
$SelfPath     = Join-Path $LabRoot 'Setup-DC01.ps1'

$RequiredFiles = @(
    'Setup-DC01.ps1',
    'Deploy-server.ps1',
    'New-WorkstationLoggingGpo.ps1',
    'Install-SysmonClient.ps1',
    'Install-SplunkForwarder.ps1',
    'users.csv',
    'sysmonconfig.xml'
)

if (-not (Test-Path $LabRoot)) { New-Item -Path $LabRoot -ItemType Directory -Force | Out-Null }

function Write-Log {
    param([string]$Message, [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    Add-Content -Path $LogFile -Value $line
}

# Runs a lab script in its own PowerShell process and returns its exit code.
function Invoke-LabScript {
    param([string]$Name, [string[]]$Arguments = @())
    $path = Join-Path $LabRoot $Name
    Write-Log "Running $Name $($Arguments -join ' ')"
    # Same console, so output and prompts show up directly.
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$path`"") + $Arguments
    $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -NoNewWindow -Wait -PassThru
    $code = $process.ExitCode
    if ($code -eq 0) { Write-Log "$Name finished." }
    else { Write-Log "$Name failed with exit code $code." 'WARN' }
    return $code
}

function Copy-LabFiles {
    $source = $PSScriptRoot
    $missing = @($RequiredFiles | Where-Object { -not (Test-Path (Join-Path $source $_)) })
    if ($missing) {
        throw "Missing next to this script: $($missing -join ', '). Extract the full lab ZIP."
    }

    if ((Resolve-Path $source).Path.TrimEnd('\') -ne $LabRoot) {
        foreach ($file in $RequiredFiles) {
            Copy-Item -LiteralPath (Join-Path $source $file) -Destination $LabRoot -Force
        }
        Write-Log "Copied the lab files to $LabRoot."

        # Install-SplunkForwarder.ps1 runs from C:\Lab and only looks for a
        # downloaded forwarder MSI next to itself, so copy one along.
        $msiFiles = @(Get-ChildItem -Path $source -Filter 'splunkforwarder-*.msi' -File -ErrorAction SilentlyContinue)
        foreach ($msi in $msiFiles) {
            $target = Join-Path $LabRoot $msi.Name
            if ((Test-Path -LiteralPath $target) -and (Get-Item -LiteralPath $target).Length -eq $msi.Length) { continue }
            Copy-Item -LiteralPath $msi.FullName -Destination $LabRoot -Force
            Write-Log "Copied $($msi.Name) to $LabRoot."
        }
    }
}

function Set-LabTimeZone {
    param([string]$Id)
    if ((Get-TimeZone).Id -eq $Id) {
        Write-Log "Time zone is already $Id."
        return
    }
    Set-TimeZone -Id $Id
    Write-Log "Time zone set to $Id."
}

# The DC is the time source of the domain (the clients sync with it after
# the join; Kerberos fails beyond 5 minutes difference), so it takes its
# own time from NTP. A failed sync is only a warning: the servers can be
# unreachable now and still work later.
function Set-LabNtpSource {
    param([string[]]$Servers)

    # The Hyper-V time provider would override NTP on a Hyper-V VM. Its
    # key exists on every Windows install; turning it off is harmless on
    # Proxmox or other hypervisors.
    $vmicKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\VMICTimeProvider'
    if (Test-Path $vmicKey) {
        Set-ItemProperty -Path $vmicKey -Name 'Enabled' -Value 0 -Type DWord
        Write-Log 'Hypervisor time provider (VMICTimeProvider) disabled.'
    }

    # 0x8: client mode, the usual flag for pool servers.
    $peerList = ($Servers | ForEach-Object { "$_,0x8" }) -join ' '
    & w32tm.exe /config "/manualpeerlist:$peerList" /syncfromflags:manual /reliable:yes /update | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Log "w32tm /config failed (exit $LASTEXITCODE). The NTP source was not set." 'WARN'
        return
    }

    Restart-Service -Name 'w32time' -Force
    Write-Log "NTP source set to $($Servers -join ', ')."

    & w32tm.exe /resync /rediscover | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Log 'Clock synchronized with NTP.'
    }
    else {
        Write-Log "Could not sync with NTP yet (w32tm exit $LASTEXITCODE). Check that UDP 123 to the internet is allowed; Windows keeps retrying." 'WARN'
    }
}

# --- Phase 1: domain controller (Deploy-server.ps1) ---------------------------
function Invoke-DomainSetup {
    Copy-LabFiles

    # Read back by the post-setup phase, which runs after the restarts.
    @{ SplunkServer = $SplunkServer; TimeZone = $TimeZone; NtpServer = $NtpServer } |
        ConvertTo-Json | Set-Content -Path $SettingsFile -Encoding UTF8

    # Right away, so every log from here on uses the lab time zone.
    Set-LabTimeZone -Id $TimeZone

    $arguments = @(
        '-DomainName', $DomainName,
        '-NetBIOSName', $NetBIOSName,
        '-ServerName', $ServerName,
        '-UserCsvPath', (Join-Path $LabRoot 'users.csv'),
        '-SysmonConfigPath', (Join-Path $LabRoot 'sysmonconfig.xml'),
        '-PostSetupScript', $SelfPath
    )
    if (-not $SkipNetwork) {
        $arguments += @(
            '-ConfigureNetwork',
            '-IPAddress', $IPAddress,
            '-PrefixLength', $PrefixLength,
            '-DefaultGateway', $DefaultGateway
        )
    }

    # On a new server this restarts the machine; setup then continues by
    # itself and runs this script again with -PostSetup at the end. On an
    # existing DC it re-applies stage 2 and calls -PostSetup right away.
    Write-Log 'Phase 1: domain controller. The server may restart up to twice; setup continues by itself.'
    $code = Invoke-LabScript -Name 'Deploy-server.ps1' -Arguments $arguments
    exit $code
}

# --- Phase 2: GPO, Sysmon, forwarder (runs after Deploy-server.ps1) -----------
function Invoke-PostSetup {
    $server = $SplunkServer
    $zone = $TimeZone
    $ntp = $NtpServer
    if (Test-Path $SettingsFile) {
        $saved = Get-Content -Path $SettingsFile -Raw | ConvertFrom-Json
        if ($saved.SplunkServer) { $server = [string]$saved.SplunkServer }
        # Older settings files do not have these.
        if ($saved.PSObject.Properties['TimeZone'] -and $saved.TimeZone) { $zone = [string]$saved.TimeZone }
        if ($saved.PSObject.Properties['NtpServer'] -and $saved.NtpServer) { $ntp = [string[]]@($saved.NtpServer) }
    }

    Write-Log "Phase 2: time, workstation GPO, Sysmon and Splunk forwarder (Splunk: $server)."
    $failed = @()

    # Again here: the server is now the domain's time source (PDC).
    try {
        Set-LabTimeZone -Id $zone
        Set-LabNtpSource -Servers $ntp
    }
    catch {
        Write-Log "Time settings failed: $($_.Exception.Message)" 'WARN'
        $failed += 'time settings'
    }

    if ((Invoke-LabScript -Name 'New-WorkstationLoggingGpo.ps1') -ne 0) { $failed += 'workstation GPO' }

    # Built-in Sysmon (enabled by Deploy-server.ps1) is reused if present;
    # otherwise Sysinternals Sysmon is downloaded. Before the forwarder, so
    # the forwarder finds the Sysmon log and collects it.
    $sysmonArgs = @('-ConfigPath', (Join-Path $LabRoot 'sysmonconfig.xml'), '-SkipForwarderInput')
    if ((Invoke-LabScript -Name 'Install-SysmonClient.ps1' -Arguments $sysmonArgs) -ne 0) { $failed += 'Sysmon' }

    if ((Invoke-LabScript -Name 'Install-SplunkForwarder.ps1' -Arguments @('-SplunkServer', $server)) -ne 0) {
        $failed += 'Splunk forwarder'
    }

    if ($failed) {
        Write-Log "DC01 setup finished with problems in: $($failed -join ', '). Fix the cause and run .\Setup-DC01.ps1 again." 'WARN'
        exit 1
    }
    Write-Log 'DC01 setup finished.'
    exit 0
}

try {
    if ($PostSetup) { Invoke-PostSetup } else { Invoke-DomainSetup }
}
catch {
    Write-Log $_.Exception.Message 'ERROR'
    exit 1
}
