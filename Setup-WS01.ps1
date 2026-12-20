#requires -Version 5.1
#requires -RunAsAdministrator

<#
.SYNOPSIS
    Sets up the victim client WS01 in one run.

.DESCRIPTION
    Runs the victim scripts in order:
      1. Join-LabClient.ps1          joins lab.local as WS01 (asks for the
                                     LAB\labadmin password), user setup
      2. Install-SysmonClient.ps1    installs Sysmon with sysmonconfig.xml
      3. Install-SplunkForwarder.ps1 forwards the logs (including Sysmon)
                                     to Splunk
    and then restarts once to finish the join.

    Sysmon and the forwarder do not need the domain, so they are installed
    before the restart and one run is enough.

    Safe to run again: on a joined WS01 it re-applies the settings, keeps
    Sysmon and the forwarder up to date, and does not restart.

    The client needs its own IP address on the lab network first (fixed or
    DHCP). Keep the lab ZIP files next to this script.

.PARAMETER ComputerName
    New computer name. Default: WS01.

.PARAMETER DcIpAddress
    IP address of the domain controller (not of this client).
    Default: 10.10.10.10 (README network plan).

.PARAMETER SplunkServer
    IP address or name of the Splunk server. Default: 10.10.10.201.

.PARAMETER DomainName
    DNS name of the domain. Default: lab.local.

.PARAMETER NetBIOSName
    NetBIOS name of the domain, as given to Setup-DC01.ps1. Default: LAB.

.PARAMETER TimeZone
    Windows time zone ID (see Get-TimeZone -ListAvailable). Default:
    Romance Standard Time (Brussels), the same as Setup-DC01.ps1. After
    the join the clock itself is synced with the DC.

.PARAMETER SkipRestart
    Do not restart automatically after the join.

.EXAMPLE
    .\Setup-WS01.ps1

.EXAMPLE
    .\Setup-WS01.ps1 -DcIpAddress 192.168.50.10 -SplunkServer 192.168.50.201
#>

[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$ComputerName = 'WS01',

    [ValidateScript({ [System.Net.IPAddress]::TryParse($_, [ref]$null) })]
    [string]$DcIpAddress = '10.10.10.10',

    [ValidateNotNullOrEmpty()]
    [string]$SplunkServer = '10.10.10.201',

    [ValidatePattern('^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')]
    [string]$DomainName = 'lab.local',

    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$NetBIOSName = 'LAB',

    [ValidateScript({ [bool][TimeZoneInfo]::FindSystemTimeZoneById($_) })]
    [string]$TimeZone = 'Romance Standard Time',

    [switch]$SkipRestart
)

$ErrorActionPreference = 'Stop'

$LabRoot = 'C:\Lab'
$LogFile = Join-Path $LabRoot 'Setup-WS01.log'
$RequiredFiles = @('Join-LabClient.ps1', 'Install-SysmonClient.ps1', 'Install-SplunkForwarder.ps1', 'sysmonconfig.xml')

if (-not (Test-Path $LabRoot)) { New-Item -Path $LabRoot -ItemType Directory -Force | Out-Null }

function Write-Log {
    param([string]$Message, [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    Add-Content -Path $LogFile -Value $line
}

# Runs a lab script in its own PowerShell process, in this console (so its
# prompts work), and returns its exit code.
function Invoke-LabScript {
    param([string]$Name, [string[]]$Arguments = @())
    $path = Join-Path $PSScriptRoot $Name
    Write-Log "Running $Name $($Arguments -join ' ')"
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$path`"") + $Arguments
    $process = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -NoNewWindow -Wait -PassThru
    if ($process.ExitCode -eq 0) { Write-Log "$Name finished." }
    else { Write-Log "$Name failed with exit code $($process.ExitCode)." 'WARN' }
    return $process.ExitCode
}

function Test-Joined {
    $system = Get-CimInstance -ClassName Win32_ComputerSystem
    return ($system.PartOfDomain -and $system.Domain -eq $DomainName)
}

try {
    $missing = @($RequiredFiles | Where-Object { -not (Test-Path (Join-Path $PSScriptRoot $_)) })
    if ($missing) { throw "Missing next to this script: $($missing -join ', '). Extract the full lab ZIP." }

    $wasJoined = Test-Joined
    Write-Log "Setting up victim client $ComputerName (DC $DcIpAddress, Splunk $SplunkServer)."

    # Same time zone as the DC, so the timelines in Splunk line up.
    if ((Get-TimeZone).Id -ne $TimeZone) {
        Set-TimeZone -Id $TimeZone
        Write-Log "Time zone set to $TimeZone."
    }

    # 1. Domain join (or, if already joined, only the user setup). The restart
    #    is done at the end, after Sysmon and the forwarder.
    $joinArgs = @('-ComputerName', $ComputerName, '-DcIpAddress', $DcIpAddress, '-DomainName', $DomainName, '-NetBIOSName', $NetBIOSName, '-SkipRestart')
    if ((Invoke-LabScript -Name 'Join-LabClient.ps1' -Arguments $joinArgs) -ne 0) {
        throw 'The domain join failed; Sysmon and the forwarder were not installed. See C:\Lab\Join-LabClient.log, fix the cause and run this script again.'
    }

    $failed = @()

    # 2. Sysmon first, so the forwarder finds the Sysmon log and collects it.
    $sysmonArgs = @('-ConfigPath', "`"$(Join-Path $PSScriptRoot 'sysmonconfig.xml')`"", '-SkipForwarderInput')
    if ((Invoke-LabScript -Name 'Install-SysmonClient.ps1' -Arguments $sysmonArgs) -ne 0) { $failed += 'Sysmon' }

    # 3. Forwarder. Right after a join the new name only applies after the
    #    restart, so pass it explicitly as the Splunk host name.
    $forwarderArgs = @('-SplunkServer', $SplunkServer)
    if (-not $wasJoined) { $forwarderArgs += @('-HostName', $ComputerName) }
    if ((Invoke-LabScript -Name 'Install-SplunkForwarder.ps1' -Arguments $forwarderArgs) -ne 0) {
        $failed += 'Splunk forwarder'
    }

    if ($failed) {
        Write-Log "Problems in: $($failed -join ', '). Fix the cause and run .\Setup-WS01.ps1 again (also fine after the restart)." 'WARN'
    }

    if ($wasJoined) {
        Write-Log 'WS01 setup finished. No restart needed.'
    }
    elseif ($SkipRestart) {
        Write-Log 'WS01 setup finished. Restart the computer yourself to complete the join.' 'WARN'
    }
    else {
        Write-Log 'WS01 setup finished. Restarting in 15 seconds to complete the join (Ctrl+C to cancel).'
        Start-Sleep -Seconds 15
        Restart-Computer -Force
    }
    exit ([int][bool]$failed)
}
catch {
    Write-Log $_.Exception.Message 'ERROR'
    exit 1
}
