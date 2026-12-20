#requires -Version 5.1
#requires -RunAsAdministrator

<#
.SYNOPSIS
    Sets up the attacker client WS02 in one run.

.DESCRIPTION
    Runs Join-LabClient.ps1: joins lab.local as WS02 (asks for the
    LAB\labadmin password), does the user setup and restarts once.

    No Sysmon and no Splunk forwarder: the attacker is not monitored, so
    its activity only shows up in the logs of the DC and the victim. Put
    your tools in C:\Lab, which is excluded from Defender.

    Safe to run again: on a joined WS02 it only re-applies the settings and
    does not restart.

    The client needs its own IP address on the lab network first (fixed or
    DHCP). Keep Join-LabClient.ps1 next to this script.

.PARAMETER ComputerName
    New computer name. Default: WS02.

.PARAMETER DcIpAddress
    IP address of the domain controller (not of this client).
    Default: 10.10.10.10 (README network plan).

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
    .\Setup-WS02.ps1

.EXAMPLE
    .\Setup-WS02.ps1 -DcIpAddress 192.168.50.10
#>

[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$ComputerName = 'WS02',

    [ValidateScript({ [System.Net.IPAddress]::TryParse($_, [ref]$null) })]
    [string]$DcIpAddress = '10.10.10.10',

    [ValidatePattern('^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')]
    [string]$DomainName = 'lab.local',

    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$NetBIOSName = 'LAB',

    [ValidateScript({ [bool][TimeZoneInfo]::FindSystemTimeZoneById($_) })]
    [string]$TimeZone = 'Romance Standard Time',

    [switch]$SkipRestart
)

$ErrorActionPreference = 'Stop'

$joinScript = Join-Path $PSScriptRoot 'Join-LabClient.ps1'
if (-not (Test-Path $joinScript)) {
    Write-Host 'Join-LabClient.ps1 was not found next to this script. Extract the full lab ZIP.' -ForegroundColor Red
    exit 1
}

Write-Host "Setting up attacker client $ComputerName (DC $DcIpAddress). No Sysmon, no forwarder."

# Same time zone as the DC and the victim: its activity is compared with
# their logs.
if ((Get-TimeZone).Id -ne $TimeZone) {
    Set-TimeZone -Id $TimeZone
    Write-Host "Time zone set to $TimeZone."
}

# Join-LabClient.ps1 restarts by itself after a new join, and skips the
# join (and the restart) when the computer is already a member.
$argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$joinScript`"",
    '-ComputerName', $ComputerName, '-DcIpAddress', $DcIpAddress, '-DomainName', $DomainName, '-NetBIOSName', $NetBIOSName)
if ($SkipRestart) { $argList += '-SkipRestart' }

$process = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -NoNewWindow -Wait -PassThru
if ($process.ExitCode -ne 0) {
    Write-Host 'WS02 setup failed. See C:\Lab\Join-LabClient.log, fix the cause and run this script again.' -ForegroundColor Red
}
exit $process.ExitCode
