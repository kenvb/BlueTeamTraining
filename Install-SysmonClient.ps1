<#
.SYNOPSIS
    Installs Sysmon on a lab client and makes the Splunk Universal Forwarder
    send the Sysmon event log to Splunk.

.DESCRIPTION
    1. Downloads Sysmon from Sysinternals.
    2. Installs it (or, if it's already installed, updates its config).
    3. Adds the Microsoft-Windows-Sysmon/Operational channel to the
       forwarder's "bluelab_forwarder" app (written by
       Install-SplunkForwarder.ps1), as XML (renderXml = true), exactly as
       on the DC. Events arrive as
       sourcetype=XmlWinEventLog
       source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
       which the Splunk Add-on for Sysmon parses.
    4. Makes sure the forwarder's service account can read the Sysmon log.
    5. Restarts the forwarder and checks that Sysmon is writing events.

    Run it from an elevated PowerShell on each client, after
    Install-SplunkForwarder.ps1, with sysmonconfig.xml in the same folder
    as this script. The client needs internet access to download Sysmon.

.PARAMETER ConfigPath
    Path to a Sysmon config XML. Default: sysmonconfig.xml next to this
    script, the same config the DC uses, so clients and DC log the same
    things.

.PARAMETER SplunkHome
    Universal Forwarder install folder. Default: C:\Program Files\SplunkUniversalForwarder

.PARAMETER Index
    Splunk index for the Sysmon events. Default: main, the same index
    Install-SplunkForwarder.ps1 uses.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-SysmonClient.ps1
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'sysmonconfig.xml'),
    [string]$SplunkHome = "$env:ProgramFiles\SplunkUniversalForwarder",
    [ValidateNotNullOrEmpty()]
    [string]$Index = 'main'
)

$ErrorActionPreference = 'Stop'

# --- 0. Must run elevated -----------------------------------------------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell (Run as administrator).'
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work = Join-Path $env:TEMP 'sysmon-install'
New-Item -ItemType Directory -Force -Path $work | Out-Null

# --- 1. Sysmon config ---------------------------------------------------------
if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Sysmon config not found: $ConfigPath. Put sysmonconfig.xml next to this script, or pass -ConfigPath."
}
$config = (Resolve-Path -LiteralPath $ConfigPath).Path
Write-Host "Using Sysmon config: $config"

# --- 2. Download Sysmon -------------------------------------------------------
$zip = Join-Path $work 'Sysmon.zip'
Write-Host 'Downloading Sysmon from Sysinternals...'
Invoke-WebRequest -UseBasicParsing -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip
Expand-Archive -Path $zip -DestinationPath $work -Force

$exeName = if ([Environment]::Is64BitOperatingSystem) { 'Sysmon64.exe' } else { 'Sysmon.exe' }
$svcName = [IO.Path]::GetFileNameWithoutExtension($exeName)
$downloaded = Join-Path $work $exeName

# --- 3. Install, or update the config if already installed --------------------
$existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if ($existing) {
    # Use the installed binary to apply the config, so versions match.
    $installed = Join-Path $env:windir $exeName
    $tool = if (Test-Path $installed) { $installed } else { $downloaded }
    Write-Host "Sysmon is already installed; applying config with $tool"
    & $tool -c $config
} else {
    Write-Host 'Installing Sysmon...'
    & $downloaded -accepteula -i $config
}

$sysmonSvc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if (-not $sysmonSvc -or $sysmonSvc.Status -ne 'Running') {
    throw "Sysmon service '$svcName' is not running after install. Check the output above."
}
Write-Host "Sysmon service '$svcName' is running."

# --- 4. Universal Forwarder input for the Sysmon channel -----------------------
if (-not (Test-Path $SplunkHome)) {
    throw "Splunk Universal Forwarder not found at '$SplunkHome'. Pass -SplunkHome with the right folder."
}

# Same app and same stanza settings as Install-SplunkForwarder.ps1, so a
# later run of that script (which rewrites inputs.conf and then includes
# Sysmon by itself) produces the same result.
$inputsConf = Join-Path $SplunkHome 'etc\apps\bluelab_forwarder\local\inputs.conf'
if (-not (Test-Path -LiteralPath $inputsConf -PathType Leaf)) {
    throw "Forwarder config not found: $inputsConf. Run Install-SplunkForwarder.ps1 first."
}

$stanza = '[WinEventLog://Microsoft-Windows-Sysmon/Operational]'
$current = Get-Content -LiteralPath $inputsConf -Raw
if ($current.Contains($stanza)) {
    Write-Host "Sysmon input already present in $inputsConf."
} else {
    $lines = @(
        ''
        $stanza
        'disabled = 0'
        "index = $Index"
        'start_from = oldest'
        'current_only = 0'
        'checkpointInterval = 5'
        'renderXml = true'
    )
    Add-Content -LiteralPath $inputsConf -Value $lines -Encoding ASCII
    Write-Host "Added Sysmon input to $inputsConf."
}

# Remove the separate app an earlier version of this script created; its
# renderXml = false would override the XML setting above.
$oldApp = Join-Path $SplunkHome 'etc\apps\000_lab_sysmon_inputs'
if (Test-Path -LiteralPath $oldApp) {
    Remove-Item -LiteralPath $oldApp -Recurse -Force
    Write-Host "Removed old app $oldApp."
}

# --- 5. Let the forwarder's service account read the Sysmon log ----------------
# Newer forwarders run as the low-privilege 'NT SERVICE\SplunkForwarder' account
# instead of LocalSystem. That account needs to be in 'Event Log Readers'
# (looked up by SID, so it also works on Dutch-language Windows).
$fwd = Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'"
if (-not $fwd) { throw "SplunkForwarder service not found." }

$account = $fwd.StartName
if ($account -and $account -notin @('LocalSystem', 'NT AUTHORITY\SYSTEM')) {
    $readers = Get-LocalGroup -SID 'S-1-5-32-573'
    $isMember = Get-LocalGroupMember -Group $readers -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $account }
    if ($isMember) {
        Write-Host "'$account' is already in '$($readers.Name)'."
    } else {
        try {
            Add-LocalGroupMember -Group $readers -Member $account
            Write-Host "Added '$account' to '$($readers.Name)'."
        } catch {
            Write-Warning "Could not add '$account' to '$($readers.Name)': $($_.Exception.Message)"
            Write-Warning "Add it by hand, or the forwarder may not be able to read the Sysmon log."
        }
    }
} else {
    Write-Host 'Forwarder runs as LocalSystem; it can already read the Sysmon log.'
}

# --- 6. Restart the forwarder and check --------------------------------------
Write-Host 'Restarting the Splunk forwarder...'
Restart-Service -Name SplunkForwarder

Start-Sleep -Seconds 5
$latest = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 -ErrorAction SilentlyContinue
if ($latest) {
    Write-Host "Sysmon is logging (latest event $($latest.Id) at $($latest.TimeCreated))."
} else {
    Write-Warning 'No Sysmon events found yet. Open a program and check again.'
}

Write-Host ''
Write-Host 'Done. In Splunk, check with:'
Write-Host "  index=$Index source=`"XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`" host=`"$env:COMPUTERNAME`""
