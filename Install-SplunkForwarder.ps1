#requires -Version 5.1
#requires -RunAsAdministrator

<#
.SYNOPSIS
    Installs the Splunk Universal Forwarder and forwards the
    security-relevant event logs of a domain controller or a workstation
    to a Splunk indexer.

.DESCRIPTION
    The script does these steps:
      1. Gets the Universal Forwarder MSI, in this order:
           a. -InstallerPath, when given.
           b. -DownloadUrl, when given (downloaded to C:\Lab\Splunk).
           c. A splunkforwarder-*.msi file next to this script.
           d. The default download URL (Universal Forwarder 10.6.2.5).
         A finished download in C:\Lab\Splunk is reused on the next run.
      2. Optional: checks the SHA256 hash and always checks the
         Authenticode signature of the MSI.
      3. Installs the forwarder silently (skipped when it is already
         installed). The service runs as Local System, so it can read
         the Security log on a domain controller.
      4. Writes a small Splunk app "bluelab_forwarder" with:
           - outputs.conf: where the events are sent (server:port).
           - inputs.conf : which event logs are collected.
      5. Restarts the forwarder and checks that the indexer port is
         reachable.

    Run the script again with other values to change the destination
    or the index. The app files are rewritten every time.

    Collected logs (only the ones that exist on the machine):
      - Security, System, Application
      - Microsoft-Windows-Sysmon/Operational (as XML, when Sysmon is installed)
      - Microsoft-Windows-PowerShell/Operational, Windows PowerShell
      - Microsoft-Windows-Windows Defender/Operational
      - Microsoft-Windows-WinRM/Operational
      - Microsoft-Windows-TaskScheduler/Operational (switched on if it is
        off, as it is by default)
      - Directory Service, DNS Server (domain controller only)
      - DNS query log file (DNS server with query logging enabled, see
        Deploy-server.ps1), as sourcetype MSAD:NT6:DNS

    The same script works on the DC and on a domain-joined workstation.
    On a workstation, run it after Join-LabClient.ps1 and the restart.

.PARAMETER SplunkServer
    IP address or host name of the Splunk indexer that receives data.

.PARAMETER ReceiverPort
    The receiving port on the indexer. Default 9997. Enable it in
    Splunk: Settings > Forwarding and receiving > Configure receiving.

.PARAMETER InstallerPath
    Path to a Universal Forwarder MSI that you already downloaded.

.PARAMETER DownloadUrl
    Direct download link of the Universal Forwarder MSI. The default is
    version 10.6.2.5. For another version, copy the link from
    splunk.com > Universal Forwarder > Windows 64-bit > "Copy wget link".
    The link looks like:
    https://download.splunk.com/products/universalforwarder/releases/<version>/windows/splunkforwarder-<version>-<build>-windows-x64.msi

.PARAMETER ExpectedSha256
    Optional. The SHA256 hash that the MSI must have (from splunk.com).

.PARAMETER HostName
    Host name the events are sent with (the "host" field in Splunk).
    Default: this computer's current name. Setup-WS01.ps1 passes the new
    name, because the rename only takes effect after the join restart.

.PARAMETER Index
    The Splunk index for the events. The index must exist on the
    indexer, otherwise the events are dropped. Default "main".

.PARAMETER AdminPassword
    Optional. Password for the local forwarder "admin" account. When
    omitted, the installer generates a random password. The forwarder
    does not need the local admin account to send data.

.PARAMETER SkipSignatureCheck
    Install the MSI also when its Authenticode signature is not valid.

.EXAMPLE
    .\Install-SplunkForwarder.ps1 -SplunkServer 192.168.100.20

.EXAMPLE
    .\Install-SplunkForwarder.ps1 -SplunkServer 192.168.100.20 -ReceiverPort 9997 `
        -DownloadUrl "https://download.splunk.com/products/universalforwarder/releases/.../splunkforwarder-...-windows-x64.msi"

.EXAMPLE
    .\Install-SplunkForwarder.ps1 -SplunkServer splunk.lab.local -InstallerPath C:\Lab\splunkforwarder.msi -Index wineventlog

.NOTES
    Run as administrator on the domain controller or workstation.
    Exit codes: 0 = success, 1 = error.
#>

[CmdletBinding(DefaultParameterSetName = 'Auto')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$SplunkServer,

    [ValidateRange(1, 65535)]
    [int]$ReceiverPort = 9997,

    [Parameter(ParameterSetName = 'Path')]
    [string]$InstallerPath,

    [Parameter(ParameterSetName = 'Url')]
    [ValidatePattern('^https://')]
    [string]$DownloadUrl = 'https://download.splunk.com/products/universalforwarder/releases/10.6.2.5/windows/splunkforwarder-10.6.2.5-b07ce3b48d58-windows-x64.msi',

    [string]$ExpectedSha256,

    [ValidatePattern('^[A-Za-z0-9-]{1,63}$')]
    [string]$HostName = $env:COMPUTERNAME,

    [ValidatePattern('^[a-z0-9_][a-z0-9_-]*$')]
    [string]$Index = 'main',

    [securestring]$AdminPassword,

    [switch]$SkipSignatureCheck
)

$ErrorActionPreference = 'Stop'

# An explicit -DownloadUrl wins over an MSI next to the script; the default
# URL is only used when no local MSI is found.
$DownloadUrlGiven = $PSBoundParameters.ContainsKey('DownloadUrl')

# --- Paths and constants ------------------------------------------------------
$WorkDir     = 'C:\Lab\Splunk'
$LogFile     = Join-Path $WorkDir 'Install-SplunkForwarder.log'
$MsiLogFile  = Join-Path $WorkDir 'splunkforwarder-msi.log'
$InstallDir  = "$env:ProgramFiles\SplunkUniversalForwarder"
$ServiceName = 'SplunkForwarder'
$AppName     = 'bluelab_forwarder'

if (-not (Test-Path $WorkDir)) { New-Item -Path $WorkDir -ItemType Directory -Force | Out-Null }

function Write-Log {
    param([string]$Message, [ValidateSet('INFO','WARN','ERROR')][string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -Path $LogFile -Value $line
    switch ($Level) {
        'ERROR' { Write-Host $line -ForegroundColor Red }
        'WARN'  { Write-Host $line -ForegroundColor Yellow }
        default { Write-Host $line }
    }
}

function Write-ConfFile {
    # Splunk .conf files are written as UTF-8 without BOM.
    param([string]$Path, [string]$Content)
    $dir = Split-Path $Path -Parent
    if (-not (Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
    [IO.File]::WriteAllText($Path, $Content, (New-Object Text.UTF8Encoding($false)))
    Write-Log "Wrote $Path"
}

function Get-ForwarderMsi {
    if ($InstallerPath) {
        if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
            throw "Installer not found: $InstallerPath"
        }
        return (Resolve-Path -LiteralPath $InstallerPath).Path
    }

    if (-not $DownloadUrlGiven) {
        $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
        $found = Get-ChildItem -Path $scriptDir -Filter 'splunkforwarder-*.msi' -File -ErrorAction SilentlyContinue |
                 Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($found) {
            Write-Log "Using the MSI next to the script: $($found.FullName)"
            return $found.FullName
        }
    }

    $fileName = [IO.Path]::GetFileName(([uri]$DownloadUrl).AbsolutePath)
    if ($fileName -notlike '*.msi') { $fileName = 'splunkforwarder.msi' }
    $target = Join-Path $WorkDir $fileName

    # Reuse an earlier complete download (the MSI is ~380 MB).
    if ((Test-Path -LiteralPath $target) -and (Get-Item -LiteralPath $target).Length -gt 10MB) {
        Write-Log "Using the earlier download: $target"
        return $target
    }

    Write-Log "Downloading $DownloadUrl"
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'   # Much faster in Windows PowerShell 5.1
    $partial = "$target.partial"
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $partial -UseBasicParsing -TimeoutSec 1800
    Move-Item -LiteralPath $partial -Destination $target -Force
    return $target
}

function Test-ForwarderMsi {
    param([string]$Path)

    $size = (Get-Item -LiteralPath $Path).Length
    if ($size -lt 10MB) { throw "Installer is too small ($size bytes). The download probably failed." }

    if ($ExpectedSha256) {
        $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
        if ($hash -ne $ExpectedSha256.Trim().ToUpperInvariant()) {
            throw "SHA256 mismatch. Expected $ExpectedSha256, got $hash."
        }
        Write-Log 'SHA256 hash matches.'
    }

    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    $signer = if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { '<none>' }
    if ($signature.Status -ne 'Valid' -or $signer -notmatch 'Splunk') {
        $message = "Installer signature is '$($signature.Status)', signer '$signer'."
        if (-not $SkipSignatureCheck) { throw "$message Use -SkipSignatureCheck to install anyway." }
        Write-Log $message 'WARN'
    }
    else {
        Write-Log "Signature valid: $signer"
    }
}

function Install-Forwarder {
    param([string]$MsiPath)

    $msiArgs = @(
        '/i', "`"$MsiPath`""
        'AGREETOLICENSE=Yes'
        "INSTALLDIR=`"$InstallDir`""
        'USE_LOCAL_SYSTEM=1'          # Needed to read the Security log on a DC
        'SERVICESTARTTYPE=auto'
        'LAUNCHSPLUNK=0'              # Started after our configuration is written
        '/quiet', '/norestart'
        '/l*v', "`"$MsiLogFile`""
    )

    $plainPassword = $null
    if ($AdminPassword) {
        $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($AdminPassword))
        $msiArgs += 'SPLUNKUSERNAME=admin'
        $msiArgs += "SPLUNKPASSWORD=`"$plainPassword`""
    }
    else {
        $msiArgs += 'GENRANDOMPASSWORD=1'
    }

    Write-Log "Installing Universal Forwarder from $MsiPath (MSI log: $MsiLogFile)"
    $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru
    $plainPassword = $null

    switch ($process.ExitCode) {
        0       { Write-Log 'Installation completed.' }
        3010    { Write-Log 'Installation completed. Windows wants a restart (not required for forwarding).' 'WARN' }
        default { throw "msiexec failed with exit code $($process.ExitCode). See $MsiLogFile" }
    }
}

function Get-DnsQueryLogPath {
    # Returns the DNS debug log file when this is a DNS server with query
    # logging to a file enabled (see Deploy-server.ps1), otherwise $null.
    if (-not (Get-Command -Name Get-DnsServerDiagnostics -ErrorAction SilentlyContinue)) { return $null }

    try {
        $diagnostics = Get-DnsServerDiagnostics -ErrorAction Stop
    }
    catch {
        return $null
    }

    if (-not $diagnostics.EnableLoggingToFile -or [string]::IsNullOrWhiteSpace($diagnostics.LogFilePath)) {
        Write-Log 'DNS server found, but DNS query logging to a file is off. DNS queries are not collected.' 'WARN'
        return $null
    }

    $path = $diagnostics.LogFilePath
    if (-not [IO.Path]::IsPathRooted($path)) {
        # A relative path is relative to %SystemRoot%\System32\dns.
        $path = Join-Path "$env:SystemRoot\System32\dns" $path
    }
    return $path
}

function Set-ForwarderConfig {
    $appLocal = Join-Path $InstallDir "etc\apps\$AppName\local"

    Write-ConfFile -Path (Join-Path $InstallDir "etc\apps\$AppName\default\app.conf") -Content @"
[install]
state = enabled

[ui]
is_visible = false
label = BlueLab forwarder settings

[launcher]
description = Managed by Install-SplunkForwarder.ps1. Changes are overwritten.
"@

    Write-ConfFile -Path (Join-Path $appLocal 'outputs.conf') -Content @"
[tcpout]
defaultGroup = bluelab_indexers

[tcpout:bluelab_indexers]
server = ${SplunkServer}:$ReceiverPort

"@

    # The host is set in every stanza, not only under [default]: the
    # forwarder writes etc\system\local\inputs.conf with [default] host =
    # <computer name at install time>, and system\local outranks this app.
    # After the join rename (Setup-WS01.ps1) that would keep the old name.
    # A stanza's own setting wins over [default] from any file.
    $inputs = [Text.StringBuilder]::new()
    [void]$inputs.AppendLine('# Managed by Install-SplunkForwarder.ps1. Changes are overwritten.')
    [void]$inputs.AppendLine('[default]')
    [void]$inputs.AppendLine("host = $HostName")
    [void]$inputs.AppendLine('')

    # Sysmon uses XML, which the Splunk Add-on for Sysmon expects.
    $logs = @(
        [pscustomobject]@{ Name = 'Security';                                       Xml = $false }
        [pscustomobject]@{ Name = 'System';                                         Xml = $false }
        [pscustomobject]@{ Name = 'Application';                                    Xml = $false }
        [pscustomobject]@{ Name = 'Microsoft-Windows-Sysmon/Operational';           Xml = $true  }
        [pscustomobject]@{ Name = 'Microsoft-Windows-PowerShell/Operational';       Xml = $false }
        [pscustomobject]@{ Name = 'Windows PowerShell';                             Xml = $false }
        [pscustomobject]@{ Name = 'Microsoft-Windows-Windows Defender/Operational'; Xml = $false }
        # Remote PowerShell sessions: on the client, where the session went
        # and as whom; on the server, that a session was created.
        [pscustomobject]@{ Name = 'Microsoft-Windows-WinRM/Operational';            Xml = $false }
        # Scheduled tasks registered, started and what they ran.
        [pscustomobject]@{ Name = 'Microsoft-Windows-TaskScheduler/Operational';    Xml = $false }
        [pscustomobject]@{ Name = 'Directory Service';                              Xml = $false }
        [pscustomobject]@{ Name = 'DNS Server';                                     Xml = $false }
    )

    # Only collect logs that exist on this machine. On a workstation the DC
    # logs (Directory Service, DNS Server) are missing, and Sysmon only
    # exists when it is installed. Run the script again after installing
    # Sysmon to add it.
    $collected = 0
    foreach ($log in $logs) {
        $logInfo = $null
        try {
            $logInfo = Get-WinEvent -ListLog $log.Name -ErrorAction Stop
        }
        catch {
            $logInfo = $null
        }

        if (-not $logInfo) {
            Write-Log "Event log '$($log.Name)' does not exist on this machine. Skipped."
            continue
        }

        # Some logs exist but are off by default (TaskScheduler/Operational,
        # the "task history"); collecting them would then find nothing.
        if (-not $logInfo.IsEnabled) {
            & wevtutil.exe sl $log.Name /e:true
            if ($LASTEXITCODE -eq 0) { Write-Log "Enabled event log '$($log.Name)'." }
            else { Write-Log "Could not enable event log '$($log.Name)' (wevtutil exit $LASTEXITCODE)." 'WARN' }
        }

        $collected++
        [void]$inputs.AppendLine("[WinEventLog://$($log.Name)]")
        [void]$inputs.AppendLine('disabled = 0')
        [void]$inputs.AppendLine("host = $HostName")
        [void]$inputs.AppendLine("index = $Index")
        [void]$inputs.AppendLine('start_from = oldest')
        [void]$inputs.AppendLine('current_only = 0')
        [void]$inputs.AppendLine('checkpointInterval = 5')
        [void]$inputs.AppendLine("renderXml = $(if ($log.Xml) { 'true' } else { 'false' })")
        [void]$inputs.AppendLine('')
    }

    if ($collected -eq 0) { throw 'None of the event logs to collect exist on this machine.' }
    Write-Log "Collecting $collected event logs."

    $dnsLogPath = Get-DnsQueryLogPath
    if ($dnsLogPath) {
        # Sourcetype of the Splunk Add-on for Microsoft DNS, which parses
        # the DNS debug log format.
        [void]$inputs.AppendLine('# DNS query log (DNS debug logging on the DC)')
        [void]$inputs.AppendLine("[monitor://$dnsLogPath]")
        [void]$inputs.AppendLine('disabled = 0')
        [void]$inputs.AppendLine("host = $HostName")
        [void]$inputs.AppendLine("index = $Index")
        [void]$inputs.AppendLine('sourcetype = MSAD:NT6:DNS')
        [void]$inputs.AppendLine('')
        Write-Log "Collecting DNS query log $dnsLogPath."
    }

    Write-ConfFile -Path (Join-Path $appLocal 'inputs.conf') -Content $inputs.ToString()
}

# --- Main ---------------------------------------------------------------------
try {
    Write-Log "Start. Destination: ${SplunkServer}:$ReceiverPort, index: $Index"

    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue

    if ($service) {
        Write-Log 'Universal Forwarder is already installed. Only the configuration is updated.'
        $splunkExe = Join-Path $InstallDir 'bin\splunk.exe'
        if (-not (Test-Path $splunkExe)) {
            # Installed in a non-default folder: read it from the service.
            $imagePath = (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").PathName.Trim('"')
            $script:InstallDir = Split-Path (Split-Path $imagePath -Parent) -Parent
            Write-Log "Install folder from service: $InstallDir"
        }
    }
    else {
        $msi = Get-ForwarderMsi
        Write-Log "Installer: $msi"
        Test-ForwarderMsi -Path $msi
        Install-Forwarder -MsiPath $msi
    }

    Set-ForwarderConfig

    Write-Log 'Restarting the forwarder service.'
    Set-Service -Name $ServiceName -StartupType Automatic
    Restart-Service -Name $ServiceName -Force
    (Get-Service -Name $ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(120))
    Write-Log "Service '$ServiceName' is running."

    # The forwarder keeps retrying, so an unreachable indexer is only a warning.
    $reachable = Test-NetConnection -ComputerName $SplunkServer -Port $ReceiverPort `
                     -InformationLevel Quiet -WarningAction SilentlyContinue
    if ($reachable) {
        Write-Log "Indexer ${SplunkServer}:$ReceiverPort is reachable."
    }
    else {
        Write-Log ("Cannot reach ${SplunkServer}:$ReceiverPort. Check that receiving is enabled " +
                   "on the indexer and that no firewall blocks the port. The forwarder keeps retrying.") 'WARN'
    }

    Write-Log 'Done.'
    Write-Host ''
    Write-Host 'Check in Splunk with:'
    Write-Host "    index=$Index host=$HostName | stats count by source"
    Write-Host ''
    Write-Host 'Forwarder logs on this server:'
    Write-Host "    $InstallDir\var\log\splunk\splunkd.log"
    exit 0
}
catch {
    Write-Log $_.Exception.Message 'ERROR'
    exit 1
}
