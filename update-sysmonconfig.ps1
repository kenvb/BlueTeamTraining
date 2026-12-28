<#
.SYNOPSIS
    Downloads a Sysmon configuration file and applies it to the installed Sysmon.

.DESCRIPTION
    The script does these steps:
      1. Makes sure that Sysmon is installed and that the service runs.
      2. Downloads the configuration file to a temporary file.
      3. Makes sure that the file is valid XML with a <Sysmon> root element.
      4. Optional: makes sure that the SHA256 hash is equal to an expected value.
      5. Compares the file with the last applied file. If they are equal, the script stops.
      6. Makes a backup of the last applied file.
      7. Applies the new file with "sysmon -c".
      8. Keeps a copy of the applied file and writes a log.

    The script works with built-in Sysmon (Windows 11 / Windows Server 2025)
    and with standalone Sysmon (Sysmon.exe / Sysmon64.exe).

.PARAMETER ConfigUrl
    The location of the configuration file: an http(s) URL, a local path
    (C:\...) or a UNC path (\\server\share\...). You can also use the
    alias -ConfigPath. The default is the latest release of the
    sysmon-modular "balanced" configuration.

.PARAMETER ExpectedSha256
    Optional. The SHA256 hash that the downloaded file must have.
    Use this when you pin a specific release.

.PARAMETER WorkDir
    The folder for the applied configuration, the backups and the log.

.PARAMETER Force
    Apply the configuration also when it is equal to the last applied file.

.EXAMPLE
    .\update-sysmonconfig.ps1

.EXAMPLE
    .\update-sysmonconfig.ps1 -ConfigPath "\\contoso.local\NETLOGON\Sysmon\sysmonconfig.xml"

.EXAMPLE
    .\update-sysmonconfig.ps1 -ConfigUrl "https://example.local/sysmon/sysmonconfig.xml" -ExpectedSha256 "ABC123..."

.NOTES
    Run as administrator (or as SYSTEM from a scheduled task).
    Exit codes: 0 = applied or no change, 1 = error.
#>

[CmdletBinding()]
param(
    [Alias('ConfigPath')]
    [string]$ConfigUrl ='https://github.com/olafhartong/sysmon-modular/releases/latest/download/sysmonconfig.xml',
    [string]$ExpectedSha256,
    [string]$WorkDir = "$env:ProgramData\SysmonConfig",
    [int]$KeepBackups = 10,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

# --- Folders and log --------------------------------------------------------
$BackupDir   = Join-Path $WorkDir 'Backup'
$AppliedFile = Join-Path $WorkDir 'sysmonconfig-applied.xml'
$LogFile     = Join-Path $WorkDir 'Update-SysmonConfig.log'

foreach ($dir in @($WorkDir, $BackupDir)) {
    if (-not (Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
}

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

function Get-SysmonService {
    # Built-in Sysmon runs as service "Sysmon", Sysinternals Sysmon as
    # "Sysmon64" (or "Sysmon" for its 32-bit build).
    return Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon' OR Name='Sysmon64'" -ErrorAction SilentlyContinue |
           Select-Object -First 1
}

function Find-SysmonExe {
    # Use the program of the installed Sysmon service: the built-in
    # System32\Sysmon.exe cannot configure a Sysinternals Sysmon64 service,
    # and the other way round.
    param($Service)
    # Compute the path first: inside a method call the commas of -replace
    # would be read as extra method arguments.
    $servicePath = ($Service.PathName -replace '^"([^"]+)".*$', '$1') -replace '^(\S+\.exe).*$', '$1'
    $path = [Environment]::ExpandEnvironmentVariables($servicePath)
    if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    return $null
}

$TempFile = Join-Path $env:TEMP ("sysmonconfig-{0}.xml" -f [guid]::NewGuid())

try {
    Write-Log "Start. Config URL: $ConfigUrl"

    # --- 1. Administrator check ---------------------------------------------
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script as administrator.'
    }

    # --- 2. Sysmon check ----------------------------------------------------
    $service = Get-SysmonService
    if (-not $service) { throw 'Sysmon service not found. Install Sysmon first ("sysmon -i").' }
    if ($service.State -ne 'Running') { throw "Sysmon service '$($service.Name)' is $($service.State)." }
    Write-Log "Sysmon service '$($service.Name)' is running."

    $SysmonExe = Find-SysmonExe -Service $service
    if (-not $SysmonExe) { throw "Program of Sysmon service '$($service.Name)' not found: $($service.PathName)" }
    Write-Log "Sysmon found: $SysmonExe"

    # --- 3. Get the file (download or copy) ---------------------------------
    if ($ConfigUrl -match '^https?://') {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'   # Makes Invoke-WebRequest much faster in Windows PowerShell 5.1
        Invoke-WebRequest -Uri $ConfigUrl -OutFile $TempFile -UseBasicParsing -TimeoutSec 120
        Write-Log 'Source is a URL. File downloaded.'
    }
    else {
        # Local path (C:\...) or UNC path (\\server\share\...). A file:// URI is also accepted.
        $sourcePath = $ConfigUrl
        if ($sourcePath -match '^file:') { $sourcePath = ([uri]$sourcePath).LocalPath }
        if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
            throw "Configuration file not found: $sourcePath"
        }
        Copy-Item -LiteralPath $sourcePath -Destination $TempFile -Force
        Write-Log "Source is a file path. File copied from $sourcePath"
    }
    $size = (Get-Item $TempFile).Length
    if ($size -lt 1KB) { throw "Configuration file is too small ($size bytes)." }
    Write-Log "File size: $size bytes."

    # --- 4. XML check -------------------------------------------------------
    try {
        [xml]$xml = Get-Content -Path $TempFile -Raw
    } catch {
        throw "Downloaded file is not valid XML: $($_.Exception.Message)"
    }
    if ($xml.DocumentElement.Name -ne 'Sysmon') {
        throw "Root element is '$($xml.DocumentElement.Name)', not 'Sysmon'."
    }
    Write-Log "XML is valid. Schema version: $($xml.Sysmon.schemaversion)"

    # --- 5. Hash checks -----------------------------------------------------
    $newHash = (Get-FileHash -Path $TempFile -Algorithm SHA256).Hash
    Write-Log "SHA256: $newHash"

    if ($ExpectedSha256 -and ($newHash -ne $ExpectedSha256.ToUpper())) {
        throw "SHA256 is not equal to the expected value ($ExpectedSha256)."
    }

    if ((Test-Path $AppliedFile) -and -not $Force) {
        $oldHash = (Get-FileHash -Path $AppliedFile -Algorithm SHA256).Hash
        if ($oldHash -eq $newHash) {
            Write-Log 'Configuration is equal to the applied configuration. No change.'
            exit 0
        }
    }

    # --- 6. Backup ----------------------------------------------------------
    if (Test-Path $AppliedFile) {
        $backup = Join-Path $BackupDir ("sysmonconfig-{0}.xml" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        Copy-Item -Path $AppliedFile -Destination $backup
        Write-Log "Backup made: $backup"

        Get-ChildItem -Path $BackupDir -Filter 'sysmonconfig-*.xml' |
            Sort-Object LastWriteTime -Descending |
            Select-Object -Skip $KeepBackups |
            Remove-Item -Force
    }

    # --- 7. Apply -----------------------------------------------------------
    Write-Log 'Applying configuration...'
    $output = & $SysmonExe -c $TempFile 2>&1 | Out-String
    $exitCode = $LASTEXITCODE
    Add-Content -Path $LogFile -Value $output.Trim()

    if ($exitCode -ne 0 -or $output -match 'error|failed|invalid') {
        throw "sysmon -c failed (exit code $exitCode). See the log: $LogFile"
    }

    # --- 8. Keep the applied file and verify --------------------------------
    Copy-Item -Path $TempFile -Destination $AppliedFile -Force

    Start-Sleep -Seconds 2
    $evt = Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-Sysmon/Operational'
        Id        = 16
        StartTime = (Get-Date).AddMinutes(-2)
    } -MaxEvents 1 -ErrorAction SilentlyContinue

    if ($evt) {
        Write-Log 'Sysmon event 16 (configuration change) found.'
    } else {
        Write-Log 'Sysmon event 16 not found. Examine the Sysmon log.' 'WARN'
    }

    Write-Log 'Configuration applied.'
    exit 0
}
catch {
    Write-Log $_.Exception.Message 'ERROR'
    exit 1
}
finally {
    if (Test-Path $TempFile) { Remove-Item -Path $TempFile -Force -ErrorAction SilentlyContinue }
}