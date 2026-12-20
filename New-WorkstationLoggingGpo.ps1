#requires -Version 5.1
#requires -RunAsAdministrator
#requires -Modules ActiveDirectory, GroupPolicy

<#
.SYNOPSIS
    Creates a GPO with the blue-team logging settings for workstations and
    links it to the Lab\Workstations OU.

.DESCRIPTION
    Run this once on the domain controller, after Deploy-server.ps1.
    Every computer in the Lab\Workstations OU then gets these settings at
    the next Group Policy refresh (or restart):

      - Advanced audit policy (logons, process creation, account and group
        changes, scheduled tasks, firewall rule changes, USB devices,
        access to file shares and named pipes, ...)
      - "Force audit policy subcategory settings"
      - Command line in Security event 4688
      - PowerShell module logging, script block logging and transcription
      - Security log size of 256 MB

    The DC itself keeps its own local settings from Deploy-server.ps1; this
    GPO is not linked to the Domain Controllers OU.

    The script can run again: it updates the existing GPO.

.PARAMETER GpoName
    Name of the GPO.

.PARAMETER TargetOu
    Distinguished name of the OU to link to. Default: OU=Workstations,OU=Lab
    in the current domain.

.EXAMPLE
    .\New-WorkstationLoggingGpo.ps1

.NOTES
    Run as a Domain Admin on the domain controller (English Windows: the
    audit subcategory names are looked up with auditpol).
#>

[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$GpoName = 'BlueLab Workstation Logging',

    [string]$TargetOu
)

$ErrorActionPreference = 'Stop'

$LogFile = 'C:\Lab\New-WorkstationLoggingGpo.log'
if (-not (Test-Path 'C:\Lab')) { New-Item -Path 'C:\Lab' -ItemType Directory -Force | Out-Null }

# Client-side extension of "Advanced Audit Policy Configuration" and its
# GPMC tool extension. Both must be in gPCMachineExtensionNames, otherwise
# clients ignore audit.csv.
$AuditCseEntry = '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'

# Subcategory, Success, Failure. Kerberos and Directory Service categories
# are left out: those events are only written on domain controllers.
$AuditSettings = @(
    [pscustomobject]@{ Name = 'Credential Validation';           Success = $true;  Failure = $true  }
    [pscustomobject]@{ Name = 'User Account Management';         Success = $true;  Failure = $true  }
    [pscustomobject]@{ Name = 'Security Group Management';       Success = $true;  Failure = $true  }
    [pscustomobject]@{ Name = 'Process Creation';                Success = $true;  Failure = $false }
    [pscustomobject]@{ Name = 'Plug and Play Events';            Success = $true;  Failure = $false }
    [pscustomobject]@{ Name = 'Logon';                           Success = $true;  Failure = $true  }
    [pscustomobject]@{ Name = 'Logoff';                          Success = $true;  Failure = $false }
    [pscustomobject]@{ Name = 'Special Logon';                   Success = $true;  Failure = $false }
    [pscustomobject]@{ Name = 'Account Lockout';                 Success = $false; Failure = $true  }
    [pscustomobject]@{ Name = 'Other Logon/Logoff Events';       Success = $true;  Failure = $true  }
    [pscustomobject]@{ Name = 'Other Object Access Events';      Success = $true;  Failure = $true  }
    [pscustomobject]@{ Name = 'Removable Storage';               Success = $true;  Failure = $true  }
    # Lateral movement over SMB (PsExec, admin shares): 5140 shows which
    # share was opened, 5145 which file or named pipe (ADMIN$\PSEXESVC.exe,
    # IPC$\svcctl). Not noisy here: a workstation only has ADMIN$, C$ and
    # IPC$. (Detailed File Share is off on the DC, where every Group Policy
    # refresh reads SYSVOL.)
    [pscustomobject]@{ Name = 'File Share';                      Success = $true;  Failure = $true  }
    [pscustomobject]@{ Name = 'Detailed File Share';             Success = $true;  Failure = $true  }
    [pscustomobject]@{ Name = 'Audit Policy Change';             Success = $true;  Failure = $true  }
    [pscustomobject]@{ Name = 'Authentication Policy Change';    Success = $true;  Failure = $false }
    [pscustomobject]@{ Name = 'MPSSVC Rule-Level Policy Change'; Success = $true;  Failure = $true  }
    [pscustomobject]@{ Name = 'Security State Change';           Success = $true;  Failure = $false }
    [pscustomobject]@{ Name = 'Security System Extension';       Success = $true;  Failure = $false }
    [pscustomobject]@{ Name = 'System Integrity';                Success = $true;  Failure = $true  }
    # Left off on purpose (noisy on workstations): Sensitive Privilege Use,
    # Process Termination, Filtering Platform Connection.
)

# Registry-based policy values: Key, ValueName, Type, Value.
$PowerShellKey = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$RegistrySettings = @(
    [pscustomobject]@{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'SCENoApplyLegacyAuditPolicy'; Type = 'DWord'; Value = 1 }
    [pscustomobject]@{ Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Type = 'DWord'; Value = 1 }
    [pscustomobject]@{ Key = "$PowerShellKey\ModuleLogging";              Name = 'EnableModuleLogging';                Type = 'DWord';  Value = 1 }
    [pscustomobject]@{ Key = "$PowerShellKey\ModuleLogging\ModuleNames";  Name = '*';                                  Type = 'String'; Value = '*' }
    [pscustomobject]@{ Key = "$PowerShellKey\ScriptBlockLogging";         Name = 'EnableScriptBlockLogging';           Type = 'DWord';  Value = 1 }
    [pscustomobject]@{ Key = "$PowerShellKey\ScriptBlockLogging";         Name = 'EnableScriptBlockInvocationLogging'; Type = 'DWord';  Value = 0 }
    [pscustomobject]@{ Key = "$PowerShellKey\Transcription";              Name = 'EnableTranscripting';                Type = 'DWord';  Value = 1 }
    [pscustomobject]@{ Key = "$PowerShellKey\Transcription";              Name = 'EnableInvocationHeader';             Type = 'DWord';  Value = 1 }
    [pscustomobject]@{ Key = "$PowerShellKey\Transcription";              Name = 'OutputDirectory';                    Type = 'String'; Value = 'C:\ProgramData\PowerShellTranscripts' }
    # Event log size in KB (256 MB).
    [pscustomobject]@{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security'; Name = 'MaxSize'; Type = 'DWord'; Value = 262144 }
)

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

function Get-AuditSubcategoryGuids {
    # Reads "  Subcategory name   {GUID}" lines from auditpol. Category lines
    # are not indented and are skipped.
    $map = @{}
    foreach ($line in (& auditpol.exe /list /subcategory:* /v)) {
        if ($line -match '^\s+(.+?)\s+(\{[0-9A-Fa-f-]{36}\})\s*$') {
            $map[$Matches[1].Trim()] = $Matches[2].ToLowerInvariant()
        }
    }
    if ($map.Count -eq 0) { throw 'Could not read the audit subcategory list from auditpol.' }
    return $map
}

function Write-AuditCsv {
    param([string]$Path)

    $guids = Get-AuditSubcategoryGuids
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')

    foreach ($setting in $AuditSettings) {
        if (-not $guids.ContainsKey($setting.Name)) {
            throw "Audit subcategory '$($setting.Name)' is unknown to auditpol."
        }
        $value = ([int]$setting.Success) + 2 * ([int]$setting.Failure)
        $text = switch ($value) {
            1 { 'Success' }
            2 { 'Failure' }
            3 { 'Success and Failure' }
            default { 'No Auditing' }
        }
        $lines.Add((',System,Audit {0},{1},{2},,{3}' -f $setting.Name, $guids[$setting.Name], $text, $value))
    }

    $dir = Split-Path $Path -Parent
    if (-not (Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
    Set-Content -LiteralPath $Path -Value $lines -Encoding ASCII
    Write-Log "Wrote $($AuditSettings.Count) audit settings to $Path"
}

function Update-GpoMetadata {
    # audit.csv is written directly to SYSVOL, so the GPO version and the
    # list of client-side extensions must be updated by hand. Without a new
    # version number clients do not reapply the GPO.
    param($Gpo, [string]$GptIniPath)

    $adGpo = Get-ADObject -Identity $Gpo.Path -Properties versionNumber, gPCMachineExtensionNames

    $entries = @()
    if ($adGpo.gPCMachineExtensionNames) {
        $entries = @([regex]::Matches($adGpo.gPCMachineExtensionNames, '\[[^\]]+\]') | ForEach-Object { $_.Value })
    }
    if ($entries -notcontains $AuditCseEntry) { $entries += $AuditCseEntry }
    $extensionNames = ($entries | Sort-Object -Unique) -join ''

    $version = [int]$adGpo.versionNumber
    $userVersion = $version -shr 16
    $machineVersion = ($version -band 0xFFFF) + 1
    $newVersion = ($userVersion -shl 16) -bor ($machineVersion -band 0xFFFF)

    Set-ADObject -Identity $Gpo.Path -Replace @{
        versionNumber            = $newVersion
        gPCMachineExtensionNames = $extensionNames
    }

    $gptIni = Get-Content -LiteralPath $GptIniPath -Raw
    if ($gptIni -match '(?m)^Version=\d+') {
        $gptIni = $gptIni -replace '(?m)^Version=\d+', "Version=$newVersion"
    }
    else {
        $gptIni = $gptIni.TrimEnd() + "`r`nVersion=$newVersion`r`n"
    }
    Set-Content -LiteralPath $GptIniPath -Value $gptIni -Encoding ASCII -NoNewline

    Write-Log "GPO version is now $newVersion (machine part $machineVersion)."
}

try {
    $domain = Get-ADDomain
    if (-not $TargetOu) { $TargetOu = "OU=Workstations,OU=Lab,$($domain.DistinguishedName)" }
    Write-Log "Start. GPO '$GpoName', target OU '$TargetOu'."

    # Fails with a clear error when the OU does not exist.
    Get-ADOrganizationalUnit -Identity $TargetOu | Out-Null

    $gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
    if (-not $gpo) {
        $gpo = New-GPO -Name $GpoName -Comment 'Blue-team logging for lab workstations. Managed by New-WorkstationLoggingGpo.ps1.'
        Write-Log "Created GPO '$GpoName' ($($gpo.Id))."
    }
    else {
        Write-Log "GPO '$GpoName' already exists ($($gpo.Id)). Updating it."
    }

    # Computer settings only.
    $gpo.GpoStatus = 'UserSettingsDisabled'

    foreach ($setting in $RegistrySettings) {
        Set-GPRegistryValue -Guid $gpo.Id -Key $setting.Key -ValueName $setting.Name `
            -Type $setting.Type -Value $setting.Value | Out-Null
    }
    Write-Log "Set $($RegistrySettings.Count) registry policy values."

    $policyRoot = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies\{$($gpo.Id.ToString().ToUpperInvariant())}"
    Write-AuditCsv -Path (Join-Path $policyRoot 'Machine\Microsoft\Windows NT\Audit\audit.csv')
    Update-GpoMetadata -Gpo $gpo -GptIniPath (Join-Path $policyRoot 'GPT.INI')

    $linked = (Get-GPInheritance -Target $TargetOu).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id }
    if (-not $linked) {
        New-GPLink -Guid $gpo.Id -Target $TargetOu -LinkEnabled Yes | Out-Null
        Write-Log "Linked GPO to $TargetOu."
    }
    else {
        Write-Log 'GPO is already linked.'
    }

    Write-Log 'Done.'
    Write-Host ''
    Write-Host 'On a client in the Workstations OU, check with:'
    Write-Host '    gpupdate /force'
    Write-Host '    gpresult /r /scope computer'
    Write-Host '    auditpol /get /category:*'
    exit 0
}
catch {
    Write-Log $_.Exception.Message 'ERROR'
    exit 1
}
