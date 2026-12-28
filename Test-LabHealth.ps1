#requires -Version 5.1
#requires -RunAsAdministrator

<#
.SYNOPSIS
    Checks a lab machine for the problems that most often break the lab.

.DESCRIPTION
    Runs on DC01, WS01 or WS02 and prints one line per check: OK, WARN or
    FAIL, with a hint for each problem. It only reads; nothing is changed.

    Checked on every machine:
      - Time zone and time synchronization
      - DNS and the domain (secure channel on the clients)
      - Defender exclusions used by PurpleSharp
      - The setup log in C:\Lab

    Also on the DC and the victim (the monitored machines):
      - Splunk forwarder: service, account, destination, connection, inputs
      - Sysmon: service and recent events
      - Audit policy, command-line logging and PowerShell logging
      - Recent Security events

    The role is detected: a domain controller is the DC, a computer named
    WS02 is the attacker, anything else the victim. Override it with -Role.

    Checks on the Splunk server itself are in TROUBLESHOOTING.md.

.PARAMETER Role
    Auto (default), DC, Victim or Attacker.

.PARAMETER TimeZone
    The expected time zone. Default 'Romance Standard Time', as in the setup
    scripts.

.PARAMETER ReceiverPort
    The Splunk receiving port. Default 9997.

.EXAMPLE
    .\Test-LabHealth.ps1

.EXAMPLE
    .\Test-LabHealth.ps1 -Role Victim -TimeZone 'UTC'
#>

[CmdletBinding()]
param(
    [ValidateSet('Auto', 'DC', 'Victim', 'Attacker')]
    [string]$Role = 'Auto',

    [string]$TimeZone = 'Romance Standard Time',

    [ValidateRange(1, 65535)]
    [int]$ReceiverPort = 9997
)

$ErrorActionPreference = 'Stop'
$script:Results = New-Object System.Collections.Generic.List[object]

function Write-Check {
    param(
        [ValidateSet('OK', 'WARN', 'FAIL', 'INFO')][string]$Status,
        [string]$Name,
        [string]$Detail,
        [string]$Hint
    )
    $color = @{ OK = 'Green'; WARN = 'Yellow'; FAIL = 'Red'; INFO = 'Gray' }[$Status]
    Write-Host ('[{0,-4}] ' -f $Status) -ForegroundColor $color -NoNewline
    Write-Host ('{0}: {1}' -f $Name, $Detail)
    if ($Hint -and $Status -in 'WARN', 'FAIL') {
        Write-Host "       -> $Hint" -ForegroundColor DarkGray
    }
    $script:Results.Add([pscustomobject]@{ Status = $Status; Name = $Name })
}

function Write-Section {
    param([string]$Title)
    Write-Host ''
    Write-Host "== $Title" -ForegroundColor Cyan
}

function Invoke-Check {
    # One failing check must not stop the others.
    param([string]$Name, [scriptblock]$Script)
    try { & $Script }
    catch { Write-Check FAIL $Name "check failed: $($_.Exception.Message)" }
}

# --- Role ---------------------------------------------------------------------
$computer = Get-CimInstance Win32_ComputerSystem
if ($Role -eq 'Auto') {
    $Role = if ($computer.DomainRole -ge 4) { 'DC' }
            elseif ($env:COMPUTERNAME -eq 'WS02') { 'Attacker' }
            else { 'Victim' }
}
$monitored = $Role -in 'DC', 'Victim'

Write-Host "Lab health check on $env:COMPUTERNAME (role: $Role)" -ForegroundColor Cyan
Write-Host 'Read-only: nothing is changed.' -ForegroundColor DarkGray

# --- Time ---------------------------------------------------------------------
Write-Section 'Time'

Invoke-Check 'Time zone' {
    $current = (Get-TimeZone).Id
    if ($current -eq $TimeZone) { Write-Check OK 'Time zone' $current }
    else {
        Write-Check WARN 'Time zone' "$current (expected $TimeZone)" `
            'Run the setup script for this machine again, or pass the same -TimeZone everywhere.'
    }
}

Invoke-Check 'Time sync' {
    $status = & w32tm.exe /query /status 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Write-Check FAIL 'Time sync' 'w32tm cannot read the status.' 'Start the Windows Time service: Start-Service w32time'
        return
    }
    $source = if ($status -match '(?m)^Source:\s*(.+?)\s*$') { $Matches[1] } else { 'unknown' }
    $last = if ($status -match '(?m)^Last Successful Sync Time:\s*(.+?)\s*$') { $Matches[1] } else { 'unknown' }
    if ($source -match 'Local CMOS Clock|Free-running') {
        $hint = if ($Role -eq 'DC') {
            'The DC has no time source. Allow outgoing UDP 123, or run Setup-DC01.ps1 -NtpServer <reachable server>.'
        } else {
            'The client does not sync from the DC. Check that it is joined and can reach the DC, then: w32tm /resync /rediscover'
        }
        Write-Check WARN 'Time sync' "source '$source'" $hint
    }
    else { Write-Check OK 'Time sync' "source '$source', last sync $last" }
}

# --- Domain and DNS -----------------------------------------------------------
Write-Section 'Domain and DNS'

$domain = $null
Invoke-Check 'Domain' {
    if (-not $computer.PartOfDomain) {
        Write-Check FAIL 'Domain' 'this computer is not domain-joined.' 'Run the setup script for this machine again.'
        return
    }
    $script:domain = $computer.Domain
    Write-Check OK 'Domain' $computer.Domain
}

if ($domain) {
    Invoke-Check 'DNS' {
        $servers = Get-DnsClientServerAddress -AddressFamily IPv4 |
            Where-Object { $_.ServerAddresses } |
            ForEach-Object { $_.ServerAddresses } | Select-Object -Unique
        $dcs = @(Resolve-DnsName -Name $domain -Type A -DnsOnly -ErrorAction Stop |
            Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
        if ($Role -eq 'DC') {
            Write-Check OK 'DNS' "$domain resolves to $($dcs -join ', ')"
        }
        elseif (-not ($servers | Where-Object { $_ -in $dcs })) {
            Write-Check FAIL 'DNS' "DNS servers $($servers -join ', ') do not include the DC ($($dcs -join ', '))." `
                'Point the client DNS to the DC (the setup script does this), or check the network settings.'
        }
        else { Write-Check OK 'DNS' "uses the DC ($($dcs -join ', ')) for DNS" }
    }

    if ($Role -ne 'DC') {
        Invoke-Check 'Secure channel' {
            if (Test-ComputerSecureChannel) { Write-Check OK 'Secure channel' 'trust with the domain works' }
            else {
                Write-Check FAIL 'Secure channel' 'trust with the domain is broken.' `
                    'Often after restoring an old snapshot. Fix: Test-ComputerSecureChannel -Repair -Credential LAB\labadmin'
            }
        }
    }
}

# --- Defender -----------------------------------------------------------------
Write-Section 'Defender exclusions (for PurpleSharp)'

Invoke-Check 'Exclusions' {
    $paths = @((Get-MpPreference).ExclusionPath)
    $missing = @('C:\Users', 'C:\Windows\Temp', 'C:\Lab') | Where-Object { $_ -notin $paths }
    if ($missing) {
        Write-Check WARN 'Exclusions' "missing: $($missing -join ', ')" `
            'Defender may block PurpleSharp. Run the setup script for this machine again.'
    }
    else { Write-Check OK 'Exclusions' 'C:\Users, C:\Windows\Temp and C:\Lab are excluded' }
}

# --- Setup --------------------------------------------------------------------
Write-Section 'Setup'

Invoke-Check 'Setup log' {
    $logName = switch ($Role) { 'DC' { 'Setup-DC01.log' } 'Victim' { 'Setup-WS01.log' } default { $null } }
    if (-not $logName) {
        Write-Check INFO 'Setup log' 'Setup-WS02.ps1 writes no log file.'
        return
    }
    $path = Join-Path 'C:\Lab' $logName
    if (-not (Test-Path -LiteralPath $path)) {
        Write-Check WARN 'Setup log' "$path not found." 'Run the setup script for this machine.'
        return
    }
    $finished = Select-String -LiteralPath $path -Pattern 'setup finished' | Select-Object -Last 1
    if (-not $finished) {
        Write-Check WARN 'Setup log' "no 'setup finished' line in $path." 'The setup has not finished. Read the end of the log.'
    }
    elseif ($finished.Line -match 'with problems') {
        Write-Check WARN 'Setup log' ($finished.Line -replace '^.*?\]\s*(\[\w+\]\s*)?', '') 'Fix the cause and run the setup script again.'
    }
    else { Write-Check OK 'Setup log' 'setup finished' }
}

if ($Role -eq 'DC') {
    Invoke-Check 'Bootstrap' {
        $task = Get-ScheduledTask -TaskName 'Resume-BlueTeamAD-Bootstrap' -ErrorAction SilentlyContinue
        if ($task) {
            Write-Check WARN 'Bootstrap' 'the resume task still exists: the domain setup did not finish.' `
                'Read C:\Lab\Bootstrap-BlueTeamAD.log, fix the cause and run Setup-DC01.ps1 again.'
        }
        else { Write-Check OK 'Bootstrap' 'no unfinished domain setup' }
    }
}

if (-not $monitored) {
    Write-Section 'Monitoring'
    Write-Check INFO 'Monitoring' 'the attacker has no forwarder and no Sysmon, by design.'
}

# --- Splunk forwarder ---------------------------------------------------------
if ($monitored) {
    Write-Section 'Splunk forwarder'

    $fwd = Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'"
    $splunkExe = $null
    if (-not $fwd) {
        Write-Check FAIL 'Service' 'SplunkForwarder is not installed.' 'Run the setup script for this machine again.'
    }
    else {
        $splunkExe = Join-Path (Split-Path ($fwd.PathName -replace '^"([^"]+)".*$', '$1') -Parent) 'splunk.exe'

        if ($fwd.State -eq 'Running') { Write-Check OK 'Service' 'running' }
        else { Write-Check FAIL 'Service' "state '$($fwd.State)'" 'Start-Service SplunkForwarder, then check splunkd.log.' }

        if ($fwd.StartName -in 'LocalSystem', 'NT AUTHORITY\SYSTEM') { Write-Check OK 'Account' $fwd.StartName }
        else {
            Write-Check WARN 'Account' "runs as '$($fwd.StartName)'" `
                'This account may not read the Security log (on a DC it cannot). Fix: sc.exe config SplunkForwarder obj= LocalSystem; Restart-Service SplunkForwarder'
        }
    }

    if ($splunkExe -and (Test-Path -LiteralPath $splunkExe)) {
        Invoke-Check 'Destination' {
            $outputs = & $splunkExe btool outputs list tcpout 2>$null
            $servers = @($outputs | Where-Object { $_ -match '^\s*server\s*=\s*(.+?)\s*$' } |
                ForEach-Object { ($_ -replace '^\s*server\s*=\s*', '') -split '\s*,\s*' } |
                Where-Object { $_ } | Select-Object -Unique)
            if (-not $servers) {
                Write-Check FAIL 'Destination' 'no server in outputs.conf.' 'Run the setup script again with -SplunkServer <IP>.'
                return
            }
            Write-Check INFO 'Destination' ($servers -join ', ')
            foreach ($server in $servers) {
                $hostPart, $portPart = $server -split ':', 2
                $port = if ($portPart) { [int]$portPart } else { $ReceiverPort }
                $client = New-Object System.Net.Sockets.TcpClient
                try {
                    $ok = $client.ConnectAsync($hostPart, $port).Wait(3000) -and $client.Connected
                }
                catch { $ok = $false }
                finally { $client.Dispose() }
                if ($ok) { Write-Check OK 'Connection' "${hostPart}:$port accepts connections" }
                else {
                    Write-Check FAIL 'Connection' "cannot reach ${hostPart}:$port" `
                        'Wrong IP, a firewall, or receiving is not enabled in Splunk (Settings > Forwarding and receiving).'
                }
            }
        }

        Invoke-Check 'Inputs' {
            $inputs = & $splunkExe btool inputs list 2>$null
            $want = @('Security', 'System')
            if ($Role -eq 'DC') { $want += 'Directory Service' }
            $want += 'Microsoft-Windows-Sysmon/Operational'
            # Stanza -> disabled? from the merged configuration.
            $disabled = @{}
            $stanza = $null
            foreach ($line in $inputs) {
                if ($line -match '^\[(.+)\]\s*$') { $stanza = $Matches[1]; $disabled[$stanza] = $false }
                elseif ($stanza -and $line -match '^\s*disabled\s*=\s*(1|true)\s*$') { $disabled[$stanza] = $true }
            }
            $missing = foreach ($log in $want) {
                $key = "WinEventLog://$log"
                if (-not $disabled.ContainsKey($key)) { $log }
                elseif ($disabled[$key]) { "$log (disabled)" }
            }
            if ($missing) {
                Write-Check FAIL 'Inputs' "not collected: $($missing -join ', ')" `
                    'Run the setup script again (run it again after installing Sysmon, too).'
            }
            else { Write-Check OK 'Inputs' "collects $($want -join ', ')" }
        }
    }

    Invoke-Check 'splunkd.log' {
        $log = if ($splunkExe) { Join-Path (Split-Path (Split-Path $splunkExe -Parent) -Parent) 'var\log\splunk\splunkd.log' }
        if (-not $log -or -not (Test-Path -LiteralPath $log)) { return }
        $since = (Get-Date).AddMinutes(-15)
        $errors = Get-Content -LiteralPath $log -Tail 3000 |
            Where-Object { $_ -match ' (ERROR|WARN)\s+(TcpOutputProc|TcpOutputFd|AutoLoadBalancedConnectionStrategy) |ERROR\s+ExecProcessor .*winevtlog' } |
            Where-Object {
                $stamp = [datetime]::MinValue
                [datetime]::TryParseExact($_.Substring(0, [Math]::Min(23, $_.Length)), 'MM-dd-yyyy HH:mm:ss.fff',
                    [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$stamp) -and $stamp -ge $since
            }
        if ($errors) {
            Write-Check WARN 'splunkd.log' "$(@($errors).Count) output or event log errors in the last 15 minutes, latest:" `
                ($errors | Select-Object -Last 1)
        }
        else { Write-Check OK 'splunkd.log' 'no output or event log errors in the last 15 minutes' }
    }
}

# --- Sysmon -------------------------------------------------------------------
if ($monitored) {
    Write-Section 'Sysmon'

    Invoke-Check 'Sysmon' {
        $svc = Get-CimInstance Win32_Service -Filter "Name='Sysmon' OR Name='Sysmon64'" | Select-Object -First 1
        if (-not $svc) {
            Write-Check FAIL 'Sysmon' 'no Sysmon service.' 'Run the setup script for this machine again.'
            return
        }
        if ($svc.State -ne 'Running') {
            Write-Check FAIL 'Sysmon' "service '$($svc.Name)' is $($svc.State)." "Start-Service $($svc.Name)"
            return
        }
        Write-Check OK 'Sysmon' "service '$($svc.Name)' running (check the config with: $($svc.Name) -c)"
        $recent = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; StartTime = (Get-Date).AddHours(-1) } `
            -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($recent) { Write-Check OK 'Sysmon events' "latest at $($recent.TimeCreated)" }
        else {
            Write-Check WARN 'Sysmon events' 'none in the last hour.' `
                'Sysmon may run without a configuration. Apply it: .\update-sysmonconfig.ps1 on the DC, or run the setup script again.'
        }
    }
}

# --- Logging ------------------------------------------------------------------
if ($monitored) {
    Write-Section 'Logging'

    Invoke-Check 'Audit policy' {
        # By GUID, so the check works on any Windows language.
        $subcategories = [ordered]@{
            'Logon'            = '{0CCE9215-69AE-11D9-BED3-505054503030}'
            'Process Creation' = '{0CCE922B-69AE-11D9-BED3-505054503030}'
        }
        if ($Role -eq 'DC') {
            $subcategories['Credential Validation (4776)'] = '{0CCE923F-69AE-11D9-BED3-505054503030}'
            $subcategories['Kerberos Authentication Service (4768, 4771)'] = '{0CCE9242-69AE-11D9-BED3-505054503030}'
            $subcategories['Kerberos Service Ticket Operations (4769)'] = '{0CCE9240-69AE-11D9-BED3-505054503030}'
        }
        else {
            $subcategories['File Share (5140)'] = '{0CCE9224-69AE-11D9-BED3-505054503030}'
        }
        $off = foreach ($name in $subcategories.Keys) {
            $csv = & auditpol.exe /get "/subcategory:$($subcategories[$name])" /r | Where-Object { $_ } | ConvertFrom-Csv
            # Setting Value: 0 none, 1 success, 2 failure, 3 both.
            if (-not $csv -or [int]$csv.'Setting Value' -eq 0) { $name }
        }
        if ($off) {
            $hint = if ($Role -eq 'DC') { 'Run Setup-DC01.ps1 again.' }
                    else { 'The workstation GPO has not applied yet: gpupdate /force, or check that the computer is in Lab\Workstations.' }
            Write-Check FAIL 'Audit policy' "not audited: $($off -join ', ')" $hint
        }
        else { Write-Check OK 'Audit policy' "$($subcategories.Count) key subcategories are audited" }
    }

    Invoke-Check 'Command line (4688)' {
        $value = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
            -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue
        if ($value.ProcessCreationIncludeCmdLine_Enabled -eq 1) { Write-Check OK 'Command line (4688)' 'included' }
        else { Write-Check WARN 'Command line (4688)' 'not included in 4688 events.' 'gpupdate /force, or run the setup script again.' }
    }

    Invoke-Check 'PowerShell logging' {
        $value = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' `
            -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue
        if ($value.EnableScriptBlockLogging -eq 1) { Write-Check OK 'PowerShell logging' 'script block logging (4104) on' }
        else { Write-Check WARN 'PowerShell logging' 'script block logging is off.' 'gpupdate /force, or run the setup script again.' }
    }

    Invoke-Check 'Security events' {
        $latest = Get-WinEvent -LogName Security -MaxEvents 1
        $age = (Get-Date) - $latest.TimeCreated
        if ($age.TotalMinutes -le 15) { Write-Check OK 'Security events' "latest at $($latest.TimeCreated)" }
        else {
            Write-Check WARN 'Security events' "latest is $([int]$age.TotalMinutes) minutes old." 'Check the audit policy above.'
        }
    }
}

# --- Summary ------------------------------------------------------------------
$fail = @($Results | Where-Object Status -eq 'FAIL').Count
$warn = @($Results | Where-Object Status -eq 'WARN').Count
Write-Host ''
if ($fail -eq 0 -and $warn -eq 0) {
    Write-Host 'All checks passed. If data is still missing in Splunk, see TROUBLESHOOTING.md for the Splunk side.' -ForegroundColor Green
}
else {
    $color = if ($fail) { 'Red' } else { 'Yellow' }
    Write-Host "$fail failed, $warn warnings. See the hints above and TROUBLESHOOTING.md." -ForegroundColor $color
}
exit $(if ($fail) { 1 } else { 0 })
