#requires -Version 5.1
#requires -RunAsAdministrator

<#
.SYNOPSIS
    Joins a Windows 11 client to the lab domain and prepares it for the
    lab test users.

.DESCRIPTION
    The script does these steps:
      1. Checks that the Windows edition can join a domain (not Home).
      2. Points the DNS client of the active network adapter to the DC.
      3. Checks that the domain can be found in DNS and that the clock
         is close to the DC clock (Kerberos allows 5 minutes).
      4. Joins the domain into the Lab\Workstations OU, and optionally
         renames the computer in the same step.
      5. Lab test user setup:
           - Adds the -LocalAdmins domain users to local Administrators.
           - Enables Remote Desktop and adds -RemoteDesktopUsers to the
             local Remote Desktop Users group.
         Domain users can already sign in at the console by default.
           - Adds C:\Users, C:\Windows\Temp and C:\Lab to the Defender
             path exclusions, so lab tools placed there are not blocked.
           - Enables the "Windows Management Instrumentation (WMI)",
             "File and Printer Sharing" and "Network Discovery" firewall
             rules for the Domain, Private and Public profiles, and starts
             the services Network Discovery needs.
           - Disables Windows Update, to keep the lab at a fixed patch
             level.
           - Turns the display off only after -IdleMinutes (default 30)
             and never sleeps, so an idle session does not drop to the
             lock screen during a lab.
      6. Restarts the computer.

    The logging settings come from the "BlueLab Workstation Logging" GPO
    (run New-WorkstationLoggingGpo.ps1 on the DC first). They apply at the
    first restart after the join.

    The script can run again. On an already joined computer it skips the
    join and only does the user setup. If the user setup fails directly
    after the join, run the script again after the restart.

.PARAMETER DomainName
    DNS name of the domain.

.PARAMETER NetBIOSName
    NetBIOS name of the domain, used for DOMAIN\user names.

.PARAMETER DcIpAddress
    IP address of the domain controller. It becomes the DNS server of
    this client.

.PARAMETER ComputerName
    Optional new computer name (max 15 characters), e.g. WS01.

.PARAMETER OUPath
    OU for the computer account. Default: OU=Workstations,OU=Lab,<domain>.

.PARAMETER Credential
    Account that may join computers to the domain, e.g. LAB\labadmin.
    When omitted, the script asks for it.

.PARAMETER LocalAdmins
    Domain users or groups that become local administrators.

.PARAMETER RemoteDesktopUsers
    Domain users or groups that may sign in with Remote Desktop.

.PARAMETER SkipRemoteDesktop
    Do not enable Remote Desktop.

.PARAMETER DefenderExclusions
    Folders added to the Microsoft Defender path exclusion list, so lab
    tools placed there are not blocked.
    Default: C:\Users, C:\Windows\Temp and C:\Lab.

.PARAMETER SkipDefenderExclusions
    Do not add any Defender path exclusions.

.PARAMETER SkipFirewallRules
    Do not enable the WMI, File and Printer Sharing and Network Discovery
    firewall rules.

.PARAMETER SkipDisableWindowsUpdate
    Do not disable Windows Update (by default it is disabled, to keep the
    lab at a fixed patch level).

.PARAMETER IdleMinutes
    Minutes of inactivity before the display turns off (and the session
    can lock). Sleep is disabled. Default: 30.

.PARAMETER SkipIdleSettings
    Do not change the display and sleep timeouts.

.PARAMETER SkipRestart
    Do not restart automatically after the join.

.EXAMPLE
    .\Join-LabClient.ps1 -ComputerName WS01

.EXAMPLE
    .\Join-LabClient.ps1 -ComputerName WS01 -DcIpAddress 192.168.100.10 -LocalAdmins tjacobs, GG-Helpdesk

.NOTES
    Run as local administrator on the Windows 11 Pro/Enterprise/Education
    client. Exit codes: 0 = success, 1 = error.
#>

[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')]
    [string]$DomainName = 'lab.local',

    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$NetBIOSName = 'LAB',

    [ValidateScript({ [System.Net.IPAddress]::TryParse($_, [ref]$null) })]
    [string]$DcIpAddress = '192.168.100.10',

    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$ComputerName,

    [string]$OUPath,

    [pscredential]$Credential,

    [string[]]$LocalAdmins = @('tjacobs'),

    [string[]]$RemoteDesktopUsers = @('GG-Employees'),

    [switch]$SkipRemoteDesktop,

    [string[]]$DefenderExclusions = @('C:\Users', 'C:\Windows\Temp', 'C:\Lab'),

    [switch]$SkipDefenderExclusions,

    [switch]$SkipFirewallRules,

    [switch]$SkipDisableWindowsUpdate,

    [ValidateRange(1, 1440)]
    [int]$IdleMinutes = 30,

    [switch]$SkipIdleSettings,

    [switch]$SkipRestart
)

$ErrorActionPreference = 'Stop'

$LogFile = 'C:\Lab\Join-LabClient.log'
if (-not (Test-Path 'C:\Lab')) { New-Item -Path 'C:\Lab' -ItemType Directory -Force | Out-Null }

if (-not $OUPath) {
    $OUPath = 'OU=Workstations,OU=Lab,' + (($DomainName.Split('.') | ForEach-Object { "DC=$_" }) -join ',')
}

# Well-known SIDs, so the script also works on non-English Windows.
$AdministratorsSid      = 'S-1-5-32-544'
$RemoteDesktopUsersSid  = 'S-1-5-32-555'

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

function Test-WindowsEdition {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    Write-Log "Operating system: $($os.Caption) ($($os.Version))"
    if ($os.Caption -match 'Home') {
        throw 'Windows Home cannot join a domain. Use Windows 11 Pro, Enterprise or Education.'
    }
}

function Set-DnsToDomainController {
    $adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface })
    if ($adapters.Count -eq 0) { throw 'No active network adapter was found.' }

    foreach ($adapter in $adapters) {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses $DcIpAddress
        Write-Log "DNS server of '$($adapter.Name)' set to $DcIpAddress."
    }
    Clear-DnsClientCache
}

function Test-DomainReachable {
    try {
        $records = Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$DomainName" -Type SRV -DnsOnly -ErrorAction Stop |
                   Where-Object { $_.Type -eq 'SRV' }
    }
    catch {
        throw "Domain '$DomainName' was not found in DNS at $DcIpAddress. Check the DC IP and that the DC is running."
    }
    Write-Log "Found domain controller(s): $(($records.NameTarget | Sort-Object -Unique) -join ', ')"

    if (-not (Test-NetConnection -ComputerName $DcIpAddress -Port 389 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
        throw "Cannot reach LDAP (TCP 389) on $DcIpAddress. Check the firewall between client and DC."
    }

    # Kerberos fails when the clocks differ by more than 5 minutes.
    $output = & w32tm.exe /stripchart /computer:$DcIpAddress /samples:1 /dataonly 2>$null
    $offsetLine = $output | Where-Object { $_ -match ',\s*([+-]?\d+(\.\d+)?)s' } | Select-Object -Last 1
    if ($offsetLine -and $offsetLine -match ',\s*([+-]?\d+(\.\d+)?)s') {
        $offset = [math]::Abs([double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture))
        if ($offset -gt 240) {
            Write-Log "Clock differs $([math]::Round($offset)) seconds from the DC. Fix the time first, or the join can fail." 'WARN'
        }
        else {
            Write-Log "Clock offset to the DC: $([math]::Round($offset, 1)) seconds."
        }
    }
    else {
        Write-Log 'Could not measure the clock offset to the DC.' 'WARN'
    }
}

function Join-LabDomain {
    if (-not $Credential) {
        $Credential = Get-Credential -UserName "$NetBIOSName\labadmin" `
            -Message "Account that may join computers to $DomainName"
        if (-not $Credential) { throw 'No credential was given.' }
    }

    $parameters = @{
        DomainName  = $DomainName
        OUPath      = $OUPath
        Credential  = $Credential
        Force       = $true
        ErrorAction = 'Stop'
    }
    if ($ComputerName -and $ComputerName -ne $env:COMPUTERNAME) {
        $parameters.NewName = $ComputerName
        Write-Log "Computer is renamed from '$env:COMPUTERNAME' to '$ComputerName' during the join."
    }

    Write-Log "Joining '$DomainName' into '$OUPath'."
    Add-Computer @parameters
    Write-Log 'Domain join completed.'
}

function Add-DomainMemberToLocalGroup {
    param([string]$GroupSid, [string[]]$Members)

    $group = Get-LocalGroup -SID $GroupSid
    $ok = $true

    foreach ($member in $Members) {
        $name = if ($member -match '\\') { $member } else { "$NetBIOSName\$member" }
        try {
            Add-LocalGroupMember -SID $GroupSid -Member $name -ErrorAction Stop
            Write-Log "Added '$name' to local group '$($group.Name)'."
        }
        catch [Microsoft.PowerShell.Commands.MemberExistsException] {
            Write-Log "'$name' is already in local group '$($group.Name)'."
        }
        catch {
            Write-Log "Could not add '$name' to '$($group.Name)': $($_.Exception.Message)" 'WARN'
            $ok = $false
        }
    }
    return $ok
}

function Enable-LabRemoteDesktop {
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0
    # Keep Network Level Authentication on.
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -Value 1
    # "Remote Desktop" firewall rule group, by resource name so it works in any language.
    Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752'
    Write-Log 'Remote Desktop enabled (with Network Level Authentication).'
}

function Add-LabDefenderExclusions {
    # Lets lab tooling (offensive tools, test binaries, PurpleSharp for the
    # attack simulations) run from these folders without Defender
    # quarantining it. This weakens the client on
    # purpose; only for an isolated lab.
    if (-not (Get-Command -Name Add-MpPreference -ErrorAction SilentlyContinue)) {
        Write-Log 'Microsoft Defender cmdlets not found. Path exclusions skipped.' 'WARN'
        return $true
    }

    $ok = $true
    foreach ($path in $DefenderExclusions) {
        try {
            Add-MpPreference -ExclusionPath $path -ErrorAction Stop
            Write-Log "Added Defender path exclusion: $path"
        }
        catch {
            Write-Log "Could not add Defender exclusion '$path': $($_.Exception.Message)" 'WARN'
            $ok = $false
        }
    }
    return $ok
}

function Enable-LabFirewallRules {
    # WMI, File and Printer Sharing and Network Discovery, for remote
    # management, SMB and browsing the network. Groups are looked up by resource name so this works in any
    # Windows language. Each group has separate rules per profile; all of
    # them are enabled, so the rules apply on Domain, Private and Public.
    $groups = [ordered]@{
        'Windows Management Instrumentation (WMI)' = '@FirewallAPI.dll,-34251'
        'File and Printer Sharing'                 = '@FirewallAPI.dll,-28502'
        'Network Discovery'                        = '@FirewallAPI.dll,-32752'
    }

    $ok = $true
    foreach ($name in $groups.Keys) {
        try {
            $rules = @(Get-NetFirewallRule -Group $groups[$name] -ErrorAction SilentlyContinue)
            if ($rules.Count -eq 0) {
                $rules = @(Get-NetFirewallRule -DisplayGroup $name -ErrorAction Stop)
            }
            $rules | Enable-NetFirewallRule -ErrorAction Stop

            $profiles = @($rules | ForEach-Object { $_.Profile.ToString() -split ',\s*' } | Sort-Object -Unique)
            if ($profiles -notcontains 'Any') {
                $missing = @('Domain', 'Private', 'Public') | Where-Object { $profiles -notcontains $_ }
                if ($missing) {
                    Write-Log "Firewall group '$name' has no rules for profile(s): $($missing -join ', ')." 'WARN'
                }
            }
            Write-Log "Enabled $($rules.Count) firewall rule(s) in '$name'."
        }
        catch {
            Write-Log "Could not enable firewall group '$name': $($_.Exception.Message)" 'WARN'
            $ok = $false
        }
    }

    # Network Discovery also needs these services; without them the firewall
    # rules are open but the computer does not show up on the network.
    foreach ($svc in 'FDResPub', 'fdPHost', 'SSDPSRV', 'upnphost', 'Dnscache') {
        try {
            if (-not (Get-Service -Name $svc -ErrorAction SilentlyContinue)) { continue }
            if ($svc -ne 'Dnscache') {
                Set-Service -Name $svc -StartupType Automatic -ErrorAction Stop
            }
            Start-Service -Name $svc -ErrorAction Stop
        }
        catch {
            Write-Log "Could not start service '$svc' for Network Discovery: $($_.Exception.Message)" 'WARN'
            $ok = $false
        }
    }
    Write-Log 'Network Discovery services set to Automatic and started.'

    return $ok
}

function Disable-LabWindowsUpdate {
    # Keeps the lab at a fixed patch level. Sets the "Configure Automatic
    # Updates = Disabled" policy and disables the Windows Update service.
    # Reverse with: remove the WindowsUpdate\AU key and set wuauserv back
    # to Manual.
    $ok = $true

    try {
        $auKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
        if (-not (Test-Path $auKey)) { New-Item -Path $auKey -Force | Out-Null }
        New-ItemProperty -Path $auKey -Name 'NoAutoUpdate' -PropertyType DWord -Value 1 -Force | Out-Null
        Write-Log 'Automatic updates disabled by policy (NoAutoUpdate=1).'
    }
    catch {
        Write-Log "Could not set the Windows Update policy: $($_.Exception.Message)" 'WARN'
        $ok = $false
    }

    try {
        Stop-Service -Name 'wuauserv' -Force -ErrorAction SilentlyContinue
        Set-Service -Name 'wuauserv' -StartupType Disabled -ErrorAction Stop
        Write-Log 'Windows Update service (wuauserv) stopped and disabled.'
    }
    catch {
        Write-Log "Could not disable the Windows Update service: $($_.Exception.Message)" 'WARN'
        $ok = $false
    }

    return $ok
}

function Set-LabIdleSettings {
    # The session locks when the display turns off or the PC sleeps and
    # wakes again. Push the display timeout to -IdleMinutes and disable
    # sleep and hibernation (on AC and battery) in the active power plan,
    # which applies to every user on this computer.
    $ok = $true
    $settings = @(
        @('/change', 'monitor-timeout-ac', $IdleMinutes),
        @('/change', 'monitor-timeout-dc', $IdleMinutes),
        @('/change', 'standby-timeout-ac', 0),
        @('/change', 'standby-timeout-dc', 0),
        @('/change', 'hibernate-timeout-ac', 0),
        @('/change', 'hibernate-timeout-dc', 0)
    )
    foreach ($setting in $settings) {
        & powercfg.exe @setting | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Log "powercfg $($setting -join ' ') failed (exit $LASTEXITCODE)." 'WARN'
            $ok = $false
        }
    }

    # No machine inactivity lock (the "Interactive logon: Machine
    # inactivity limit" policy) shorter than -IdleMinutes.
    try {
        $sysKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        $current = (Get-ItemProperty -Path $sysKey -Name 'InactivityTimeoutSecs' -ErrorAction SilentlyContinue).InactivityTimeoutSecs
        if ($current -and $current -lt ($IdleMinutes * 60)) {
            Set-ItemProperty -Path $sysKey -Name 'InactivityTimeoutSecs' -Value ($IdleMinutes * 60) -Type DWord
            Write-Log "Machine inactivity limit raised from $current to $($IdleMinutes * 60) seconds."
        }
    }
    catch {
        Write-Log "Could not check the machine inactivity limit: $($_.Exception.Message)" 'WARN'
        $ok = $false
    }

    if ($ok) { Write-Log "Display turns off after $IdleMinutes minutes; sleep and hibernation disabled." }
    return $ok
}

function Invoke-UserSetup {
    $ok = Add-DomainMemberToLocalGroup -GroupSid $AdministratorsSid -Members $LocalAdmins

    if (-not $SkipRemoteDesktop) {
        Enable-LabRemoteDesktop
        $ok = (Add-DomainMemberToLocalGroup -GroupSid $RemoteDesktopUsersSid -Members $RemoteDesktopUsers) -and $ok
    }

    if (-not $SkipDefenderExclusions) {
        $ok = (Add-LabDefenderExclusions) -and $ok
    }

    if (-not $SkipFirewallRules) {
        $ok = (Enable-LabFirewallRules) -and $ok
    }

    if (-not $SkipDisableWindowsUpdate) {
        $ok = (Disable-LabWindowsUpdate) -and $ok
    }

    if (-not $SkipIdleSettings) {
        $ok = (Set-LabIdleSettings) -and $ok
    }
    return $ok
}

# --- Main ---------------------------------------------------------------------
try {
    Write-Log "Start. Domain '$DomainName', DC $DcIpAddress."
    Test-WindowsEdition

    $system = Get-CimInstance -ClassName Win32_ComputerSystem
    $alreadyJoined = $system.PartOfDomain -and ($system.Domain -eq $DomainName)

    if ($alreadyJoined) {
        Write-Log "Already a member of '$DomainName'. Only the user setup runs."
        if ($ComputerName -and $ComputerName -ne $env:COMPUTERNAME) {
            Write-Log "Name is '$env:COMPUTERNAME', not '$ComputerName'. Rename it with Rename-Computer -DomainCredential." 'WARN'
        }
    }
    elseif ($system.PartOfDomain) {
        throw "This computer is a member of '$($system.Domain)'. Remove it from that domain first."
    }
    else {
        Set-DnsToDomainController
        Test-DomainReachable
        Join-LabDomain
    }

    $userSetupOk = Invoke-UserSetup
    if (-not $userSetupOk) {
        Write-Log 'Part of the user setup failed. Run this script again after the restart to finish it.' 'WARN'
    }

    if ($alreadyJoined) {
        Write-Log 'Done. No restart needed. Run "gpupdate /force" to refresh the logging GPO.'
        exit 0
    }

    Write-Log 'Done. A restart is needed to finish the join and apply the logging GPO.'
    Write-Host ''
    Write-Host 'After the restart, sign in as a domain user (e.g. LAB\jclaes) and check:'
    Write-Host '    gpresult /r /scope computer      (expect "BlueLab Workstation Logging")'
    Write-Host '    auditpol /get /category:*'

    if ($SkipRestart) {
        Write-Log 'Automatic restart was skipped. Restart the computer yourself.' 'WARN'
    }
    else {
        Write-Host ''
        Write-Host 'Restarting in 15 seconds. Press Ctrl+C to cancel.'
        Start-Sleep -Seconds 15
        Restart-Computer -Force
    }
    exit 0
}
catch {
    Write-Log $_.Exception.Message 'ERROR'
    exit 1
}
