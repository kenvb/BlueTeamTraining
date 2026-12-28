#requires -Version 5.1
#requires -RunAsAdministrator

<#
.SYNOPSIS
    Creates a small Windows Server 2025 Active Directory blue-team lab.

.DESCRIPTION
    Stage 1a (only when the server name must change):
      - Copies the script to C:\Lab\Bootstrap-BlueTeamAD.ps1, which the
        resume task runs after each reboot.
      - Optionally configures a static IPv4 address.
      - Renames the server.
      - Creates a scheduled task to resume after reboot, then reboots.

    Stage 1b (server already has the requested name):
      - Installs AD DS, DNS, and Group Policy Management.
      - Creates a new AD forest.
      - Creates a scheduled task to resume after reboot, then reboots.

    Stage 2:
      - Enables DNS query logging to C:\Lab\DNSLogs\dns.log.
      - Creates the lab OU and group structure.
      - Imports human identities from CSV.
      - Creates service accounts and a lab administrator.
      - Sets an account lockout policy (5 attempts, 15 minutes).
      - Configures useful Windows audit policies.
      - Enables command-line logging in Security Event ID 4688.
      - Enables PowerShell logging and transcription.
      - Configures Microsoft Defender settings and path exclusions
        (C:\Users, C:\Windows\Temp, C:\Lab).
      - Enables Network Discovery, WMI and File and Printer Sharing
        firewall rules on all profiles.
      - Enables the built-in Windows Server 2025 Sysmon feature, or
        reuses a Sysmon that is already installed (built-in or
        Sysinternals).
      - Applies an optional Sysmon XML configuration.

.ASSUMPTIONS
    - Windows Server 2025.
    - English-language Windows installation.
    - Desktop Experience or Server Core with PowerShell.
    - The script runs from an elevated PowerShell console.
    - The VM is connected to an isolated lab network.
    - users.csv remains available at the configured path after reboot.

.NOTES
    This script is intended for an isolated, disposable training lab.
    Setup-DC01.ps1 normally runs it for you.

    The bootstrap state file temporarily contains the DSRM password.
    Access is restricted to SYSTEM and local Administrators.

.EXAMPLE
    Set-ExecutionPolicy Bypass -Scope Process -Force

    .\Deploy-server.ps1 `
        -DomainName "lab.local" `
        -NetBIOSName "LAB" `
        -ServerName "DC01" `
        -ConfigureNetwork `
        -IPAddress "192.168.100.10" `
        -PrefixLength 24 `
        -DefaultGateway "192.168.100.1" `
        -UpstreamDnsServer "8.8.8.8", "8.8.4.4" `
        -UserCsvPath "C:\Lab\users.csv" `
        -SysmonConfigPath "C:\Lab\sysmonconfig.xml"
#>

[CmdletBinding()]
param(
    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')]
    [string]$DomainName = "lab.local",

    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$NetBIOSName = "LAB",

    [Parameter()]
    [ValidatePattern('^[A-Za-z0-9-]{1,15}$')]
    [string]$ServerName = "DC01",

    [Parameter()]
    [switch]$ConfigureNetwork,

    [Parameter()]
    [ValidateScript({
        $parsedAddress = $null

        if (-not [System.Net.IPAddress]::TryParse(
            $_,
            [ref]$parsedAddress
        )) {
            throw "Invalid IPv4 or IPv6 address: $_"
        }

        $true
    })]
    [string]$IPAddress = "192.168.100.10",

    [Parameter()]
    [ValidateRange(1, 32)]
    [int]$PrefixLength = 24,

    [Parameter()]
    [AllowEmptyString()]
    [string]$DefaultGateway = "192.168.100.1",

    # DNS forwarders the DC uses for internet names (Google Public DNS).
    [Parameter()]
    [AllowEmptyCollection()]
    [AllowEmptyString()]
    [string[]]$UpstreamDnsServer = @("8.8.8.8", "8.8.4.4"),

    [Parameter()]
    [AllowEmptyString()]
    [string]$InterfaceAlias = "",

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$UserCsvPath = "C:\Lab\users.csv",

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$LabPassword = "BlueTeam-Lab-2026!",

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$DirectoryServicesRestorePassword = "DSRM-Lab-2026!",

    [Parameter()]
    [AllowEmptyString()]
    [string]$SysmonConfigPath = "C:\Lab\sysmonconfig.xml",

    [Parameter()]
    [switch]$SkipAutomaticReboot,

    # Script to run (with -PostSetup) once stage 2 has completed, also when
    # stage 2 runs from the resume task after a restart. Setup-DC01.ps1
    # uses this to install the forwarder and the workstation GPO.
    [Parameter()]
    [AllowEmptyString()]
    [string]$PostSetupScript = "",

    [Parameter(DontShow)]
    [switch]$Resume
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Paths and constants
# ---------------------------------------------------------------------------

$LabRoot = "C:\Lab"
$LogPath = Join-Path $LabRoot "Bootstrap-BlueTeamAD.log"
$TranscriptPath = Join-Path $LabRoot "Bootstrap-Transcript.txt"
$StatePath = Join-Path $LabRoot "Bootstrap-State.json"
$ScriptCopyPath = Join-Path $LabRoot "Bootstrap-BlueTeamAD.ps1"
$ResumeTaskName = "Resume-BlueTeamAD-Bootstrap"

# Account lockout: lock after 5 bad passwords within 15 minutes, for 15
# minutes. Low enough to show brute force (4740), high enough that a slow
# password spray stays under it.
$LockoutThreshold = 5
$LockoutMinutes = 15
$DefaultDomainPolicyGuid = "{31B2F340-016D-11D2-945F-00C04FB984F9}"

# Same Defender exclusions as Join-LabClient.ps1, so lab tools (such as
# PurpleSharp, which simulates the attacks for the assignments) can run
# from these folders without Defender flagging them. Weakens the DC on
# purpose; isolated lab only. Keep them.
$DefenderExclusionPaths = @("C:\Users", "C:\Windows\Temp", "C:\Lab")

# ---------------------------------------------------------------------------
# General helper functions
# ---------------------------------------------------------------------------

function Write-LabLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Message,

        [Parameter()]
        [ValidateSet("INFO", "WARN", "ERROR")]
        [string]$Level = "INFO"
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $entry = "[{0}] [{1}] {2}" -f $timestamp, $Level, $Message

    Write-Host $entry
    Add-Content -LiteralPath $LogPath -Value $entry -Encoding UTF8
}

function Test-IsDomainController {
    [CmdletBinding()]
    param()

    try {
        $computerSystem = Get-CimInstance `
            -ClassName Win32_ComputerSystem `
            -ErrorAction Stop

        return $computerSystem.DomainRole -in @(4, 5)
    }
    catch {
        Write-LabLog `
            -Message "Could not determine the server domain role: $($_.Exception.Message)" `
            -Level "WARN"

        return $false
    }
}

function Wait-ForActiveDirectory {
    [CmdletBinding()]
    param(
        [Parameter()]
        [ValidateRange(30, 3600)]
        [int]$TimeoutSeconds = 600
    )

    Write-LabLog "Waiting for Active Directory Domain Services."

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)

    do {
        try {
            Import-Module ActiveDirectory -ErrorAction Stop

            $domain = Get-ADDomain `
                -Identity $DomainName `
                -ErrorAction Stop

            Write-LabLog (
                "Active Directory is available for domain {0}." -f
                $domain.DNSRoot
            )

            return
        }
        catch {
            Start-Sleep -Seconds 10
        }
    }
    while ((Get-Date) -lt $deadline)

    throw (
        "Active Directory did not become available within {0} seconds." -f
        $TimeoutSeconds
    )
}

function Get-DomainDistinguishedName {
    [CmdletBinding()]
    param()

    return (
        Get-ADDomain `
            -Identity $DomainName `
            -ErrorAction Stop
    ).DistinguishedName
}

# Get-ADUser/Get-ADGroup -Identity throw a terminating error for a missing
# object, even with -ErrorAction SilentlyContinue. -Filter returns $null
# instead, which is what the "ensure" style functions need.

function Find-ADUserBySam {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SamAccountName,

        [Parameter()]
        [string[]]$Properties = @()
    )

    $escapedName = $SamAccountName.Replace("'", "''")

    $parameters = @{
        Filter      = "SamAccountName -eq '$escapedName'"
        ErrorAction = "Stop"
    }

    if ($Properties.Count -gt 0) {
        $parameters.Properties = $Properties
    }

    return Get-ADUser @parameters | Select-Object -First 1
}

function Find-ADGroupBySam {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SamAccountName
    )

    $escapedName = $SamAccountName.Replace("'", "''")

    return Get-ADGroup `
        -Filter "SamAccountName -eq '$escapedName'" `
        -ErrorAction Stop |
        Select-Object -First 1
}

# ---------------------------------------------------------------------------
# State and resume task
# ---------------------------------------------------------------------------

function Save-BootstrapState {
    [CmdletBinding()]
    param()

    $state = [ordered]@{
        DomainName                       = $DomainName
        NetBIOSName                      = $NetBIOSName
        ServerName                       = $ServerName
        ConfigureNetwork                 = [bool]$ConfigureNetwork
        IPAddress                        = $IPAddress
        PrefixLength                     = $PrefixLength
        DefaultGateway                   = $DefaultGateway
        UpstreamDnsServer                = $UpstreamDnsServer
        InterfaceAlias                   = $InterfaceAlias
        UserCsvPath                      = $UserCsvPath
        LabPassword                      = $LabPassword
        DirectoryServicesRestorePassword = $DirectoryServicesRestorePassword
        SysmonConfigPath                 = $SysmonConfigPath
        PostSetupScript                  = $PostSetupScript
    }

    $state |
        ConvertTo-Json -Depth 4 |
        Set-Content `
            -LiteralPath $StatePath `
            -Encoding UTF8

    & icacls.exe $StatePath /inheritance:r | Out-Null

    & icacls.exe `
        $StatePath `
        /grant:r `
        "SYSTEM:(F)" `
        "Administrators:(F)" | Out-Null

    Write-LabLog "Saved bootstrap state to $StatePath."
}

function Restore-BootstrapState {
    [CmdletBinding()]
    param()

    if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) {
        throw "Resume state file was not found: $StatePath"
    }

    $state = Get-Content `
        -LiteralPath $StatePath `
        -Raw |
        ConvertFrom-Json

    $script:DomainName = [string]$state.DomainName
    $script:NetBIOSName = [string]$state.NetBIOSName
    $script:ServerName = [string]$state.ServerName

    $script:ConfigureNetwork = [bool]$state.ConfigureNetwork
    $script:IPAddress = [string]$state.IPAddress
    $script:PrefixLength = [int]$state.PrefixLength
    $script:DefaultGateway = [string]$state.DefaultGateway
    $script:UpstreamDnsServer = [string[]]@($state.UpstreamDnsServer)
    $script:InterfaceAlias = [string]$state.InterfaceAlias

    $script:UserCsvPath = [string]$state.UserCsvPath
    $script:LabPassword = [string]$state.LabPassword

    $script:DirectoryServicesRestorePassword =
        [string]$state.DirectoryServicesRestorePassword

    $script:SysmonConfigPath = [string]$state.SysmonConfigPath

    # Older state files do not have this property.
    if ($state.PSObject.Properties["PostSetupScript"]) {
        $script:PostSetupScript = [string]$state.PostSetupScript
    }

    Write-LabLog "Restored bootstrap state from $StatePath."
}

function Register-ResumeTask {
    [CmdletBinding()]
    param()

    $taskArguments = @(
        "-NoProfile"
        "-NonInteractive"
        "-ExecutionPolicy Bypass"
        "-File `"$ScriptCopyPath`""
        "-Resume"
    ) -join " "

    $action = New-ScheduledTaskAction `
        -Execute "PowerShell.exe" `
        -Argument $taskArguments

    $trigger = New-ScheduledTaskTrigger -AtStartup

    $principal = New-ScheduledTaskPrincipal `
        -UserId "SYSTEM" `
        -LogonType ServiceAccount `
        -RunLevel Highest

    $settings = New-ScheduledTaskSettingsSet `
        -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Hours 2) `
        -RestartCount 5 `
        -RestartInterval (New-TimeSpan -Minutes 2)

    Register-ScheduledTask `
        -TaskName $ResumeTaskName `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Force | Out-Null

    Write-LabLog "Registered startup task $ResumeTaskName."
}

function Remove-ResumeTask {
    [CmdletBinding()]
    param()

    $task = Get-ScheduledTask `
        -TaskName $ResumeTaskName `
        -ErrorAction SilentlyContinue

    if ($null -ne $task) {
        Unregister-ScheduledTask `
            -TaskName $ResumeTaskName `
            -Confirm:$false

        Write-LabLog "Removed startup task $ResumeTaskName."
    }
}

# ---------------------------------------------------------------------------
# Network configuration
# ---------------------------------------------------------------------------

function Get-PreferredNetworkAdapter {
    [CmdletBinding()]
    param()

    if (-not [string]::IsNullOrWhiteSpace($InterfaceAlias)) {
        return Get-NetAdapter `
            -Name $InterfaceAlias `
            -ErrorAction Stop
    }

    $adapters = @(
        Get-NetAdapter |
            Where-Object {
                $_.Status -eq "Up" -and
                $_.HardwareInterface -eq $true
            } |
            Sort-Object -Property ifIndex
    )

    if ($adapters.Count -eq 0) {
        throw "No active physical network adapter was found."
    }

    if ($adapters.Count -gt 1) {
        Write-LabLog `
            -Message (
                ("Multiple active network adapters were found. " +
                "Selecting '{0}'.") -f $adapters[0].Name
            ) `
            -Level "WARN"
    }

    return $adapters[0]
}

function Set-LabNetworkConfiguration {
    [CmdletBinding()]
    param()

    if (-not $ConfigureNetwork.IsPresent) {
        Write-LabLog "Static network configuration was not requested."
        return
    }

    $adapter = Get-PreferredNetworkAdapter
    $alias = $adapter.Name

    Write-LabLog "Configuring network adapter '$alias'."

    Set-NetIPInterface `
        -InterfaceAlias $alias `
        -AddressFamily IPv4 `
        -Dhcp Disabled `
        -ErrorAction Stop

    # Clear old addresses and default routes from BOTH policy stores.
    # Get-NetIPAddress/Get-NetRoute only show the ActiveStore by default;
    # a leftover PersistentStore entry (manual static IP set earlier, or a
    # previous run) makes New-NetIPAddress fail with "Instance
    # DefaultGateway already exists" or "The object already exists".
    foreach ($store in @("ActiveStore", "PersistentStore")) {
        Get-NetIPAddress `
            -InterfaceAlias $alias `
            -AddressFamily IPv4 `
            -PolicyStore $store `
            -ErrorAction SilentlyContinue |
            Remove-NetIPAddress `
                -Confirm:$false `
                -ErrorAction SilentlyContinue

        Get-NetRoute `
            -InterfaceAlias $alias `
            -AddressFamily IPv4 `
            -PolicyStore $store `
            -ErrorAction SilentlyContinue |
            Where-Object {
                $_.DestinationPrefix -eq "0.0.0.0/0"
            } |
            Remove-NetRoute `
                -Confirm:$false `
                -ErrorAction SilentlyContinue
    }

    $ipParameters = @{
        InterfaceAlias = $alias
        IPAddress       = $IPAddress
        PrefixLength    = $PrefixLength
        ErrorAction     = "Stop"
    }

    if (-not [string]::IsNullOrWhiteSpace($DefaultGateway)) {
        $ipParameters.DefaultGateway = $DefaultGateway
    }

    New-NetIPAddress @ipParameters | Out-Null

    Set-DnsClientServerAddress `
        -InterfaceAlias $alias `
        -ServerAddresses $IPAddress `
        -ErrorAction Stop

    Write-LabLog (
        "Configured {0}/{1} on '{2}'." -f
        $IPAddress,
        $PrefixLength,
        $alias
    )
}

function Set-DnsForwarder {
    [CmdletBinding()]
    param()

    $servers = @(
        $UpstreamDnsServer |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { $_.Trim() }
    )

    if ($servers.Count -eq 0) {
        Write-LabLog "No upstream DNS forwarder was requested."
        return
    }

    foreach ($server in $servers) {
        $parsedAddress = $null

        if (-not [System.Net.IPAddress]::TryParse(
            $server,
            [ref]$parsedAddress
        )) {
            throw "Invalid upstream DNS server address: $server"
        }
    }

    $existingAddresses = @(
        foreach ($forwarder in @(Get-DnsServerForwarder -ErrorAction SilentlyContinue)) {
            foreach ($address in $forwarder.IPAddress) {
                $address.IPAddressToString
            }
        }
    )

    # Replace the whole forwarder list, so old entries (an earlier
    # forwarder, or the DHCP DNS server that promotion copies in) go away.
    if (($existingAddresses -join ",") -eq ($servers -join ",")) {
        Write-LabLog "DNS forwarders already set to $($servers -join ', ')."
        return
    }

    Set-DnsServerForwarder `
        -IPAddress $servers `
        -ErrorAction Stop

    Write-LabLog (
        "DNS forwarders set to {0} (were: {1})." -f
        ($servers -join ", "),
        $(if ($existingAddresses.Count -gt 0) { $existingAddresses -join ", " } else { "none" })
    )
}

function Enable-DnsQueryLogging {
    [CmdletBinding()]
    param()

    # Windows DNS Server does not log client queries by default. DNS debug
    # logging writes every query and answer, with the client IP, to a text
    # file that the Splunk forwarder reads (Install-SplunkForwarder.ps1).
    # Without rollover, the file restarts from the beginning at its maximum
    # size (default 500 MB); the forwarder detects that and keeps reading.

    $dnsLogDirectory = Join-Path $LabRoot "DNSLogs"
    $dnsLogPath = Join-Path $dnsLogDirectory "dns.log"

    try {
        New-Item `
            -Path $dnsLogDirectory `
            -ItemType Directory `
            -Force | Out-Null

        # Queries and answers, in and out, over UDP and TCP. One option from
        # each group is required, otherwise nothing is logged.
        Set-DnsServerDiagnostics `
            -Queries $true `
            -Answers $true `
            -Notifications $false `
            -Update $false `
            -QuestionTransactions $true `
            -UnmatchedResponse $false `
            -SendPackets $true `
            -ReceivePackets $true `
            -UdpPackets $true `
            -TcpPackets $true `
            -FullPackets $false `
            -EnableLoggingToFile $true `
            -LogFilePath $dnsLogPath `
            -ErrorAction Stop

        Write-LabLog "DNS query logging enabled: $dnsLogPath"
    }
    catch {
        Write-LabLog `
            -Message (
                "DNS query logging could not be enabled: {0}" -f
                $_.Exception.Message
            ) `
            -Level "WARN"
    }
}

# ---------------------------------------------------------------------------
# AD helper functions
# ---------------------------------------------------------------------------

function Ensure-OrganizationalUnit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    $ou = Get-ADOrganizationalUnit `
        -LDAPFilter "(ou=$Name)" `
        -SearchBase $Path `
        -SearchScope OneLevel `
        -ErrorAction SilentlyContinue

    if ($null -eq $ou) {
        $ou = New-ADOrganizationalUnit `
            -Name $Name `
            -Path $Path `
            -ProtectedFromAccidentalDeletion $false `
            -PassThru `
            -ErrorAction Stop

        Write-LabLog "Created OU '$($ou.DistinguishedName)'."
    }

    return $ou
}

function Ensure-ADGroup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        [Parameter()]
        [ValidateSet("DomainLocal", "Global", "Universal")]
        [string]$Scope = "Global",

        [Parameter()]
        [AllowEmptyString()]
        [string]$Description = ""
    )

    $group = Find-ADGroupBySam -SamAccountName $Name

    if ($null -eq $group) {
        $group = New-ADGroup `
            -Name $Name `
            -SamAccountName $Name `
            -GroupScope $Scope `
            -GroupCategory Security `
            -Path $Path `
            -Description $Description `
            -PassThru `
            -ErrorAction Stop

        Write-LabLog "Created group '$Name'."
    }

    return $group
}

function Ensure-ADUser {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SamAccountName,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DisplayName,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        [Parameter(Mandatory)]
        [securestring]$Password,

        [Parameter()]
        [AllowEmptyString()]
        [string]$GivenName = "",

        [Parameter()]
        [AllowEmptyString()]
        [string]$Surname = "",

        [Parameter()]
        [AllowEmptyString()]
        [string]$Description = "",

        [Parameter()]
        [switch]$PasswordNeverExpires
    )

    $user = Find-ADUserBySam -SamAccountName $SamAccountName

    if ($null -eq $user) {
        $parameters = @{
            Name                  = $DisplayName
            SamAccountName        = $SamAccountName
            UserPrincipalName     = "$SamAccountName@$DomainName"
            DisplayName           = $DisplayName
            Path                  = $Path
            AccountPassword       = $Password
            Enabled               = $true
            ChangePasswordAtLogon = $false
            ErrorAction           = "Stop"
        }

        if (-not [string]::IsNullOrWhiteSpace($GivenName)) {
            $parameters.GivenName = $GivenName
        }

        if (-not [string]::IsNullOrWhiteSpace($Surname)) {
            $parameters.Surname = $Surname
        }

        if (-not [string]::IsNullOrWhiteSpace($Description)) {
            $parameters.Description = $Description
        }

        if ($PasswordNeverExpires.IsPresent) {
            $parameters.PasswordNeverExpires = $true
        }

        New-ADUser @parameters

        $user = Get-ADUser `
            -Identity $SamAccountName `
            -ErrorAction Stop

        Write-LabLog "Created user '$SamAccountName'."
    }

    return $user
}

function Add-UserToGroupIfRequired {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [Microsoft.ActiveDirectory.Management.ADUser]$User,

        [Parameter(Mandatory)]
        [Microsoft.ActiveDirectory.Management.ADGroup]$Group
    )

    $isMember = Get-ADGroupMember `
        -Identity $Group `
        -ErrorAction Stop |
        Where-Object {
            $_.DistinguishedName -eq $User.DistinguishedName
        }

    if ($null -eq $isMember) {
        Add-ADGroupMember `
            -Identity $Group `
            -Members $User `
            -ErrorAction Stop

        Write-LabLog (
            "Added '{0}' to '{1}'." -f
            $User.SamAccountName,
            $Group.SamAccountName
        )
    }
}

# ---------------------------------------------------------------------------
# CSV user import
# ---------------------------------------------------------------------------

function Import-LabUsers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$CsvPath,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$UsersOuDn,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$EmployeesGroupName
    )

    if (-not (Test-Path -LiteralPath $CsvPath -PathType Leaf)) {
        throw "User CSV was not found: $CsvPath"
    }

    Write-LabLog "Loading users from $CsvPath."

    $requiredColumns = @(
        "GivenName"
        "Surname"
        "DisplayName"
        "SamAccountName"
        "UserPrincipalName"
        "Department"
        "Title"
        "Manager"
        "Description"
        "Password"
    )

    $users = @(
        Import-Csv `
            -LiteralPath $CsvPath `
            -Encoding UTF8
    )

    if ($users.Count -eq 0) {
        throw "User CSV contains no users."
    }

    $actualColumns = @(
        $users[0].PSObject.Properties.Name
    )

    $missingColumns = @(
        $requiredColumns |
            Where-Object {
                $_ -notin $actualColumns
            }
    )

    if ($missingColumns.Count -gt 0) {
        throw (
            "CSV is missing required columns: {0}" -f
            ($missingColumns -join ", ")
        )
    }

    # Validate all rows before modifying AD.

    $validationErrors =
        [System.Collections.Generic.List[string]]::new()

    for ($index = 0; $index -lt $users.Count; $index++) {
        $entry = $users[$index]
        $rowNumber = $index + 2

        if ([string]::IsNullOrWhiteSpace($entry.SamAccountName)) {
            $validationErrors.Add(
                "Row $rowNumber has no SamAccountName."
            )
        }
        elseif (
            $entry.SamAccountName.Trim() -notmatch
            '^[A-Za-z0-9._-]{1,20}$'
        ) {
            $validationErrors.Add(
                "Row $rowNumber has an invalid SamAccountName: " +
                "'$($entry.SamAccountName)'."
            )
        }

        if ([string]::IsNullOrWhiteSpace($entry.GivenName)) {
            $validationErrors.Add(
                "Row $rowNumber has no GivenName."
            )
        }

        if ([string]::IsNullOrWhiteSpace($entry.Surname)) {
            $validationErrors.Add(
                "Row $rowNumber has no Surname."
            )
        }

        if ([string]::IsNullOrWhiteSpace($entry.DisplayName)) {
            $validationErrors.Add(
                "Row $rowNumber has no DisplayName."
            )
        }

        if ([string]::IsNullOrWhiteSpace($entry.UserPrincipalName)) {
            $validationErrors.Add(
                "Row $rowNumber has no UserPrincipalName."
            )
        }
        elseif (
            $entry.UserPrincipalName.Trim() -notmatch
            '^[^@\s]+@[^@\s]+\.[^@\s]+$'
        ) {
            $validationErrors.Add(
                "Row $rowNumber has an invalid UserPrincipalName: " +
                "'$($entry.UserPrincipalName)'."
            )
        }

        if ([string]::IsNullOrWhiteSpace($entry.Password)) {
            $validationErrors.Add(
                "Row $rowNumber has no Password."
            )
        }
    }

    $duplicateSamAccountNames = @(
        $users |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace(
                    $_.SamAccountName
                )
            } |
            Group-Object {
                $_.SamAccountName.Trim().ToLowerInvariant()
            } |
            Where-Object {
                $_.Count -gt 1
            }
    )

    foreach ($duplicate in $duplicateSamAccountNames) {
        $validationErrors.Add(
            "Duplicate SamAccountName in CSV: '$($duplicate.Name)'."
        )
    }

    $duplicateUserPrincipalNames = @(
        $users |
            Where-Object {
                -not [string]::IsNullOrWhiteSpace(
                    $_.UserPrincipalName
                )
            } |
            Group-Object {
                $_.UserPrincipalName.Trim().ToLowerInvariant()
            } |
            Where-Object {
                $_.Count -gt 1
            }
    )

    foreach ($duplicate in $duplicateUserPrincipalNames) {
        $validationErrors.Add(
            "Duplicate UserPrincipalName in CSV: " +
            "'$($duplicate.Name)'."
        )
    }

    if ($validationErrors.Count -gt 0) {
        $messageLines = @(
            "CSV validation failed:"
            $validationErrors |
                ForEach-Object {
                    " - $_"
                }
        )

        throw ($messageLines -join [Environment]::NewLine)
    }

    $employeesGroup = Get-ADGroup `
        -Identity $EmployeesGroupName `
        -ErrorAction Stop

    # Pass 1: create or synchronize all users.

    foreach ($entry in $users) {
        $samAccountName = $entry.SamAccountName.Trim()
        $userPrincipalName = $entry.UserPrincipalName.Trim()
        $displayName = $entry.DisplayName.Trim()
        $givenName = $entry.GivenName.Trim()
        $surname = $entry.Surname.Trim()

        $existingUser = Find-ADUserBySam `
            -SamAccountName $samAccountName `
            -Properties @(
                "Department"
                "Description"
                "DisplayName"
                "GivenName"
                "Surname"
                "Title"
                "UserPrincipalName"
            )

        if ($null -eq $existingUser) {
            $password = ConvertTo-SecureString `
                -String $entry.Password `
                -AsPlainText `
                -Force

            $newUserParameters = @{
                Name                  = $displayName
                GivenName             = $givenName
                Surname               = $surname
                DisplayName           = $displayName
                SamAccountName        = $samAccountName
                UserPrincipalName     = $userPrincipalName
                Path                  = $UsersOuDn
                AccountPassword       = $password
                Enabled               = $true
                ChangePasswordAtLogon = $false
                ErrorAction           = "Stop"
            }

            if (-not [string]::IsNullOrWhiteSpace(
                $entry.Department
            )) {
                $newUserParameters.Department =
                    $entry.Department.Trim()
            }

            if (-not [string]::IsNullOrWhiteSpace(
                $entry.Title
            )) {
                $newUserParameters.Title =
                    $entry.Title.Trim()
            }

            if (-not [string]::IsNullOrWhiteSpace(
                $entry.Description
            )) {
                $newUserParameters.Description =
                    $entry.Description.Trim()
            }

            New-ADUser @newUserParameters

            Write-LabLog (
                "Created user '{0}' ({1})." -f
                $samAccountName,
                $displayName
            )
        }
        else {
            $setUserParameters = @{
                Identity          = $existingUser
                GivenName         = $givenName
                Surname           = $surname
                DisplayName       = $displayName
                UserPrincipalName = $userPrincipalName
                ErrorAction       = "Stop"
            }

            Set-ADUser @setUserParameters

            $replaceAttributes = @{}
            $clearAttributes =
                [System.Collections.Generic.List[string]]::new()

            if ([string]::IsNullOrWhiteSpace(
                $entry.Department
            )) {
                if (-not [string]::IsNullOrWhiteSpace(
                    $existingUser.Department
                )) {
                    $clearAttributes.Add("department")
                }
            }
            else {
                $replaceAttributes["department"] =
                    $entry.Department.Trim()
            }

            if ([string]::IsNullOrWhiteSpace(
                $entry.Title
            )) {
                if (-not [string]::IsNullOrWhiteSpace(
                    $existingUser.Title
                )) {
                    $clearAttributes.Add("title")
                }
            }
            else {
                $replaceAttributes["title"] =
                    $entry.Title.Trim()
            }

            if ([string]::IsNullOrWhiteSpace(
                $entry.Description
            )) {
                if (-not [string]::IsNullOrWhiteSpace(
                    $existingUser.Description
                )) {
                    $clearAttributes.Add("description")
                }
            }
            else {
                $replaceAttributes["description"] =
                    $entry.Description.Trim()
            }

            if ($replaceAttributes.Count -gt 0) {
                Set-ADUser `
                    -Identity $existingUser `
                    -Replace $replaceAttributes `
                    -ErrorAction Stop
            }

            if ($clearAttributes.Count -gt 0) {
                Set-ADUser `
                    -Identity $existingUser `
                    -Clear $clearAttributes.ToArray() `
                    -ErrorAction Stop
            }

            Write-LabLog "Updated existing user '$samAccountName'."
        }

        $currentUser = Get-ADUser `
            -Identity $samAccountName `
            -ErrorAction Stop

        Add-UserToGroupIfRequired `
            -User $currentUser `
            -Group $employeesGroup
    }

    # Pass 2: assign manager relationships.

    foreach ($entry in $users) {
        $samAccountName = $entry.SamAccountName.Trim()

        $currentUser = Get-ADUser `
            -Identity $samAccountName `
            -Properties Manager `
            -ErrorAction Stop

        if ([string]::IsNullOrWhiteSpace($entry.Manager)) {
            if (-not [string]::IsNullOrWhiteSpace(
                $currentUser.Manager
            )) {
                Set-ADUser `
                    -Identity $currentUser `
                    -Clear "manager" `
                    -ErrorAction Stop

                Write-LabLog "Cleared manager for '$samAccountName'."
            }

            continue
        }

        $managerSamAccountName = $entry.Manager.Trim()

        $manager = Find-ADUserBySam `
            -SamAccountName $managerSamAccountName

        if ($null -eq $manager) {
            Write-LabLog `
                -Message (
                    ("Manager '{0}' for '{1}' was not found. " +
                    "The Manager attribute was not changed.") -f
                    $managerSamAccountName,
                    $samAccountName
                ) `
                -Level "WARN"

            continue
        }

        if ($manager.SamAccountName -eq $samAccountName) {
            Write-LabLog `
                -Message (
                    ("User '{0}' cannot be their own manager. " +
                    "The Manager attribute was not changed.") -f
                    $samAccountName
                ) `
                -Level "WARN"

            continue
        }

        if ($currentUser.Manager -ne $manager.DistinguishedName) {
            Set-ADUser `
                -Identity $currentUser `
                -Manager $manager.DistinguishedName `
                -ErrorAction Stop

            Write-LabLog (
                "Assigned manager '{0}' to '{1}'." -f
                $managerSamAccountName,
                $samAccountName
            )
        }
    }

    Write-LabLog (
        "Imported or synchronized {0} human identities." -f
        $users.Count
    )
}

# ---------------------------------------------------------------------------
# Directory structure and lab accounts
# ---------------------------------------------------------------------------

function New-LabDirectoryStructure {
    [CmdletBinding()]
    param()

    $domainDn = Get-DomainDistinguishedName

    $labOu = Ensure-OrganizationalUnit `
        -Name "Lab" `
        -Path $domainDn

    $usersOu = Ensure-OrganizationalUnit `
        -Name "Users" `
        -Path $labOu.DistinguishedName

    $groupsOu = Ensure-OrganizationalUnit `
        -Name "Groups" `
        -Path $labOu.DistinguishedName

    $serviceAccountsOu = Ensure-OrganizationalUnit `
        -Name "Service Accounts" `
        -Path $labOu.DistinguishedName

    $workstationsOu = Ensure-OrganizationalUnit `
        -Name "Workstations" `
        -Path $labOu.DistinguishedName

    $serversOu = Ensure-OrganizationalUnit `
        -Name "Servers" `
        -Path $labOu.DistinguishedName

    $adminOu = Ensure-OrganizationalUnit `
        -Name "Administrative Accounts" `
        -Path $labOu.DistinguishedName

    $employeesGroup = Ensure-ADGroup `
        -Name "GG-Employees" `
        -Path $groupsOu.DistinguishedName `
        -Description "Lab employee accounts"

    $helpdeskGroup = Ensure-ADGroup `
        -Name "GG-Helpdesk" `
        -Path $groupsOu.DistinguishedName `
        -Description "Lab helpdesk accounts"

    $socGroup = Ensure-ADGroup `
        -Name "GG-SOC-Analysts" `
        -Path $groupsOu.DistinguishedName `
        -Description "Lab SOC analyst accounts"

    $serverAdminsGroup = Ensure-ADGroup `
        -Name "GG-Server-Admins" `
        -Path $groupsOu.DistinguishedName `
        -Description "Lab server administrator accounts"

    Import-LabUsers `
        -CsvPath $UserCsvPath `
        -UsersOuDn $usersOu.DistinguishedName `
        -EmployeesGroupName $employeesGroup.SamAccountName

    $labSecurePassword = ConvertTo-SecureString `
        -String $LabPassword `
        -AsPlainText `
        -Force

    $serviceAccounts = @(
        @{
            SamAccountName = "svc_sql"
            DisplayName    = "SQL Service"
            Description    = "SQL service account"
            SPN            = "MSSQLSvc/sql01.${DomainName}:1433"
        }
        @{
            SamAccountName = "svc_backup"
            DisplayName    = "Backup Service"
            Description    = "Backup service account"
            SPN            = $null
        }
        @{
            SamAccountName = "svc_web"
            DisplayName    = "Web Service"
            Description    = "Web application service account"
            SPN            = "HTTP/web01.${DomainName}"
        }
        # RC4-only (msDS-SupportedEncryptionTypes = 4): service tickets
        # for this SPN are RC4 encrypted (etype 23 in event 4769).
        @{
            SamAccountName = "svc_legacy"
            DisplayName    = "Legacy Application Service"
            Description    = "Legacy application service account"
            SPN            = "HTTP/legacy01.${DomainName}"
            EncTypes       = 4
        }
    )

    foreach ($account in $serviceAccounts) {
        $serviceUser = Ensure-ADUser `
            -SamAccountName $account.SamAccountName `
            -DisplayName $account.DisplayName `
            -Path $serviceAccountsOu.DistinguishedName `
            -Password $labSecurePassword `
            -Description $account.Description `
            -PasswordNeverExpires

        if (-not [string]::IsNullOrWhiteSpace($account.SPN)) {
            $serviceUser = Get-ADUser `
                -Identity $account.SamAccountName `
                -Properties ServicePrincipalName `
                -ErrorAction Stop

            if (
                $account.SPN -notin
                @($serviceUser.ServicePrincipalName)
            ) {
                Set-ADUser `
                    -Identity $serviceUser `
                    -ServicePrincipalNames @{
                        Add = $account.SPN
                    } `
                    -ErrorAction Stop

                Write-LabLog (
                    "Assigned SPN '{0}' to '{1}'." -f
                    $account.SPN,
                    $account.SamAccountName
                )
            }
        }

        if ($account.ContainsKey("EncTypes")) {
            $serviceUser = Get-ADUser `
                -Identity $account.SamAccountName `
                -Properties "msDS-SupportedEncryptionTypes" `
                -ErrorAction Stop

            if ($serviceUser."msDS-SupportedEncryptionTypes" -ne $account.EncTypes) {
                Set-ADUser `
                    -Identity $serviceUser `
                    -Replace @{
                        "msDS-SupportedEncryptionTypes" = [int]$account.EncTypes
                    } `
                    -ErrorAction Stop

                Write-LabLog (
                    "Set msDS-SupportedEncryptionTypes = {0} on '{1}'." -f
                    $account.EncTypes,
                    $account.SamAccountName
                )
            }
        }
    }

    # The display name must not share a 3+ character token with the
    # password (e.g. "Lab" in "BlueTeam-Lab-2026!"), otherwise the default
    # password complexity policy rejects the password.
    $labAdmin = Ensure-ADUser `
        -SamAccountName "labadmin" `
        -GivenName "Admin" `
        -Surname "Account" `
        -DisplayName "Admin Account" `
        -Path $adminOu.DistinguishedName `
        -Password $labSecurePassword `
        -Description "Lab administrative account" `
        -PasswordNeverExpires

    $domainAdmins = Get-ADGroup `
        -Identity "Domain Admins" `
        -ErrorAction Stop

    Add-UserToGroupIfRequired `
        -User $labAdmin `
        -Group $domainAdmins

    Add-UserToGroupIfRequired `
        -User $labAdmin `
        -Group $serverAdminsGroup

    Write-LabLog "Created or verified the lab directory structure."
    Write-LabLog "Workstations OU: $($workstationsOu.DistinguishedName)"
    Write-LabLog "Servers OU: $($serversOu.DistinguishedName)"
    Write-LabLog "Helpdesk group: $($helpdeskGroup.SamAccountName)"
    Write-LabLog "SOC group: $($socGroup.SamAccountName)"
}

# ---------------------------------------------------------------------------
# Account lockout policy
# ---------------------------------------------------------------------------

function Set-LabAccountLockoutPolicy {
    [CmdletBinding()]
    param()

    # The domain lockout settings come from the Default Domain Policy GPO.
    # Changing only the domain object (Set-ADDefaultDomainPasswordPolicy)
    # is undone when the DC reapplies that GPO, so the GPO is updated too.

    Write-LabLog (
        "Configuring account lockout: {0} attempts, {1} minutes." -f
        $LockoutThreshold,
        $LockoutMinutes
    )

    $domain = Get-ADDomain -Identity $DomainName -ErrorAction Stop

    $wantedValues = [ordered]@{
        LockoutBadCount   = $LockoutThreshold
        ResetLockoutCount = $LockoutMinutes
        LockoutDuration   = $LockoutMinutes
    }

    $policyRoot = Join-Path `
        "C:\Windows\SYSVOL\domain\Policies" `
        $DefaultDomainPolicyGuid

    $templatePath = Join-Path `
        $policyRoot `
        "MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"

    $gptIniPath = Join-Path $policyRoot "GPT.INI"

    if (-not (Test-Path -LiteralPath $templatePath -PathType Leaf)) {
        throw "Default Domain Policy template not found: $templatePath"
    }

    # GptTmpl.inf is UTF-16 LE ("Unicode" in Windows PowerShell).
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($line in (Get-Content -LiteralPath $templatePath -Encoding Unicode)) {
        $lines.Add($line)
    }

    $sectionStart = -1
    for ($index = 0; $index -lt $lines.Count; $index++) {
        if ($lines[$index].Trim() -eq "[System Access]") {
            $sectionStart = $index
            break
        }
    }

    if ($sectionStart -lt 0) {
        throw "The Default Domain Policy has no [System Access] section."
    }

    $sectionEnd = $lines.Count
    for ($index = $sectionStart + 1; $index -lt $lines.Count; $index++) {
        if ($lines[$index].TrimStart().StartsWith("[")) {
            $sectionEnd = $index
            break
        }
    }

    $changed = $false

    foreach ($key in $wantedValues.Keys) {
        $newLine = "{0} = {1}" -f $key, $wantedValues[$key]
        $found = $false

        for ($index = $sectionStart + 1; $index -lt $sectionEnd; $index++) {
            if ($lines[$index] -match "^\s*$key\s*=") {
                $found = $true

                if ($lines[$index].Trim() -ne $newLine) {
                    $lines[$index] = $newLine
                    $changed = $true
                }

                break
            }
        }

        if (-not $found) {
            $lines.Insert($sectionEnd, $newLine)
            $sectionEnd++
            $changed = $true
        }
    }

    if ($changed) {
        Set-Content `
            -LiteralPath $templatePath `
            -Value $lines `
            -Encoding Unicode

        # Raise the machine part of the GPO version, so the DC applies the
        # changed template.
        $gpoDn = "CN=$DefaultDomainPolicyGuid,CN=Policies,CN=System,$($domain.DistinguishedName)"

        $gpoObject = Get-ADObject `
            -Identity $gpoDn `
            -Properties versionNumber `
            -ErrorAction Stop

        $version = [int]$gpoObject.versionNumber
        $userVersion = $version -shr 16
        $machineVersion = (($version -band 0xFFFF) + 1) -band 0xFFFF
        $newVersion = ($userVersion -shl 16) -bor $machineVersion

        Set-ADObject `
            -Identity $gpoDn `
            -Replace @{ versionNumber = $newVersion } `
            -ErrorAction Stop

        $gptIni = Get-Content -LiteralPath $gptIniPath -Raw

        if ($gptIni -match '(?m)^Version=\d+') {
            $gptIni = $gptIni -replace '(?m)^Version=\d+', "Version=$newVersion"
        }
        else {
            $gptIni = $gptIni.TrimEnd() + "`r`nVersion=$newVersion`r`n"
        }

        Set-Content `
            -LiteralPath $gptIniPath `
            -Value $gptIni `
            -Encoding ASCII `
            -NoNewline

        Write-LabLog "Updated the Default Domain Policy (version $newVersion)."
    }
    else {
        Write-LabLog "The Default Domain Policy already has these lockout settings."
    }

    # Apply directly as well, so the setting is active without waiting for
    # a Group Policy refresh.
    $lockoutTime = New-TimeSpan -Minutes $LockoutMinutes

    Set-ADDefaultDomainPasswordPolicy `
        -Identity $domain.DNSRoot `
        -LockoutThreshold $LockoutThreshold `
        -LockoutDuration $lockoutTime `
        -LockoutObservationWindow $lockoutTime `
        -ErrorAction Stop

    Write-LabLog "Account lockout policy configured."
}

# ---------------------------------------------------------------------------
# Audit policy
# ---------------------------------------------------------------------------

function Set-AuditSubcategory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [Parameter()]
        [bool]$Success = $true,

        [Parameter()]
        [bool]$Failure = $true
    )

    $successValue = if ($Success) {
        "enable"
    }
    else {
        "disable"
    }

    $failureValue = if ($Failure) {
        "enable"
    }
    else {
        "disable"
    }

    & auditpol.exe `
        /set `
        "/subcategory:$Name" `
        "/success:$successValue" `
        "/failure:$failureValue" | Out-Null

    if ($LASTEXITCODE -ne 0) {
        Write-LabLog `
            -Message "Could not configure audit subcategory '$Name'." `
            -Level "WARN"
    }
}

function Enable-AdvancedAuditPolicy {
    [CmdletBinding()]
    param()

    Write-LabLog "Configuring advanced audit policy."

    $auditSubcategories = @(
        @{
            Name    = "Credential Validation"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Kerberos Authentication Service"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Kerberos Service Ticket Operations"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Other Account Logon Events"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "User Account Management"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Computer Account Management"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Security Group Management"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Logon"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Logoff"
            Success = $true
            Failure = $false
        }
        @{
            Name    = "Special Logon"
            Success = $true
            Failure = $false
        }
        @{
            Name    = "Account Lockout"
            Success = $false
            Failure = $true
        }
        @{
            Name    = "Process Creation"
            Success = $true
            Failure = $false
        }
        # Process Termination (4689) is left off: high volume, low value.
        @{
            Name    = "Security System Extension"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "System Integrity"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Audit Policy Change"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Authentication Policy Change"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Authorization Policy Change"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Directory Service Access"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Directory Service Changes"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Sensitive Privilege Use"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "Other Object Access Events"
            Success = $true
            Failure = $true
        }
        @{
            Name    = "File Share"
            Success = $true
            Failure = $true
        }
        # Detailed File Share (5145) is left off: on a DC it logs every
        # SYSVOL/NETLOGON file read during each Group Policy refresh.
        # "File Share" (5140) above still logs which shares are accessed.
    )

    foreach ($subcategory in $auditSubcategories) {
        Set-AuditSubcategory `
            -Name $subcategory.Name `
            -Success $subcategory.Success `
            -Failure $subcategory.Failure
    }

    $processAuditPath =
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"

    New-Item `
        -Path $processAuditPath `
        -Force | Out-Null

    New-ItemProperty `
        -Path $processAuditPath `
        -Name "ProcessCreationIncludeCmdLine_Enabled" `
        -PropertyType DWord `
        -Value 1 `
        -Force | Out-Null

    $lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"

    New-ItemProperty `
        -Path $lsaPath `
        -Name "SCENoApplyLegacyAuditPolicy" `
        -PropertyType DWord `
        -Value 1 `
        -Force | Out-Null

    Write-LabLog "Advanced audit policy configured."
}

# ---------------------------------------------------------------------------
# PowerShell logging
# ---------------------------------------------------------------------------

function Enable-PowerShellLogging {
    [CmdletBinding()]
    param()

    Write-LabLog "Enabling PowerShell logging."

    $powerShellPolicyRoot =
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"

    $moduleLoggingPath =
        Join-Path $powerShellPolicyRoot "ModuleLogging"

    $moduleNamesPath =
        Join-Path $moduleLoggingPath "ModuleNames"

    $scriptBlockPath =
        Join-Path $powerShellPolicyRoot "ScriptBlockLogging"

    $transcriptionPath =
        Join-Path $powerShellPolicyRoot "Transcription"

    $transcriptOutputPath =
        Join-Path $LabRoot "PowerShellTranscripts"

    New-Item -Path $moduleLoggingPath -Force | Out-Null
    New-Item -Path $moduleNamesPath -Force | Out-Null
    New-Item -Path $scriptBlockPath -Force | Out-Null
    New-Item -Path $transcriptionPath -Force | Out-Null

    New-Item `
        -Path $transcriptOutputPath `
        -ItemType Directory `
        -Force | Out-Null

    New-ItemProperty `
        -Path $moduleLoggingPath `
        -Name "EnableModuleLogging" `
        -PropertyType DWord `
        -Value 1 `
        -Force | Out-Null

    New-ItemProperty `
        -Path $moduleNamesPath `
        -Name "*" `
        -PropertyType String `
        -Value "*" `
        -Force | Out-Null

    New-ItemProperty `
        -Path $scriptBlockPath `
        -Name "EnableScriptBlockLogging" `
        -PropertyType DWord `
        -Value 1 `
        -Force | Out-Null

    # Invocation logging (4105/4106) only adds start/stop events for every
    # script block and is very noisy. Script block logging (4104) above
    # already records the code that runs.
    New-ItemProperty `
        -Path $scriptBlockPath `
        -Name "EnableScriptBlockInvocationLogging" `
        -PropertyType DWord `
        -Value 0 `
        -Force | Out-Null

    New-ItemProperty `
        -Path $transcriptionPath `
        -Name "EnableTranscripting" `
        -PropertyType DWord `
        -Value 1 `
        -Force | Out-Null

    New-ItemProperty `
        -Path $transcriptionPath `
        -Name "EnableInvocationHeader" `
        -PropertyType DWord `
        -Value 1 `
        -Force | Out-Null

    New-ItemProperty `
        -Path $transcriptionPath `
        -Name "OutputDirectory" `
        -PropertyType String `
        -Value $transcriptOutputPath `
        -Force | Out-Null

    & wevtutil.exe sl `
        "Microsoft-Windows-PowerShell/Operational" `
        /ms:134217728

    & wevtutil.exe sl `
        "Windows PowerShell" `
        /ms:67108864

    & wevtutil.exe sl `
        "Security" `
        /ms:268435456

    Write-LabLog "PowerShell logging configured."
}

# ---------------------------------------------------------------------------
# Microsoft Defender
# ---------------------------------------------------------------------------

function Enable-DefenderLogging {
    [CmdletBinding()]
    param()

    Write-LabLog "Configuring Microsoft Defender."

    try {
        Set-MpPreference `
            -DisableRealtimeMonitoring $false `
            -ErrorAction Stop

        Set-MpPreference `
            -DisableScriptScanning $false `
            -ErrorAction Stop

        Set-MpPreference `
            -PUAProtection Enabled `
            -ErrorAction Stop

        & wevtutil.exe sl `
            "Microsoft-Windows-Windows Defender/Operational" `
            /ms:134217728

        Write-LabLog "Microsoft Defender configuration completed."
    }
    catch {
        Write-LabLog `
            -Message (
                "Microsoft Defender configuration failed: {0}" -f
                $_.Exception.Message
            ) `
            -Level "WARN"
    }
}

function Add-LabDefenderExclusions {
    [CmdletBinding()]
    param()

    if (-not (Get-Command -Name Add-MpPreference -ErrorAction SilentlyContinue)) {
        Write-LabLog `
            -Message "Microsoft Defender cmdlets not found. Path exclusions skipped." `
            -Level "WARN"
        return
    }

    foreach ($path in $DefenderExclusionPaths) {
        try {
            Add-MpPreference -ExclusionPath $path -ErrorAction Stop
            Write-LabLog "Added Defender path exclusion: $path"
        }
        catch {
            Write-LabLog `
                -Message (
                    "Could not add Defender exclusion '{0}': {1}" -f
                    $path,
                    $_.Exception.Message
                ) `
                -Level "WARN"
        }
    }
}

# ---------------------------------------------------------------------------
# Network Discovery, WMI and File and Printer Sharing
# ---------------------------------------------------------------------------

function Enable-LabFirewallRules {
    [CmdletBinding()]
    param()

    # Same rule groups as Join-LabClient.ps1, looked up by resource name so
    # this works in any Windows language. Each group has separate rules per
    # profile; all are enabled, so Domain, Private and Public are covered.
    $groups = [ordered]@{
        "Windows Management Instrumentation (WMI)" = "@FirewallAPI.dll,-34251"
        "File and Printer Sharing"                 = "@FirewallAPI.dll,-28502"
        "Network Discovery"                        = "@FirewallAPI.dll,-32752"
    }

    foreach ($name in $groups.Keys) {
        try {
            $rules = @(
                Get-NetFirewallRule `
                    -Group $groups[$name] `
                    -ErrorAction SilentlyContinue
            )

            if ($rules.Count -eq 0) {
                $rules = @(
                    Get-NetFirewallRule `
                        -DisplayGroup $name `
                        -ErrorAction Stop
                )
            }

            $rules | Enable-NetFirewallRule -ErrorAction Stop
            Write-LabLog "Enabled $($rules.Count) firewall rule(s) in '$name'."
        }
        catch {
            Write-LabLog `
                -Message (
                    "Could not enable firewall group '{0}': {1}" -f
                    $name,
                    $_.Exception.Message
                ) `
                -Level "WARN"
        }
    }

    # Network Discovery also needs these services; without them the rules
    # are open but the server does not show up on the network.
    foreach ($svc in @("FDResPub", "fdPHost", "SSDPSRV", "upnphost")) {
        if (-not (Get-Service -Name $svc -ErrorAction SilentlyContinue)) {
            continue
        }

        try {
            Set-Service -Name $svc -StartupType Automatic -ErrorAction Stop
            Start-Service -Name $svc -ErrorAction Stop
        }
        catch {
            Write-LabLog `
                -Message (
                    "Could not start service '{0}' for Network Discovery: {1}" -f
                    $svc,
                    $_.Exception.Message
                ) `
                -Level "WARN"
        }
    }

    Write-LabLog "Network Discovery services set to Automatic and started."
}

# ---------------------------------------------------------------------------
# Built-in Windows Server 2025 Sysmon
# ---------------------------------------------------------------------------

function Get-LabSysmonService {
    [CmdletBinding()]
    param()

    # Built-in Windows Sysmon runs as service "Sysmon", Sysinternals Sysmon
    # as "Sysmon64" (or "Sysmon" for its 32-bit build). Only one Sysmon can
    # be installed on a machine.
    return Get-CimInstance `
        -ClassName Win32_Service `
        -Filter "Name='Sysmon' OR Name='Sysmon64'" `
        -ErrorAction SilentlyContinue |
        Select-Object -First 1
}

function Invoke-SysmonConfigUpdate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SysmonExecutable
    )

    Write-LabLog (
        "Updating Sysmon configuration from '{0}' with {1}." -f
        $SysmonConfigPath,
        $SysmonExecutable
    )

    & $SysmonExecutable `
        -c `
        $SysmonConfigPath

    if ($LASTEXITCODE -ne 0) {
        throw (
            "Sysmon configuration update failed with exit code {0}." -f
            $LASTEXITCODE
        )
    }
}

function Install-BuiltInSysmon {
    [CmdletBinding()]
    param()

    $feature = $null

    try {
        $feature = Get-WindowsOptionalFeature `
            -Online `
            -FeatureName "Sysmon" `
            -ErrorAction Stop
    }
    catch {
        $feature = $null
    }

    if ($null -eq $feature) {
        throw (
            "The built-in Sysmon optional feature is not available " +
            "on this Windows build. Install the latest cumulative " +
            "update or use Sysinternals Sysmon instead."
        )
    }

    if ($feature.State -ne "Enabled") {
        Write-LabLog "Enabling the built-in Sysmon optional feature."

        $featureResult = Enable-WindowsOptionalFeature `
            -Online `
            -FeatureName "Sysmon" `
            -All `
            -NoRestart `
            -ErrorAction Stop

        Write-LabLog (
            "Built-in Sysmon feature state: {0}." -f
            $featureResult.State
        )

        if ($featureResult.RestartNeeded) {
            throw (
                "The built-in Sysmon feature was enabled but needs a " +
                "restart. Restart the server and run this script again " +
                "to install and configure Sysmon."
            )
        }
    }
    else {
        Write-LabLog "The built-in Sysmon feature is already enabled."
    }

    $sysmonExecutable = $null
    $sysmonCommand = Get-Command `
        -Name "sysmon.exe" `
        -CommandType Application `
        -ErrorAction SilentlyContinue |
        Select-Object -First 1

    if ($null -ne $sysmonCommand) {
        $sysmonExecutable = $sysmonCommand.Source
    }
    else {
        foreach ($candidatePath in @(
            "$env:SystemRoot\System32\sysmon.exe"
            "$env:SystemRoot\Sysmon.exe"
        )) {
            if (Test-Path -LiteralPath $candidatePath -PathType Leaf) {
                $sysmonExecutable = $candidatePath
                break
            }
        }
    }

    if ($null -eq $sysmonExecutable) {
        throw (
            "The built-in Sysmon feature is enabled, but " +
            "sysmon.exe could not be found."
        )
    }

    $configExists =
        -not [string]::IsNullOrWhiteSpace($SysmonConfigPath) -and
        (Test-Path -LiteralPath $SysmonConfigPath -PathType Leaf)

    if ($configExists) {
        Write-LabLog (
            "Installing built-in Sysmon with configuration '{0}'." -f
            $SysmonConfigPath
        )

        & $sysmonExecutable `
            -accepteula `
            -i `
            $SysmonConfigPath
    }
    else {
        Write-LabLog `
            -Message (
                "No Sysmon configuration file was found. " +
                "Installing Sysmon with its default configuration."
            ) `
            -Level "WARN"

        & $sysmonExecutable `
            -accepteula `
            -i
    }

    if ($LASTEXITCODE -ne 0) {
        throw (
            "Sysmon installation failed with exit code {0}." -f
            $LASTEXITCODE
        )
    }
}

function Enable-LabSysmon {
    [CmdletBinding()]
    param()

    Write-LabLog "Checking Sysmon."

    $configExists =
        -not [string]::IsNullOrWhiteSpace($SysmonConfigPath) -and
        (Test-Path -LiteralPath $SysmonConfigPath -PathType Leaf)

    $existingService = Get-LabSysmonService

    if ($null -ne $existingService) {
        # Reuse whichever Sysmon is installed: the built-in one, or
        # Sysinternals Sysmon that Install-SysmonClient.ps1 installed when
        # the built-in feature was not available. Configure it with the
        # service's own program; the built-in sysmon.exe cannot configure
        # a Sysinternals Sysmon service, and the other way round.
        # Compute the path first: inside a method call the commas of
        # -replace would be read as extra method arguments.
        $servicePath =
            ($existingService.PathName -replace '^"([^"]+)".*$', '$1') -replace '^(\S+\.exe).*$', '$1'
        $sysmonExecutable = [Environment]::ExpandEnvironmentVariables($servicePath)

        if (-not (Test-Path -LiteralPath $sysmonExecutable -PathType Leaf)) {
            throw (
                ("Sysmon service '{0}' exists, but its program '{1}' " +
                "was not found.") -f
                $existingService.Name,
                $sysmonExecutable
            )
        }

        Write-LabLog (
            "Sysmon is already installed (service '{0}', {1})." -f
            $existingService.Name,
            $sysmonExecutable
        )

        if ($configExists) {
            Invoke-SysmonConfigUpdate -SysmonExecutable $sysmonExecutable
        }
        else {
            Write-LabLog "No Sysmon configuration file was found. The configuration was not changed."
        }
    }
    else {
        Install-BuiltInSysmon
    }

    & wevtutil.exe sl `
        "Microsoft-Windows-Sysmon/Operational" `
        /ms:268435456

    if ($LASTEXITCODE -ne 0) {
        Write-LabLog `
            -Message (
                "Could not increase the Sysmon Operational log size."
            ) `
            -Level "WARN"
    }

    $serviceInfo = Get-LabSysmonService

    if ($null -eq $serviceInfo) {
        throw "Sysmon was installed, but no Sysmon service was found."
    }

    $service = Get-Service `
        -Name $serviceInfo.Name `
        -ErrorAction Stop

    if ($service.Status -ne "Running") {
        Start-Service `
            -Name $service.Name `
            -ErrorAction Stop

        $service = Get-Service `
            -Name $service.Name `
            -ErrorAction Stop
    }

    $log = Get-WinEvent `
        -ListLog "Microsoft-Windows-Sysmon/Operational" `
        -ErrorAction Stop

    Write-LabLog (
        "Sysmon service '{0}' is {1}." -f
        $service.Name,
        $service.Status
    )

    Write-LabLog (
        "Sysmon Operational maximum log size: {0:N0} MB." -f
        ($log.MaximumSizeInBytes / 1MB)
    )
}

# ---------------------------------------------------------------------------
# Stage 1
# ---------------------------------------------------------------------------

function Invoke-StageOne {
    [CmdletBinding()]
    param()

    Write-LabLog "Starting bootstrap stage 1."

    if (-not (Test-Path -LiteralPath $UserCsvPath -PathType Leaf)) {
        throw "User CSV was not found: $UserCsvPath"
    }

    if (
        -not [string]::IsNullOrWhiteSpace($SysmonConfigPath) -and
        -not (Test-Path `
            -LiteralPath $SysmonConfigPath `
            -PathType Leaf)
    ) {
        Write-LabLog `
            -Message (
                ("Sysmon configuration was not found at '{0}'. " +
                "Sysmon will use its default configuration.") -f
                $SysmonConfigPath
            ) `
            -Level "WARN"
    }

    if (
        -not [string]::IsNullOrWhiteSpace($PSCommandPath) -and
        $PSCommandPath -ne $ScriptCopyPath
    ) {
        Copy-Item `
            -LiteralPath $PSCommandPath `
            -Destination $ScriptCopyPath `
            -Force

        Write-LabLog "Copied bootstrap script to $ScriptCopyPath."
    }
    elseif (-not (Test-Path `
        -LiteralPath $ScriptCopyPath `
        -PathType Leaf
    )) {
        throw "Save this script as $ScriptCopyPath before running it."
    }

    Save-BootstrapState

    # On a resume run the network was already configured before the
    # rename reboot.
    if (-not $Resume.IsPresent) {
        Set-LabNetworkConfiguration
    }

    # A pending rename must be applied (reboot) before promotion,
    # otherwise the DC can be registered under its old name.
    if ($env:COMPUTERNAME -ne $ServerName) {
        Write-LabLog (
            "Renaming server from '{0}' to '{1}'." -f
            $env:COMPUTERNAME,
            $ServerName
        )

        Rename-Computer `
            -NewName $ServerName `
            -Force `
            -ErrorAction Stop

        Register-ResumeTask

        Invoke-LabRestart -Reason (
            "Rename completed. A restart is required before the " +
            "forest is created."
        )

        return
    }

    Invoke-ForestPromotion
}

function Invoke-LabRestart {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Reason
    )

    Write-LabLog $Reason

    if ($SkipAutomaticReboot.IsPresent) {
        Write-LabLog `
            -Message "Automatic restart was skipped." `
            -Level "WARN"

        Write-Host ""
        Write-Host "Restart the server manually. The bootstrap resumes"
        Write-Host "automatically after the restart:"
        Write-Host "    Restart-Computer"

        return
    }

    Restart-Computer -Force
}

function Invoke-ForestPromotion {
    [CmdletBinding()]
    param()

    Write-LabLog "Installing AD DS, DNS, and Group Policy Management."

    $featureResult = Install-WindowsFeature `
        -Name @(
            "AD-Domain-Services"
            "DNS"
            "GPMC"
        ) `
        -IncludeManagementTools `
        -ErrorAction Stop

    if (-not $featureResult.Success) {
        throw "One or more Windows Server roles failed to install."
    }

    Register-ResumeTask

    $safeModePassword = ConvertTo-SecureString `
        -String $DirectoryServicesRestorePassword `
        -AsPlainText `
        -Force

    Write-LabLog "Creating Active Directory forest '$DomainName'."

    Install-ADDSForest `
        -DomainName $DomainName `
        -DomainNetbiosName $NetBIOSName `
        -SafeModeAdministratorPassword $safeModePassword `
        -InstallDns `
        -CreateDnsDelegation:$false `
        -DatabasePath "C:\Windows\NTDS" `
        -LogPath "C:\Windows\NTDS" `
        -SysvolPath "C:\Windows\SYSVOL" `
        -NoRebootOnCompletion:$true `
        -Force `
        -ErrorAction Stop

    Invoke-LabRestart -Reason (
        "Forest creation completed. A restart is required."
    )
}

# ---------------------------------------------------------------------------
# Stage 2
# ---------------------------------------------------------------------------

function Invoke-PostSetupScript {
    [CmdletBinding()]
    param()

    if ([string]::IsNullOrWhiteSpace($PostSetupScript)) {
        return
    }

    if (-not (Test-Path -LiteralPath $PostSetupScript -PathType Leaf)) {
        Write-LabLog `
            -Message "Post-setup script not found: $PostSetupScript" `
            -Level "WARN"
        return
    }

    # Separate process, so the post-setup script's own error handling and
    # exit codes do not affect this script.
    Write-LabLog "Running post-setup script $PostSetupScript."

    & powershell.exe `
        -NoProfile `
        -ExecutionPolicy Bypass `
        -File $PostSetupScript `
        -PostSetup

    if ($LASTEXITCODE -ne 0) {
        Write-LabLog `
            -Message (
                "Post-setup script exited with code {0}. See its log in {1}." -f
                $LASTEXITCODE,
                $LabRoot
            ) `
            -Level "WARN"
    }
    else {
        Write-LabLog "Post-setup script completed."
    }
}

function Invoke-StageTwo {
    [CmdletBinding()]
    param()

    Write-LabLog "Starting bootstrap stage 2."

    Wait-ForActiveDirectory
    Set-DnsForwarder
    Enable-DnsQueryLogging
    New-LabDirectoryStructure
    Set-LabAccountLockoutPolicy
    Enable-AdvancedAuditPolicy
    Enable-PowerShellLogging
    Enable-DefenderLogging
    Add-LabDefenderExclusions
    Enable-LabFirewallRules

    # Sysmon is optional: a failure here must not leave the resume task
    # and the state file (with the DSRM password) behind.
    try {
        Enable-LabSysmon
    }
    catch {
        Write-LabLog `
            -Message (
                "Sysmon setup skipped: {0}" -f
                $_.Exception.Message
            ) `
            -Level "WARN"
    }

    & gpupdate.exe /force | Out-Null

    if ($LASTEXITCODE -ne 0) {
        Write-LabLog `
            -Message "gpupdate returned exit code $LASTEXITCODE." `
            -Level "WARN"
    }

    Remove-ResumeTask

    if (Test-Path -LiteralPath $StatePath -PathType Leaf) {
        Remove-Item `
            -LiteralPath $StatePath `
            -Force

        Write-LabLog "Removed bootstrap state file."
    }

    Write-LabLog "Blue-team AD bootstrap completed."

    Invoke-PostSetupScript

    Write-Host ""
    Write-Host "Bootstrap completed."
    Write-Host ""
    Write-Host "Domain:"
    Write-Host "    $DomainName"
    Write-Host ""
    Write-Host "Lab administrator:"
    Write-Host "    $NetBIOSName\labadmin"
    Write-Host ""
    Write-Host "User source:"
    Write-Host "    $UserCsvPath"
    Write-Host ""
    Write-Host "Bootstrap log:"
    Write-Host "    $LogPath"
    Write-Host ""
    Write-Host "PowerShell transcripts:"
    Write-Host "    C:\Lab\PowerShellTranscripts"
    Write-Host ""
    Write-Host "Recommended verification:"
    Write-Host "    dcdiag /v"
    Write-Host "    Get-ADDomain"
    Write-Host "    Get-ADUser -Filter *"
    Write-Host "    auditpol /get /category:*"
    Write-Host "    Get-Service Sysmon*"
    Write-Host ""
    Write-Host "Recommended Proxmox action:"
    Write-Host "    Shut down the VM and create a clean snapshot."
}

# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $LabRoot -PathType Container)) {
    New-Item `
        -Path $LabRoot `
        -ItemType Directory `
        -Force | Out-Null
}

Start-Transcript `
    -LiteralPath $TranscriptPath `
    -Append `
    -ErrorAction SilentlyContinue | Out-Null

try {
    if ($Resume.IsPresent) {
        Restore-BootstrapState
    }

    if (Test-IsDomainController) {
        Invoke-StageTwo
    }
    else {
        Invoke-StageOne
    }
}
catch {
    Write-LabLog `
        -Message $_.Exception.Message `
        -Level "ERROR"

    if (-not [string]::IsNullOrWhiteSpace(
        $_.ScriptStackTrace
    )) {
        Write-LabLog `
            -Message $_.ScriptStackTrace `
            -Level "ERROR"
    }

    throw
}
finally {
    Stop-Transcript `
        -ErrorAction SilentlyContinue | Out-Null
}