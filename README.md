# BlueTeamTraining

Scripts to build a small, blue-team oriented Active Directory lab: a Windows
Server 2025 domain controller and two Windows 11 clients, a victim and an
attacker. The DC and the victim send their security logs to Splunk.

```mermaid
flowchart TB
    subgraph lab["🧪 Lab network"]
        atk["🕵️ WS02 · attacker<br/>10.10.10.22<br/>not monitored"]
        vic["💻 WS01 · victim<br/>10.10.10.21<br/>Security · Sysmon<br/>PowerShell"]
        dc["🏢 DC01 · DC + DNS<br/>10.10.10.10<br/>Security · Sysmon<br/>DNS queries"]
        splunk["📊 Splunk<br/>10.10.10.201<br/>web :8000"]
    end

    atk -. "attacks" .-> vic
    vic -- "domain member" --- dc
    dc == "forwarder :9997" ==> splunk
    vic == "forwarder :9997" ==> splunk
    atk -. "attacks" .-> dc

    classDef attacker fill:#fdecea,stroke:#c0392b,color:#000
    classDef monitored fill:#e8f5e9,stroke:#2e7d32,color:#000
    classDef siem fill:#e3f2fd,stroke:#1f6feb,color:#000
    class atk attacker
    class vic,dc monitored
    class splunk siem
```

> **Isolated lab only.** The scripts use known passwords (some deliberately
> weak) and `users.csv` stores them in plain text.

## What you get

- Domain `lab.local` with 30 users, groups, service accounts (some with SPNs)
  and a `labadmin` domain admin
- Audit policy, command-line logging (4688) and PowerShell logging on the DC
  and, through a GPO, on the workstations
- DNS query logging on the DC
- Account lockout after 5 bad passwords, plus a few weak passwords for
  password-spraying exercises
- Splunk Universal Forwarder and Sysmon on the DC and the victim; the attacker
  is domain-joined but not monitored

## Requirements

- Windows Server 2025 VM (English) for the DC
- Two Windows 11 Pro, Enterprise or Education VMs for the clients
- A Splunk instance with receiving enabled on port 9997
  (*Settings > Forwarding and receiving*). See [SPLUNK-SETUP.md](SPLUNK-SETUP.md)
  to install one as a Proxmox container.
- Internet access for the DC and the victim, to download the Splunk forwarder
  and Sysmon; the DC also needs outgoing NTP (UDP 123) to `pool.ntp.org`
- An IP address for each client on the lab network: either set a fixed
  address yourself, or use a DHCP server on that network (the scripts don't
  provide one). With DHCP, keep the DC and Splunk addresses outside its range.

## Network plan

All machines share one lab network. The setup scripts use this example plan
as their defaults; **you can choose your own addresses**, just pass them
consistently to every setup script.

| Machine | Example IP | Set by |
| --- | --- | --- |
| Gateway | `10.10.10.1` | your router / Proxmox network |
| DC01 (domain controller, DNS) | `10.10.10.10` | `Setup-DC01.ps1` |
| WS01 (victim) | `10.10.10.21` | you, in Windows network settings (or DHCP) |
| WS02 (attacker) | `10.10.10.22` | you, in Windows network settings (or DHCP) |
| Splunk | `10.10.10.201` | the Splunk container ([SPLUNK-SETUP.md](SPLUNK-SETUP.md)) |

The clients need their own address before you run their setup script.
`Setup-WS01.ps1` and `Setup-WS02.ps1` don't change it; they only point the
client's DNS to the DC.

## Setup

Each machine has one setup script. On each machine, get the files with the
**Download ZIP** button (or from GitHub) and extract the ZIP, for example to
your Downloads folder. Open an elevated PowerShell in the extracted folder and
run:

```powershell
cd $HOME\Downloads\BlueTeamTraining-main     # wherever you extracted it
Get-ChildItem *.ps1 | Unblock-File
Set-ExecutionPolicy Bypass -Scope Process
```

Logs end up in `C:\Lab` on each machine.

The defaults follow the [network plan](#network-plan). With other addresses,
add parameters such as `-IPAddress`, `-DcIpAddress` or `-SplunkServer`
(see `Get-Help .\Setup-DC01.ps1 -Full`).

All machines get the time zone *Romance Standard Time* (Brussels), so the
timelines of the DC and the victim line up in Splunk. Pass the same
`-TimeZone` to every setup script for another zone. The DC takes its time
from `pool.ntp.org` (change it with `-NtpServer`); the clients take theirs
from the DC.

All setup scripts can be run again safely: they skip what is already done
and repair what is missing.

### 1. Domain controller (DC01)

```powershell
.\Setup-DC01.ps1
```

Sets the static IP, renames the server to DC01, creates the domain, users and
logging, then adds the workstation logging GPO, Sysmon and the Splunk
forwarder. The server restarts up to twice and continues by itself. It is done
when `C:\Lab\Setup-DC01.log` ends with *DC01 setup finished*.

Sysmon: if this Windows build has the built-in Sysmon feature, that one is
used; otherwise Sysinternals Sysmon is downloaded.

### 2. Victim (WS01)

Give the client its own IP address first (see [Network plan](#network-plan)),
and wait until the DC is finished. Then:

```powershell
.\Setup-WS01.ps1
```

Sign in with `LAB\labadmin` when prompted. The script joins the domain as
WS01, installs Sysmon and the Splunk forwarder, and restarts once.

### 3. Attacker (WS02)

Give the client its own IP address first, then:

```powershell
.\Setup-WS02.ps1
```

Sign in with `LAB\labadmin` when prompted. The script joins the domain as WS02
and restarts. No forwarder and no Sysmon, so its activity only shows up in the
logs of the DC and the victim. Put your tools in `C:\Lab`; it is excluded from
Defender.

### 4. Splunk

Install these add-ons on the Splunk instance:
*Splunk Add-on for Microsoft Windows*, *Splunk Add-on for Sysmon* and
*Splunk Add-on for Microsoft DNS*. Then check that data arrives:

```text
index=main | stats count by host, source
```

## Accounts

| Account | Password |
| --- | --- |
| `LAB\labadmin` (Domain Admin) | `BlueTeam-Lab-2026!` |
| `LAB\tjacobs` (local admin on the clients) | see `users.csv` |
| Lab users | see `users.csv` |
| DSRM | `DSRM-Lab-2026!` |

## Scripts

| Script | Runs on | Purpose |
| --- | --- | --- |
| `Setup-DC01.ps1` | DC | **Start here:** runs the DC scripts below in order |
| `Setup-WS01.ps1` | Victim | **Start here:** join, Sysmon, forwarder |
| `Setup-WS02.ps1` | Attacker | **Start here:** join only |
| `Deploy-server.ps1` | DC | Domain, users, logging, Sysmon, lockout policy |
| `New-WorkstationLoggingGpo.ps1` | DC | Logging GPO for `Lab\Workstations` |
| `Join-LabClient.ps1` | Both clients | Domain join, local admin, Remote Desktop |
| `Install-SplunkForwarder.ps1` | DC, victim | Install and configure the Splunk forwarder |
| `Install-SysmonClient.ps1` | Victim, DC | Install Sysmon (on the DC only when the built-in Sysmon is missing) |
| `update-sysmonconfig.ps1` | DC | Apply a newer Sysmon configuration |
| `Test-LabHealth.ps1` | Any | Check a machine for common problems (read-only) |

All scripts can be run again safely and have full help:
`Get-Help .\<script>.ps1 -Full`.

For remote access from home to Proxmox and Splunk, see
[TAILSCALE-SETUP.md](TAILSCALE-SETUP.md).

Something not working? See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) and run
`.\Test-LabHealth.ps1` on the machine with the problem.

**Tip:** snapshot the three VMs and the Splunk container once setup is done, so
you can reset after each exercise.
