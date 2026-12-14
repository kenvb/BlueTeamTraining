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
  and Sysmon
- An IP address for each client on the lab network: either set a fixed
  address yourself, or use a DHCP server on that network (the scripts don't
  provide one). With DHCP, keep the DC and Splunk addresses outside its range.

## Network plan

All machines share one lab network. The commands below use this example plan;
**you can choose your own addresses**, just use them consistently in every
command.

| Machine | Example IP | Set by |
| --- | --- | --- |
| Gateway | `10.10.10.1` | your router / Proxmox network |
| DC01 (domain controller, DNS) | `10.10.10.10` | `Deploy-server.ps1 -ConfigureNetwork` |
| WS01 (victim) | `10.10.10.21` | you, in Windows network settings (or DHCP) |
| WS02 (attacker) | `10.10.10.22` | you, in Windows network settings (or DHCP) |
| Splunk | `10.10.10.201` | the Splunk container ([SPLUNK-SETUP.md](SPLUNK-SETUP.md)) |

The clients need their own address before you join them. `Join-LabClient.ps1`
does not change it; it only points the client's DNS to the DC.

## Setup

Run all scripts from an elevated PowerShell. Get the files with the
**Download ZIP** button (or from GitHub) and extract them to `C:\Lab` on each
machine. Then run `Get-ChildItem C:\Lab\*.ps1 | Unblock-File` and
`Set-ExecutionPolicy Bypass -Scope Process`.

### 1. Domain controller

```powershell
C:\Lab\Deploy-server.ps1 -ConfigureNetwork -IPAddress 10.10.10.10 -PrefixLength 24 -DefaultGateway 10.10.10.1
```

Don't forget `-ConfigureNetwork`: without it the server keeps its current
(DHCP) address and becomes a DC on that address.

The server renames itself to DC01, becomes a DC and restarts (up to twice).
Setup continues automatically after each restart. When
`C:\Lab\Bootstrap-BlueTeamAD.log` ends with *Blue-team AD bootstrap completed*,
run:

```powershell
cd C:\Lab
.\New-WorkstationLoggingGpo.ps1                              # logging GPO for workstations
.\Install-SplunkForwarder.ps1 -SplunkServer 10.10.10.201     # forward DC logs
```

### 2. Windows 11 clients

Give each client its own IP address first (see [Network plan](#network-plan)).
Then join both with the same script. `-DcIpAddress` is the address of the
**DC**, so it is the same on both clients. Sign in with `LAB\labadmin` when
prompted; each client restarts afterwards.

```powershell
cd C:\Lab
.\Join-LabClient.ps1 -ComputerName WS01 -DcIpAddress 10.10.10.10   # on the victim
.\Join-LabClient.ps1 -ComputerName WS02 -DcIpAddress 10.10.10.10   # on the attacker
```

**Victim (WS01) only:** after the restart, run:

```powershell
cd C:\Lab
.\Install-SplunkForwarder.ps1 -SplunkServer 10.10.10.201
.\Install-SysmonClient.ps1
```

**Attacker (WS02):** nothing more. It gets no forwarder and no Sysmon, so its
activity only shows up in the logs of the DC and the victim. Put your tools in
`C:\Lab`; it is excluded from Defender.

### 3. Splunk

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
| `Deploy-server.ps1` | DC | Domain, users, logging, Sysmon, lockout policy |
| `New-WorkstationLoggingGpo.ps1` | DC | Logging GPO for `Lab\Workstations` |
| `Join-LabClient.ps1` | Both clients | Domain join, local admin, Remote Desktop |
| `Install-SplunkForwarder.ps1` | DC, victim | Install and configure the Splunk forwarder |
| `Install-SysmonClient.ps1` | Victim | Install Sysmon and forward its log |
| `update-sysmonconfig.ps1` | DC | Apply a newer Sysmon configuration |

All scripts can be run again safely and have full help:
`Get-Help .\<script>.ps1 -Full`.

For remote access from home to Proxmox and Splunk, see
[TAILSCALE-SETUP.md](TAILSCALE-SETUP.md).

**Tip:** snapshot the three VMs and the Splunk container once setup is done, so
you can reset after each exercise.
