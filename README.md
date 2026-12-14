# BlueTeamTraining

Scripts to build a small, blue-team oriented Active Directory lab: a Windows
Server 2025 domain controller and two Windows 11 clients, a victim and an
attacker. The DC and the victim send their security logs to Splunk.

> **Isolated lab only.** The scripts use known passwords (some deliberately
> weak) and `users.csv` stores them in plain text.

## What you get

- Domain `lab.local` with 30 users, groups, service accounts (some with SPNs)
  and a `labadmin` domain admin
- Audit policy, command-line logging (4688) and PowerShell logging on the DC
  and, through a GPO, on the workstations
- Sysmon and DNS query logging on the DC
- Account lockout after 5 bad passwords, plus a few weak passwords for
  password-spraying exercises
- Splunk Universal Forwarder and Sysmon on the DC and the victim client; the
  attacker client is domain-joined but not monitored

## Requirements

- Windows Server 2025 VM (English) for the DC
- Two Windows 11 Pro, Enterprise or Education VMs for the clients
- A Splunk instance with receiving enabled on port 9997
  (*Settings > Forwarding and receiving*). See [SPLUNK-SETUP.md](SPLUNK-SETUP.md)
  to install one as a Proxmox container.

## Setup

Run all scripts from an elevated PowerShell. If the files were downloaded,
first run `Get-ChildItem *.ps1 | Unblock-File` and
`Set-ExecutionPolicy Bypass -Scope Process`.

### 1. Domain controller

Copy `Deploy-server.ps1`, `users.csv` and `sysmonconfig.xml` to `C:\Lab`, then:

```powershell
C:\Lab\Deploy-server.ps1 -ConfigureNetwork -IPAddress 192.168.100.10 -DefaultGateway 192.168.100.1
```

The server renames itself, becomes a DC and restarts twice. Setup continues
automatically after each restart. When `C:\Lab\Bootstrap-BlueTeamAD.log` ends
with *Blue-team AD bootstrap completed*, run:

```powershell
.\New-WorkstationLoggingGpo.ps1                              # logging GPO for workstations
.\Install-SplunkForwarder.ps1 -SplunkServer <splunk-ip>      # forward DC logs
```

### 2. Windows 11 clients

Join both clients with the same script. Sign in with `LAB\labadmin` when
prompted; each client restarts afterwards.

```powershell
.\Join-LabClient.ps1 -ComputerName WS01 -DcIpAddress 192.168.100.10   # victim
.\Join-LabClient.ps1 -ComputerName WS02 -DcIpAddress 192.168.100.10   # attacker
```

**Victim (WS01) only:** after the restart, put `sysmonconfig.xml` next to the
scripts and run:

```powershell
.\Install-SplunkForwarder.ps1 -SplunkServer <splunk-ip>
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

**Tip:** snapshot all three VMs once setup is done, so you can reset after each
exercise.
