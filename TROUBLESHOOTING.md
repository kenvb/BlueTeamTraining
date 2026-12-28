# Troubleshooting

Something missing in Splunk, or a setup that didn't finish? Start with the
check script, then look up the symptom below.

## Run the check script

On the machine with the problem (DC01, WS01 or WS02), in an elevated
PowerShell in the extracted folder:

```powershell
.\Test-LabHealth.ps1
```

It checks time, DNS, the domain, the Defender exclusions, the setup log and,
on the DC and the victim, the Splunk forwarder, Sysmon and the audit policy.
Each line says `OK`, `WARN` or `FAIL`, with a hint for each problem. It only
reads; nothing is changed.

Most problems are fixed by running the setup script for that machine again:
the scripts skip what is already done and repair what is missing.

## Checklist

### No data at all from a machine

1. **Is the machine connecting?** In Splunk:

   ```text
   index=_internal source=*metrics.log group=tcpin_connections
   | stats latest(_time) as last_seen by hostname, sourceIp
   | convert ctime(last_seen)
   ```

   If the machine is missing, the forwarder doesn't reach Splunk.
2. **Is the destination right?** On the machine, in
   `C:\Program Files\SplunkUniversalForwarder\bin`:

   ```powershell
   .\splunk.exe btool outputs list tcpout --debug
   .\splunk.exe list forward-server
   ```

   A wrong IP: run the setup script again with `-SplunkServer <IP>`.
3. **Is receiving on?** In Splunk, *Settings > Forwarding and receiving >
   Configure receiving* must list port `9997`.

### Data arrives, but recent events are missing

- **The forwarder is catching up.** After an outage (Splunk down, a wrong IP)
  the forwarder resumes where it stopped and sends the oldest events first, at
  most 256 KB/s. A DC's Security log can take a while. Check how far behind it
  is:

  ```text
  index=* host=DC01 source="WinEventLog:Security" earliest=-7d
  | eval lag_min = round((_indextime - _time) / 60)
  | stats count max(lag_min) as max_lag_min
  ```

- **Wrong time range.** Try *All time*. If the events only show there, they
  arrived late (above) or a clock is wrong (below).

### Events show at the wrong time

- All machines use *Romance Standard Time*. Check each with `Get-TimeZone`,
  and the Splunk container with `timedatectl`.
- **The DC clock.** `w32tm /query /status` must show a `pool.ntp.org` source,
  not `Local CMOS Clock` or `Free-running System Clock`. If it doesn't, the
  DC can't reach NTP: allow outgoing UDP 123, or run
  `.\Setup-DC01.ps1 -NtpServer <reachable server>`.
- **Your own time zone in Splunk.** *Your name > Preferences > Time zone*
  changes only how times are shown.

### One log is missing, others arrive

- **The forwarder account.** It must run as `LocalSystem` to read the Security
  log (on a DC no other account can):

  ```powershell
  Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'" | Select-Object StartName
  ```

- **The log is not collected.** Sysmon is only collected if it was installed
  before the forwarder was configured: run the setup script again.

### Fields like `Account_Name` are empty

The *Splunk Add-on for Microsoft Windows* is not installed on the Splunk
server. Without it, `EventCode` works but the event fields don't exist. Also
install the add-ons for Sysmon and DNS (see [Lab setup](README.md#4-splunk)).

### A detection search finds nothing

- **The attack made other events.** A password spray over Kerberos gives
  4771 (code `0x18`), over SMB/NTLM 4776 and 4625, and against non-existing
  accounts 4768 (code `0x6`). Look at all of them:

  ```text
  index=* source="WinEventLog:Security" EventCode IN (4625,4768,4771,4776)
  | stats count by host, EventCode
  ```

- **Kerberos events are only on the DC.** 4768, 4769 and 4771 never come from
  WS01.
- **A threshold.** Run the search without its `where` line to see the real
  numbers.
- **The attacker is not monitored.** WS02 sends nothing; its activity only
  shows in the logs of the DC and WS01.

### Sysmon

- `sysmon64` without arguments says *service dispatcher failed*: that is
  normal. Use `sysmon64 -c` to show the loaded configuration (`sysmon -c` for
  the built-in Sysmon).
- **No Sysmon events.** Sysmon may run without the lab configuration. On the
  DC run `.\update-sysmonconfig.ps1`, on WS01 run `.\Setup-WS01.ps1` again.

### A client doesn't join the domain

- **DNS.** The client must use the DC for DNS (`10.10.10.10` in the example
  plan). `Resolve-DnsName lab.local` must return the DC.
- **The clock.** Kerberos fails when the client and the DC differ by more
  than 5 minutes. Compare with `Get-Date` on both.
- **The account.** Sign in with `LAB\labadmin`.
- **After restoring a snapshot** the trust can break ("the trust relationship
  failed"). Fix it on the client:
  `Test-ComputerSecureChannel -Repair -Credential LAB\labadmin`.

### The DC setup seems stuck

- Read `C:\Lab\Setup-DC01.log` and `C:\Lab\Bootstrap-BlueTeamAD.log`. The
  setup is done when `Setup-DC01.log` ends with *DC01 setup finished*.
- The server restarts up to twice and continues by itself through the task
  *Resume-BlueTeamAD-Bootstrap*. Sign in after each restart; it can take a
  few minutes.
- After fixing a cause, run `.\Setup-DC01.ps1` again.

### PurpleSharp is blocked by Defender

Run it from `C:\Lab`, which is excluded from Defender (as are `C:\Users` and
`C:\Windows\Temp`). `Test-LabHealth.ps1` checks that the exclusions are
present.
