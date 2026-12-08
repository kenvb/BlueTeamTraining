# Splunk setup (Proxmox LXC)

The lab's Splunk server runs as a Linux container (LXC) on Proxmox, installed
with a community script.

## What is community-scripts.org?

[community-scripts.org](https://community-scripts.org/) is a community-maintained
collection of shell scripts for Proxmox VE (formerly the "tteck" helper scripts).
Run one script on the Proxmox host and it creates a container or VM, installs the
application inside it and starts it. The website also has a generator that turns
your choices (network, storage, resources) into a single command.

The scripts run as root on your Proxmox host. Like any `curl | bash`, only run them
from a source you trust, and read them first if in doubt:
[ct/splunk-enterprise.sh](https://github.com/community-scripts/ProxmoxVE/blob/main/ct/splunk-enterprise.sh) and
[install/splunk-enterprise-install.sh](https://github.com/community-scripts/ProxmoxVE/blob/main/install/splunk-enterprise-install.sh).

## Step by step

1. Open a shell **on the Proxmox host** as root (*Node > Shell* in the web UI,
   or SSH). Don't run it inside a VM or container.
2. Run the command:

   ```bash
   mode=generated var_hostname='splunk' var_brg='vmbr1' var_net='10.10.10.201/24' var_gateway='10.10.10.1' var_ns='10.10.10.1' var_container_storage='data2' bash -c "$(curl -fsSL https://raw.githubusercontent.com/community-scripts/ProxmoxVE/main/ct/splunk-enterprise.sh)"
   ```

3. When asked, accept the Splunk General Terms with `y`. To skip the prompt, put
   `var_splunk_accept_terms=yes` at the start of the command.
4. Wait for *Completed successfully!* The script downloads the latest Splunk
   Enterprise, so this takes a few minutes.
5. Get the admin password (see [Admin credentials](#admin-credentials)) and sign
   in at **http://10.10.10.201:8000**.

## Machine settings

| Setting | Value | Meaning |
| --- | --- | --- |
| `mode=generated` | | Skip the setup menu and use the settings on the command line; anything not set uses the script's defaults |
| `var_hostname` | `splunk` | Container host name |
| `var_brg` | `vmbr1` | Proxmox bridge the container connects to |
| `var_net` | `10.10.10.201/24` | Static IP address and subnet |
| `var_gateway` | `10.10.10.1` | Default gateway |
| `var_ns` | `10.10.10.1` | DNS server |
| `var_container_storage` | `data2` | Proxmox storage for the container disk |

Script defaults that apply because they aren't set above: **4 vCPU, 8 GB RAM,
40 GB disk, Debian 13, unprivileged container**. To change them, add for example
`var_ram='16384'` or `var_disk='80'` to the command.

## Admin credentials

The installer creates the Splunk user `admin` with a **random 13-character
password**. It doesn't print the password; it saves it in a file inside the
container: `/root/splunk.creds`.

From the Proxmox host shell:

```bash
pct list                                  # find the container ID (CTID) of "splunk"
pct exec <CTID> -- cat /root/splunk.creds
```

This prints:

```text
Splunk-Credentials
Username: admin
Password: <random password>
```

You can also open the container's *Console* in the Proxmox web UI and run
`cat /root/splunk.creds`.

After the first login, change the password under *Settings > Users*, or store it
in your password manager, and delete the file with
`pct exec <CTID> -- rm /root/splunk.creds`.

## Prepare Splunk for the lab

1. **Receiving:** *Settings > Forwarding and receiving > Configure receiving >
   New Receiving Port*: `9997`.
2. **Add-ons** (*Apps > Find More Apps*): *Splunk Add-on for Microsoft Windows*,
   *Splunk Add-on for Sysmon* and *Splunk Add-on for Microsoft DNS*.
3. **Network:** the DC and the client must reach `10.10.10.201` on TCP 9997.
   If they are on another subnet or VLAN, allow that on your firewall.
4. Install the forwarders with `-SplunkServer 10.10.10.201` (see [README](README.md)).

## Good to know

- **License:** a new install runs a 60-day Enterprise trial. After that, switch
  to the Free license (*Settings > Licensing*): up to 500 MB/day, enough for this
  lab. Splunk Free has no user logins.
- **Updates:** the script has no update function. To move to a newer Splunk
  version, upgrade inside the container yourself or reinstall.
- **Service:** Splunk runs as the `splunkd` systemd service under the `splunk`
  user in `/opt/splunk`. For example: `pct exec <CTID> -- systemctl status splunkd`.
