# Remote access with Tailscale

Your Proxmox lab sits behind two firewalls. This guide uses
[Tailscale](https://tailscale.com) to reach the Proxmox web interface and the
Splunk web interface from your own laptop or home computer.

## How it works

```mermaid
flowchart LR
    pc["💻 Personal computer"]
    internet(("🌐 Internet"))

    subgraph campus["🏫 Campus network"]
        fwCampus{{"🧱 Campus firewall"}}
        lan["🔀 Campus LAN"]
        fwStudent{{"🧱 Student network firewall"}}

        subgraph student["🧪 Student network"]
            subgraph lab["Your Proxmox environment"]
                pve["🖥️ Proxmox host"]
                splunk["📊 Splunk"]
            end
        end
    end

    pc --> internet
    internet --x|"❌ incoming blocked"| fwCampus
    fwCampus --- lan
    lan --x|"❌ incoming blocked"| fwStudent
    fwStudent --- pve
    pc <==>|"🔒 Tailscale tunnel: passes both firewalls"| lab

    classDef firewall fill:#fdecea,stroke:#c0392b,color:#000
    class fwCampus,fwStudent firewall
    linkStyle 5 stroke:#1f6feb,stroke-width:4px
```

A normal connection from home to your Proxmox is blocked: both firewalls drop
incoming connections. Tailscale gets around this because **every device only
connects outwards**: your laptop and your Proxmox each open an outgoing,
encrypted (WireGuard) connection, and Tailscale links them together. To the
firewalls this looks like normal outgoing traffic. If a direct connection isn't
possible, Tailscale relays the traffic over HTTPS (port 443): slower, but it
still works.

That's convenient, and it's also a deliberate hole in two firewalls. The
[optional ACL section](#optional-stop-the-lab-from-reaching-your-computer) limits
what can travel through it.

## 1. Create your tailnet

1. Go to [login.tailscale.com](https://login.tailscale.com) and sign up, for
   example with your GitHub account (Google, Microsoft and others work too).
   This creates your private network, your *tailnet*. The free Personal plan is
   enough.
2. Install Tailscale on your laptop from
   [tailscale.com/download](https://tailscale.com/download) and sign in with the
   same account.

## 2. Add the Proxmox host

In a shell on the Proxmox host (*Node > Shell*):

```bash
curl -fsSL https://tailscale.com/install.sh | sh
tailscale up
```

`tailscale up` prints a login link. Open it on your laptop and approve the
device.

## 3. Add Splunk

The Splunk container needs access to the network tunnel device before Tailscale
can run in it. The community-scripts add-on handles that. On the Proxmox host:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/community-scripts/ProxmoxVE/main/tools/addon/add-tailscale-lxc.sh)"
```

Answer `y` and select the `splunk` container. Then restart the container and
sign it in:

```bash
pct list                          # find the container ID (CTID) of "splunk"
pct reboot <CTID>
pct exec <CTID> -- tailscale up   # open the printed link and approve
```

## 4. Connect

With Tailscale running on your laptop:

| What | Address |
| --- | --- |
| Proxmox | `https://<proxmox-name>:8006` |
| Splunk | `http://splunk:8000` |

`<proxmox-name>` is the host's name as listed under *Machines* in the
[admin console](https://login.tailscale.com/admin/machines). The 100.x.y.z IP
addresses listed there work too. Proxmox uses a self-signed certificate, so
accept the browser warning. Splunk uses plain HTTP, but the Tailscale tunnel
encrypts the traffic.

**Keep the lab connected.** By default a device has to sign in again after 180
days. In the admin console, open the `⋯` menu of the Proxmox host and of Splunk
and choose **Disable key expiry**. Tagging them, as in the next section, does
this automatically.

## Optional: stop the lab from reaching your computer

By default, every device in a tailnet can connect to every other device. So if
someone gains control of your Proxmox or Splunk (in a security lab, that's not
far-fetched), they could use the tunnel to reach your laptop. You can make the
tunnel one-way.

### Quick option: Shields Up on your laptop

Turn off incoming connections on your personal computer:

- **Windows / macOS:** Tailscale menu > *Settings* (or *Preferences*) > turn off
  **Allow incoming connections**
- **Linux:** `tailscale set --shields-up`

Your laptop can still reach the lab, but nothing in the tailnet can connect to
your laptop. This setting lives on the laptop itself, so it only protects that
device and is easy to switch off by accident.

### Better option: an access policy (ACL)

A policy in the admin console applies to the whole tailnet: your devices may
reach the lab, and the lab may reach nothing.

1. In the admin console, open **Access controls** and replace the policy with:

   ```jsonc
   {
     "tagOwners": {
       "tag:lab": ["autogroup:admin"]
     },
     "grants": [
       {
         // Your own devices may open the lab's web interfaces and SSH.
         "src": ["autogroup:member"],
         "dst": ["tag:lab"],
         "ip": ["tcp:8006", "tcp:8000", "tcp:22"]
       }
       // No rule has tag:lab as its source, so lab machines can't start
       // connections to anything in your tailnet.
     ]
   }
   ```

2. Under **Machines**, open the `⋯` menu of the Proxmox host and choose
   **Edit ACL tags** > `tag:lab`. Do the same for Splunk.

How it works:

- **Allowlist:** once you replace the default "everything may connect to
  everything" rule, only what the policy explicitly allows can connect.
- **Your devices:** `autogroup:member` covers the devices you signed in
  yourself, such as your laptop and phone.
- **Lab machines:** a tagged device belongs to the tag, not to you, so the lab
  falls under `tag:lab` only. No rule allows `tag:lab` as a source.
- **Replies still work:** the policy controls who may *start* a connection, so
  the Proxmox and Splunk pages load normally.

To check the result, use the **Preview rules** tab under *Access controls*: pick
the Proxmox host and confirm that it can't reach your laptop.

Also leave **subnet routing** and **exit node** off on the Proxmox host. This
setup doesn't need them, and they would open up your whole lab network or your
internet traffic.
