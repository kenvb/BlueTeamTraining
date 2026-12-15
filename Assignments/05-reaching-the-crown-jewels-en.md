# Assignment 05 — Reaching the crown jewels

## Scenario

Domain: `lab.local`. You're on the SOC team, and this one is serious.

Over the past days you've seen odd activity on a workstation. Now a senior
analyst thinks the attacker may have stopped messing around on the client and
gone after the **domain controller** itself — the server that holds the keys to
the entire domain. If they've got a foothold there, every account in the company
is at risk.

Your job is to confirm or rule it out. Only the domain controller and the
workstation forward their logs to Splunk. This investigation will take you across **more
than one machine**.

## Your task

Trace what happened and determine whether the attacker reached the domain
controller and what they tried to do there. Write up your findings. Try to
answer:

1. Can you find activity that **starts on the workstation and ends up on the
   domain controller**? How are the two connected?
2. How did code get executed on the server remotely — what mechanism, and what
   account was used? Should that account have been doing this?
3. Once on the DC, what did the attacker go after? There's a particularly
   sensitive process on Windows that holds credentials in memory — is there any
   sign someone tried to touch it?
4. Did the attempt **succeed**, or was it **blocked** by a defense on the
   server? How can you tell, and does it change how serious this is?
5. Why is a domain controller the worst possible place for this to happen, and
   what's your recommended response?

## Rules of engagement

- No event IDs, no ready-made searches. You connect the dots.
- This is a **two-host** investigation. Evidence on the client explains the
  *how*; evidence on the server shows the *impact*. You need both.
- Justify everything with the logs. Be clear about what you can prove versus
  what you're inferring.

## Hints (only if you're stuck)

<details markdown="1">
<summary>Nudge 1</summary>

Start on the client: did something on it use an account's credentials
**explicitly** to reach the server? Then flip to the server: is there a
**network logon** and an **incoming connection** from the client's address, and
activity from the service that runs remote PowerShell sessions?
</details>

<details markdown="1">
<summary>Nudge 2</summary>

The "process that holds credentials in memory" is `lsass.exe`. Dumping it is a
top attacker goal. Look for something opening a handle to it — or for a defense
product reporting that it blocked exactly that.
</details>
