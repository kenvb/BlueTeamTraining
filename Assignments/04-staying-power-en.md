# Assignment 04 — Staying power

## Scenario

Domain: `lab.local`. You're on the SOC team.

During a routine review, an IT admin noticed a service on one of the
workstations they didn't recognise — "Windows Update Helper" — and it didn't
look quite right. They're busy and punted it to the SOC: "probably nothing, can
you check?"

You suspect it might not be nothing. Only the domain controller and the
workstation forward their logs to Splunk.

## Your task

Figure out what happened on that workstation and whether an attacker has set
themselves up to **keep access** to it. Write up your findings. Try to answer:

1. Around the time that service appeared, what else changed on the host? Look
   beyond the one service the admin spotted.
2. Did anyone create a **new account**, a **new scheduled task**, or change
   anything that makes a program **run automatically** at startup or logon?
3. Several of these mechanisms share a purpose. What is it, and why would an
   attacker bother planting more than one?
4. Is there anything suspicious about **what** the service or task actually
   launches when it runs?
5. Who/what set these up, under what privileges, and when? What should the
   company remove to fully evict the attacker?

## Rules of engagement

- No event IDs or canned searches — you find the trail.
- Back every conclusion with evidence.
- Think about **autostart locations**: all the places Windows will run something
  for you without being asked again.

## Hints (only if you're stuck)

<details markdown="1">
<summary>Nudge 1</summary>

"Persistence" is the concept. Classic spots: new local accounts, new services,
scheduled tasks, and registry "Run" keys. Each leaves its own kind of event.
</details>

<details markdown="1">
<summary>Nudge 2</summary>

A legitimate service usually points at a real program. Be suspicious of a
service or scheduled task whose job is to launch a **scripting engine** like
PowerShell.
</details>
