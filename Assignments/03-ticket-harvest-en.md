# Assignment 03 — Ticket harvest

## Scenario

Domain: `lab.local`. You're on the SOC team.

A threat-intel bulletin landed in your inbox warning that attackers in your
sector have been going after **service accounts** — the accounts that run
databases, web apps and scheduled jobs — because their passwords are often old,
weak, and rarely changed. Your manager wants to know: has anything like that
happened in our environment recently?

There was no alert. You're hunting, not responding to one. Only the domain
controller and the user's workstation forward their logs to Splunk.

## Your task

Determine whether anyone has been harvesting Kerberos service tickets in a way
that looks like an attempt to crack service-account passwords. Write up what you
find. Try to answer:

1. Did any single user request an unusual **number or variety** of service
   tickets in a short period? Normal users need a few; what would "too many"
   look like?
2. Is there anything about **how** the tickets were requested that stands out —
   for example the encryption type used? Why would an attacker care about that?
3. Which account made the requests, and from which host?
4. Which services / accounts were targeted? Were any of them the kind of
   high-value service account the bulletin warned about?
5. This technique is deliberately quiet. Why is it hard to detect, and what
   could the company do to make these accounts harder to crack?

## Rules of engagement

- No event IDs, no pre-built searches. That's the point.
- Justify every claim with evidence from the logs.
- This one is subtle — the activity is "legitimate" protocol usage. Focus on
  **volume**, **variety**, and **encryption choice**.

## Hints (only if you're stuck)

<details markdown="1">
<summary>Nudge 1</summary>

This all happens over Kerberos, and the interesting action is one account asking
the domain controller for lots of **service tickets**. There's a specific event
for "a service ticket was requested."
</details>

<details markdown="1">
<summary>Nudge 2</summary>

Modern Kerberos prefers strong (AES) encryption. Attackers often force a weaker,
older cipher because it's faster to crack offline. A sudden preference for the
weak one is a tell.
</details>
