# Assignment 01 — Someone looking around

## Scenario

Domain: `lab.local`. You're on the SOC team.

An EDR alert fired on one of the company workstations and then cleared itself —
low confidence, auto-resolved. Your team lead isn't satisfied with "it went
away" and wants someone to eyeball what that machine was actually doing around
the time of the alert. Nothing was blocked, so if something bad happened, it
happened.

Only the domain controller and the workstation forward their logs to Splunk.

## Your task

Look at the activity on that workstation around the alert and decide whether it
was benign or whether someone (or something) was **exploring the environment**.
Write up your findings. Try to answer:

1. What commands or programs were run on the host in that window? Is there a
   theme to them?
2. A single one of these actions might be totally normal. Taken together and in
   quick succession, do they tell a different story? What story?
3. What was the actor apparently **interested in** — the machine itself, the
   accounts in the domain, privileged groups, other computers, the network?
4. Does this look like a human typing commands, or routine automated/background
   activity? What makes you think so?
5. If this is an attacker, what stage of an intrusion are you probably looking
   at — and what would you expect them to try **next**?

## Rules of engagement

- Nobody will hand you the event IDs or searches. Work it out.
- Show your reasoning and the evidence behind each conclusion.
- Pay attention to **sequence and timing**, not just individual events.

## Hints (only if you're stuck)

<details markdown="1">
<summary>Nudge 1</summary>

Process-creation telemetry is your friend here. What got launched, by what
parent, under which user, and in what order?
</details>

<details markdown="1">
<summary>Nudge 2</summary>

Attackers who've just landed somewhere tend to ask the same questions a new
admin would: who am I, what can I do, who runs this place, what else is on the
network? Look for the tooling that answers those questions.
</details>
