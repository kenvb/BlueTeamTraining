# Assignment 02 — Noisy logins

## Scenario

You're a SOC analyst at a mid-sized company. The domain is `lab.local`.

This morning the helpdesk forwarded a vague complaint: a couple of staff in the
Sales and HR teams got a "your account was used to sign in" feeling — nothing
concrete, just a hunch that something was off. Management asked the SOC to take a
quick look before it becomes a bigger problem.

You have full access to the company's logs in Splunk. Only the domain controller
and the user's workstation forward their logs there.

## Your task

Investigate whether anything suspicious happened to user logons in the last few
days, and write up what you find. Specifically, try to answer:

1. Is there a pattern in the authentication activity that looks like an attack
   rather than normal day-to-day logins? If so, describe it in your own words.
2. Where did the activity come from (which host / address)?
3. Which user accounts were **targeted**, and — more importantly — were any of
   them **actually compromised**? How can you tell the difference between a
   failed attempt and a successful one?
4. Roughly when did it happen, and over what period?
5. If this were real, what would you recommend the company do next?

## Rules of engagement

- No one will tell you which events or searches to use — figuring that out *is*
  the exercise. Start broad, then narrow down.
- Explain your reasoning, not just your conclusion. "I searched for X, saw Y,
  which means Z" is what we're after.
- It's fine to be wrong on a detail as long as your logic is sound and you can
  show the evidence you based it on.

## Hints (only if you're stuck)

<details markdown="1">
<summary>Nudge 1</summary>

Think about what a login looks like in the logs when it *fails* versus when it
*succeeds*. An attacker guessing passwords produces a very particular shape.
</details>

<details markdown="1">
<summary>Nudge 2</summary>

One source talking to many different accounts in a short time is different from
one person fumbling their own password a few times. Can you count distinct
accounts per source?
</details>
