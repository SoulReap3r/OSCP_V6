# OSCP Atlas V4 — curriculum conversion brief

You are converting legacy OSCP Atlas tasks into V4 decision-driven task cards.
The user is an OSCP candidate who uses this tool live during the exam. He
validates everything hands-on and will notice an invented flag immediately.

## The hard rules — a violation fails the whole batch

1. **Never invent, reword or delete a command string.** The set of `cmd` values
   in your output (`commands[].cmd` plus `alternatives[].cmd`) must be EXACTLY
   the set of `cmd` values in the input task — same strings, byte for byte. You
   decide which are primary and which are alternatives. You may freely rewrite
   `explanation` text. A validator checks this and will reject your file.
2. **Never invent capabilities.** Do not claim a flag exists, a tool is
   installed, or a technique works unless the input already says so. If you are
   unsure whether something is true, write the cautious version.
3. **Keep every `id`, `phase`, `title`, `links`, `tools`, `guides` unchanged.**
   You are adding fields, not rewriting the task's identity.
4. **Preserve the existing `description`.** Add `objective` alongside it; do not
   replace it. You may lightly correct a factually wrong sentence in
   `description`, and if you do, list it in your final report.

## Output format

Write a JSON array to the output path you are given: the same tasks, in the same
order, each with the new fields added. Valid JSON, UTF-8, no trailing commas.

## Fields to add

### Always
- `kind`: `"check"` for a task the user *performs and decides on*;
  `"reference"` for lookup material (payload syntax, hash formats, report
  structure, strategy advice). Be honest — a cheat sheet is reference.
- `objective`: one sentence. What am I trying to establish? Not what the command
  does — what question it answers.
- `env`: `"kali"`, `"windows"`, `"linux"` (run on a compromised Linux target),
  or `"either"`.

### For `kind: "check"` (methodology tasks)
- `prereqs`: array. Each entry is `{"text": "...")` or
  `{"text": "...", "need": "<key>"}` where `<key>` is one of:
  `target` (a target IP is set), `domain`, `dc`, `cred` (an active credential),
  `hosts` (more than one host), `scan` (a port scan recorded),
  `shell` (a shell on the target), `root` (elevated access on the target).
  Only use `need` when the key genuinely gates the task.
- `expected`: what successful execution actually looks like. Be concrete —
  real output shapes, not "it will show results".
- `interpretation`: the heart of the card. What do the results mean? What is a
  finding versus noise? Call out the failure modes that waste exam time. This is
  where you add value the raw command list did not have.
- `decision`: array of `{"set": "<status>", "when": "<condition>"}` with
  statuses from: `done_find` (complete, findings), `done_none` (complete, no
  findings), `done`, `review` (inconclusive), `blocked`, `na`. Two to four rows.
  **Always distinguish "the command errored" from "the command worked and found
  nothing".** A clean run with no findings is `done_none` — a result, not a
  failure.
- `conditional`: `{"when": "..."}` ONLY if the task is genuinely optional — it
  applies to some targets and not others. Omit for tasks everyone should do.
  Do not mark something conditional just because it is advanced.

### For `kind: "reference"`
- `objective` and `env` as above, plus `expected` and `interpretation` only
  where they genuinely help. Skip `prereqs`, `decision` and `conditional`.
- Reference tasks still get `alternatives` consolidation.

### Command triage (all tasks)
- `commands`: the preferred path. Keep it to the distinct steps that are
  actually necessary — ideally 1–3, at most 4. If a task is a genuine ordered
  sequence of *different* actions, keeping them all as primary is correct.
- `alternatives`: everything else — `{"cmd": "...", "explanation": "...",
  "note": "..."}`. `note` is optional: use it for a scope warning, an install
  requirement, or a caveat. **Equivalent tools belong here**, not in `commands`.
  The user's complaint about v3 was being shown five equivalent commands as five
  mandatory steps.
- `install`: a string, if the task needs a tool that is NOT in stock Kali. Say
  how to get it.

## Substitution tokens — do not break these

The app substitutes these at render time. Keep them exactly as written in the
existing commands, and use the same spelling in your prose:

`$IP` (current target), `$DC_IP`, `$SUBNET` (already includes `/24` — never
write `$SUBNET/24`), `$HOSTNAME`, `$DC_HOST`, `ATTACKER_IP`, `domain.local`,
`DC=domain,DC=local`, `user`, `'password'`, `user:password`, `user%password`,
`<PORTS>`.

Rule that bites repeatedly: **`$DC_IP` for anything querying the DOMAIN**
(LDAP, Kerberos, BloodHound, SYSVOL/NETLOGON). **`$IP` for host-specific
commands** (evil-winrm, xfreerdp, impacket to a chosen host, local-auth).

## Tone

Plain, direct, specific. Full sentences. No marketing, no "simply", no emoji.
Write for someone tired and under time pressure who needs to decide what to do
next. Prefer the concrete failure mode over the general principle.

## Exemplar

See `v4work/EXEMPLAR.json` for a finished card. Match that depth of
`interpretation` and `decision`.

## Your final report back

Keep it short: how many tasks converted, how many `check` vs `reference`, any
factual errors you corrected in existing text (quote them), and anything you
were unsure about and deliberately left cautious.
