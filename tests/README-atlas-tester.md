# atlas-tester — validate the guide against a box

A subagent that runs an Atlas phase against an **authorised** challenge box,
follows the decision flow with judgement, and reports where the GUIDE breaks
(broken commands, misleading order, decisions that miss the real outcome) with
concrete curriculum.json fixes. It runs enumeration/credentialed recon only and
FLAGS the destructive steps rather than firing them. It never edits the guide.

## Launch it

From a Claude Code session in ~/oscp-atlas, spawn the agent and give it the
phase + target + creds, e.g.:

    Use the atlas-tester agent. Test "AD Set: Assume-Breach Workflow" against:
      hosts  = SECURE=192.168.119.95, DC01=192.168.119.97
      domain = CORP.LOCAL
      user   = jdoe   pass = <password>
      dc     = 192.168.119.97 (DC01)   attacker = 192.168.45.173
    Enumeration only — flag anything destructive, don't run it.

It reports back; apply its fixes in the main session via the atlas-edit skill,
then `make check` / re-test.

## Its hands

    python3 -I tests/atlas_probe.py phases                 # list phases
    python3 -I tests/atlas_probe.py cards "<phase>"        # cards, flow order
    python3 -I tests/atlas_probe.py sub "<cmd>" --ip IP    # fill tokens
    tests/run_lab_flow.py                                   # linear whole-phase run

All take targets/creds from ATLAS_* env vars; no secrets live in the repo.
