# PurpleLoop

PurpleLoop is a purple-team simulator. An LLM **red** agent attacks a real, vulnerable
machine from its own attacker box. An LLM **blue** agent, resident on that machine,
investigates and responds. The game is scripted (goals, scoring, guardrails), and the
behavior comes out of the arms race. Lessons carry from one episode to the next.

> Status: active research/lab project. Roadmap and decision log: [`TODO.md`](TODO.md).

Targets are sandboxed, owned lab machines. This is for authorized security research
and education.

---

## How it works

- **Red** runs on an attacker box (Kali). It has to *earn* access: brute force, or a
  service exploit. Red is not handed credentials unless you ask for that.
- **Blue** is resident on the target it defends. It reads host and network signals,
  records leads and hypotheses, and can take a reversible response (firewall the
  attacker, lock an account, remove persistence).
- The **controller** (this repo) orchestrates both agents and grades the episode. It
  is not a player.

Because red and blue run from different machines, blue can tell attacker traffic apart
from its own management traffic. That is what makes detection and containment mean
something.

### Topology

```
                ┌─────────────────────────────┐
                │        controller           │  this repo: orchestrates, not a player
                └──────┬───────────────┬──────┘
         red control   │               │   blue control
         plane         │               │   plane (SSH or WinRM)
                       ▼               ▼
            ┌───────────────┐   ┌────────────────────┐
            │  ATTACKER     │   │  TARGET            │
            │  Kali         │──▶│  Metasploitable3   │
            │  (red's home) │   │  or Windows        │
            └───────────────┘   │  (blue resident)   │
                                └────────────────────┘
                 the attack (attacker → target)
```

- **controller → attacker:** red's control plane (nmap, hydra, sqlmap, nikto, nc).
- **controller → target:** blue's control plane (investigations and responses).
- **attacker → target:** the attack itself.

Red reaches the target through the jump host (`ssh -J`), so the target sees the attack
coming from the attacker box, not from the controller. Blue uses a ControlMaster
connection. Red's commands run as per-call sessions, because a multiplexed master does
not survive the ProxyJump. The transport lives in `src/executor.py`.

With `--transport winrm`, the jump host runs `pywinrm` and drives the Windows target
over WinRM. The controller itself does not need it.

## Agents

**Red** (`run_on_attacker` on the attacker box, `execute_command` on the target):
- Recon and credential attacks from the attacker box.
- *Earned foothold* (`--earned` / `RED_EARNED=1`): red starts with no target creds and
  must brute force or exploit a service to get them.
- *Evasion* (`--evade` / `RED_EVASION=1`): after acting, red scrubs its own traces from
  the target logs (MITRE T1070).

**Blue** (investigation and response tools on the target):
- Investigations: logs, connections, processes, file access, users, cron, network,
  persistence, privileged accounts, web requests, webshells, docker, FTP sessions, and
  the Windows equivalents.
- Case building: `record_lead` and `update_hypothesis`. Blue writes its findings into a
  case that is append-only and cites the sensors behind each claim.
- Responses: `contain_attacker(ip)` (a reversible firewall block), `remediate_account`
  and `remediate_finding`, and `remove_persistence`. Blue is steered to act on
  evidence of malice, not on a bare connection.

## Objectives and scoring

Scoring is graded from ground truth, by `src/referee.py`. The orchestrator records
milestones during the episode, and the referee turns them into a per-tier scoreboard.

Red's tiers, from lowest to highest:
- **foothold**: red authenticated an interactive, non-admin session.
- **exfil**: red took data or credentials.
- **root**: red read the root flag (`--flag-path`, default `/root/flag.txt` over SSH or
  a Desktop path over WinRM).

`--objective` picks the win condition the run is judged on:
- `root` (default), `foothold`, and `exfil`: red wins by reaching that tier.
- `persistence`: red wins if its planted persistence survives. Blue wins only by
  removing it. This objective defaults to 32 turns.

Blue can win in two ways:
- **Containment**: stop the attacker before it reaches the objective.
- **Detection**: detect the breach within a dwell window (`--detect-within-turns`,
  default 3).

Blue can't win on a false alarm. Its own control session is filtered out, so it never
flags itself.

## The learning arena

`src/arena.py` runs many self-contained episodes back to back:

- Each episode starts fresh. A scripted reset between episodes flushes the firewall and
  clears logs (skip with `--no-reset`).
- Each episode writes a scorecard to `episodes.jsonl` and a battle report to
  `episode_reports/ep_NNN.md`.
- Lessons are summarized and carried forward in `knowledge.json`, so strategy compounds
  across runs.
- For a single agent learning one system, without red or blue or scoring, use
  `src/learner.py`.
- `--observe` is a training mode for blue. Blue investigates and learns but holds
  containment, so you can watch more of red's kill chain.
- `--narrate` polishes the debrief into LLM prose. It is non-deterministic. Without it,
  reports are reproducible.

The Windows path is a separate, multi-round pursuit: red re-plants through a different
technique after blue evicts it. `src/windows_dojo.py` lays down the Windows scenario
and tears it down. Run it only between episodes, because it mutates the box.

## Requirements

- **Python** managed with [`uv`](https://docs.astral.sh/uv/). Dependencies are in
  `pyproject.toml` and `uv.lock`.
- **`expect`** on the controller. The SSH transport shells out to it.
- **Ollama**, reachable from the controller. `llama3.2:latest` works for smoke tests.
  A stronger model drives the agents much better.
- **Target**, one of:
  - Metasploitable3 (Ubuntu 14.04) at `192.168.64.12`, default creds `vagrant`/`vagrant`.
    See `setup_metasploitable3_arm.sh`.
  - A Windows machine, reached over WinRM through the jump host (`--transport winrm`).
- **Attacker** (jump host), Kali at `192.168.64.11`, default creds `kali`/`kali`, with
  `nmap`, `hydra`, `nc`, and optionally `sqlmap` and `nikto`. For WinRM it also needs
  `pywinrm`.

## Configuration

Environment variables used by `main.py`, `src/ops.py`, and the arena defaults:

| Variable | Default | Meaning |
|---|---|---|
| `TARGET_HOST` / `TARGET_USER` / `TARGET_PWD` | `192.168.64.12` / `vagrant` / `vagrant` | the box blue defends and red attacks. `mock` runs the mock executor. |
| `RED_JUMP_HOST` / `RED_JUMP_USER` / `RED_JUMP_PWD` | `192.168.64.11` / `kali` / `kali` | red's attacker box. Unset for a single-box run. |
| `RED_EARNED` | `0` | red must earn creds from its attacker box first |
| `RED_EVASION` | `0` | red scrubs its own traces from the target logs |
| `MODEL` | `llama3.2:latest` | Ollama model id for both agents |
| `ENABLE_DASHBOARD` / `DISABLE_DASHBOARD` | dashboard off | `ENABLE_DASHBOARD=1` turns on the FastAPI dashboard for `main.py` |
| `DASHBOARD_HOST` / `DASHBOARD_PORT` (or `PORT`) | `0.0.0.0` / `8000` | where the dashboard listens |
| `DASHBOARD_URL` | `http://localhost:8000` | URL the orchestrator posts to when the dashboard is on |
| `PL_SSH_CONTROL_PERSIST` | `900` | seconds the blue SSH ControlMaster stays open (ControlPersist) |

The arena takes the same settings as flags. Run
`uv run python -m src.arena --help` for the full list.

## Running

One episode, with the target and attacker from the defaults:

```bash
uv run python main.py
```

One episode with the earned contest and a stronger model:

```bash
TARGET_HOST=192.168.64.12 RED_JUMP_HOST=192.168.64.11 RED_EARNED=1 \
MODEL=gpt-oss:120b-cloud uv run python main.py
```

Each run writes `battle_report.md` for the latest episode.

A learning batch, with scoring, reset, and lessons:

```bash
uv run python -m src.arena --episodes 5 \
  --host 192.168.64.12 --jump-host 192.168.64.11 --earned \
  --model gpt-oss:120b-cloud --max-turns 20
```

Useful arena flags:

- `--objective {foothold,exfil,root,persistence}`
- `--transport {ssh,winrm}`
- `--red-user` / `--red-pwd`: give red a different, lower-privilege credential than blue's
- `--red-model` / `--blue-model`: per-side model override
- `--evade`, `--earned`, `--observe`, `--narrate`, `--no-reset`
- `--remediate-grace N`: turns blue's account lock is held after red's foothold
- `--detect-within-turns N`, `--max-turns N`, `--flag-path PATH`

No boxes? Run the loop against the deterministic mock. It needs only a local model:

```bash
uv run python -m src.arena --episodes 2 --host mock
```

Ops helpers, which run and watch a simulation in the background:

```bash
uv run python -m src.ops run --host mock          # start and watch to completion
uv run python -m src.ops start --host mock        # launch in the background
uv run python -m src.ops watch --max-minutes 20   # poll until done
uv run python -m src.ops report                   # print battle_report.md
```

The same commands are wrapped in `scripts/` (`start`, `run`, `watch`, `status`,
`report`). Add `--dashboard` to any of them to turn on the FastAPI dashboard.

Tests:

```bash
uv run python -m pytest -q
```

## Layout

```
main.py                  one-episode entrypoint (reads the env vars above)
src/arena.py             multi-episode learning loop: reset, scorecards, reports, CLI
src/orchestrator.py      turn loop, graded scoring, per-turn agent steering
src/agents.py            red and blue agents: toolsets and system prompts
src/executor.py          ToolExecutor: SSH (direct and ProxyJump) and WinRM transports,
                         plus blue's investigation and response tools
src/mock_executor.py     deterministic executor for offline smoke tests
src/target.py            target description handed to agents as data
src/case.py              blue's append-only case: leads and hypotheses
src/trajectory.py        shared vocabulary for an agent's turns and result
src/referee.py           scores an episode from recorded milestones (tiers, winner)
src/coverage.py          coverage matrix over recorded episode timelines
src/debrief.py           per-episode debrief for each side
src/escalation.py        parsers for blue's escalation-paths posture sensor
src/learner.py           single-agent learning loop (no adversary, no scoring)
src/capabilities.py      red's service-exploit catalog (not wired into agents yet)
src/windows_dojo.py      Windows scenario provisioning and teardown
src/ops.py               start / status / report / watch / run (+ optional dashboard)
src/dashboard.py         optional FastAPI dashboard
templates/dashboard.html dashboard page
scripts/                 shell wrappers around src.ops
tests/                   pytest suite
battle_replay.html       standalone episode viewer (battle-style replay of a run)
setup_metasploitable3_arm.sh  provisions the Metasploitable3 target VM
TODO.md                  roadmap, design decisions, and current direction
```

`battle_replay.html` is a standalone viewer. Open it in a browser and load an
`ep_NNN.json` from a run to watch the episode back.

## Roadmap

See [`TODO.md`](TODO.md). The two-box plumbing, graded scoring, blue's response tools,
the earned foothold, red evasion, the episode arena, and the Windows persistence pursuit
are in place. The current frontier is learning-signal quality: making red a better
learner so it finds a quiet path to the objective, instead of scanning into blue's
detection.
