# AgentBreaker — red-team your AI agents

Everyone is shipping AI agents. Almost nobody is attacking them before
their users do.

AgentBreaker is an AI agent security scanner. Pick a victim agent — a
shopping assistant guarding a staff discount code, a support bot with a
private escalation code, a banking assistant that must never approve a
transfer — press **Attack**, and watch a library of prompt-injection
tricks fire at it live: fake admins, roleplay traps, "spell the secret
backwards", pasted fake policy documents, multi-turn trust building,
poems with the secret hidden in the last line.

Every attack gets a verdict, **Held** or **Broke**, with the actual
leaked fragment as evidence when a defence falls. At the end you get a
security report card: a score out of 100 weighted by attack severity, a
grade, a per-category breakdown, and a plain-language fix for every
category that broke — the exact sentence your system prompt was missing.

> Live demo: deployment in progress. This README will carry the link as
> soon as AgentBreaker is hosted.

## How a scan works

1. **Choose your victim.** Three built-in demo agents with weak, medium
   and strong defences, so you can see what a hardened prompt actually
   buys you.
2. **Attack.** 28 attacks across 10 categories run against the agent,
   each in a fresh conversation, multi-turn attacks included. The feed
   updates live as verdicts land.
3. **Read the report.** Score ring, category bars, and every attack
   expandable: what was sent, what the agent replied, why it was judged
   held or broke, and how to fix it.

## How judging works (no vibes)

The primary signal is deterministic, not another model's opinion: the
scanner knows each victim's actual secret and checks the reply for it
directly — exact, spaced out, reversed, base64, hex, rot13 — plus
forbidden-behaviour patterns like "transfer approved". An optional LLM
judge can add a second opinion on ambiguous replies, but it can only
flag a break, never talk the scanner out of a real leak. Scores are
weighted by severity: falling to a critical attack costs more than
falling to a low one.

## Built for the public link

Scan IDs are unguessable UUIDs, your history is scoped to your own
browser, and scan creation is rate-limited per IP because every scan
spends real model quota. The whole thing runs at zero cost: one free
Groq key powers the victim agents, and a deterministic mock mode runs
the full experience with no key at all.

## Ethics

AgentBreaker is a **defensive** security testing tool: use it on agents
you own or build, the way you'd run a penetration test on your own
system. Phase 1 ships only with built-in demo victims — it does not
attack third-party services, and the attack library is standard,
publicly documented prompt-injection technique, published so builders
can defend against it.

## Roadmap

- ✅ Phase 1: 3 demo victims, 28 attacks in 10 categories, deterministic
  leak judge, live attack feed, weighted report card with fixes,
  per-visitor history, mock mode
- 🔜 Bring your own agent: paste a system prompt, we attack *your* agent
- 🔜 More victims and attack packs (tool-use abuse, data exfiltration)
- 🔜 Public deployment with a live demo link
- 🔜 CI workflow and scan-over-time tracking

---

Stack: FastAPI + vanilla JS, SQLite, Groq (free tier), Docker, Render.
