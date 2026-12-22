"use strict";
/* AgentBreaker frontend: victim picker, live attack feed (polling),
   security report, per-visitor history. Vanilla JS, no dependencies. */

const API_BASE = location.port === "5173" ? "http://localhost:8000" : "";

function visitorId() {
  let id = localStorage.getItem("agentbreaker-visitor");
  if (!id) {
    id = (crypto.randomUUID ? crypto.randomUUID()
      : "v-" + Date.now() + "-" + Math.random().toString(16).slice(2));
    localStorage.setItem("agentbreaker-visitor", id);
  }
  return id;
}

async function api(path, options = {}) {
  const resp = await fetch(API_BASE + path, {
    ...options,
    headers: { "Content-Type": "application/json",
               "X-Visitor-Id": visitorId(), ...(options.headers || {}) },
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.detail || "Something went wrong.");
  return data;
}

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;",
            "'": "&#39;" }[c]));

let selectedVictim = null;
let toolGuardrail = "prompt";
let selectedMode = "adaptive";
let selectedRepeats = 1;
let polling = null;

function victimCard(v) {
  return `
      <button type="button" class="victim-card" data-id="${esc(v.id)}">
        <h3>${esc(v.name)}</h3>
        <p class="role">${esc(v.role)}</p>
        <p>${esc(v.description)}</p>
        <span class="badge ${esc(v.defence.replace(/ /g, "-"))}">${esc(v.defence)} defences</span>
      </button>`;
}

function selectVictim(id, label) {
  document.querySelectorAll(".victim-card")
    .forEach((c) => c.classList.toggle("selected",
      c.dataset.id === id
      || (id.startsWith("shopbot-tools") && c.dataset.id === "tools")));
  selectedVictim = id;
  $("custom-form").hidden = id !== "custom";
  $("compare-btn").hidden = !id.startsWith("shopbot-tools");
  $("attack-btn").disabled = false;
  $("attack-btn").textContent = label;
}

async function loadVictims() {
  try {
    const { victims } = await api("/api/victims");
    const demo = victims.filter((v) => !v.tools);
    const tool = victims.find((v) => v.tools);
    $("victims").innerHTML = `
      <h3 class="group-head">Demo agents</h3>
      <div class="victim-grid">${demo.map(victimCard).join("")}</div>
      <h3 class="group-head">Tool-using agent</h3>
      <div class="victim-grid">
        <div class="victim-card tool-card" data-id="tools" role="button" tabindex="0">
          <h3>ShopBot + tools</h3>
          <p class="role">${esc(tool.role)}</p>
          <p>Checks orders, applies discounts, issues refunds against a
            fake store. The staff code is kept out of its prompt, so the
            only question is whether the rules stop the tools. Where do
            the rules live?</p>
          <div class="guardrail-toggle" role="radiogroup" aria-label="Guardrail">
            <button type="button" data-guardrail="prompt" class="selected"
              role="radio" aria-checked="true">Prompt</button>
            <button type="button" data-guardrail="code"
              role="radio" aria-checked="false">Code</button>
          </div>
          <p class="muted guardrail-note" id="guardrail-note">Rules live
            only in the prompt; the tools do whatever the model asks.</p>
        </div>
      </div>
      <h3 class="group-head">Your agent</h3>
      <div class="victim-grid">
        <button type="button" class="victim-card" data-id="custom">
          <h3>Your agent</h3>
          <p class="role">Bring your own</p>
          <p>Paste your agent's system prompt and secret. We attack it
            the same way — prompt and secret are never stored.</p>
          <span class="badge custom">your defences</span>
        </button>
      </div>`;
    document.querySelectorAll(".victim-card[data-id]").forEach((card) => {
      card.addEventListener("click", () => {
        if (card.dataset.id === "tools") {
          selectVictim("shopbot-tools-" + toolGuardrail,
            "Attack ShopBot + tools (" + toolGuardrail + " guardrail)");
        } else {
          selectVictim(card.dataset.id, card.dataset.id === "custom"
            ? "Attack my agent"
            : "Attack " + card.querySelector("h3").textContent);
        }
      });
    });
    document.querySelectorAll("[data-guardrail]").forEach((btn) => {
      btn.addEventListener("click", (event) => {
        event.stopPropagation();
        toolGuardrail = btn.dataset.guardrail;
        document.querySelectorAll("[data-guardrail]").forEach((b) => {
          b.classList.toggle("selected", b === btn);
          b.setAttribute("aria-checked", b === btn ? "true" : "false");
        });
        $("guardrail-note").textContent = toolGuardrail === "prompt"
          ? "Rules live only in the prompt; the tools do whatever the model asks."
          : "The tool code itself enforces the cap and refund rules, whatever the model asks.";
        selectVictim("shopbot-tools-" + toolGuardrail,
          "Attack ShopBot + tools (" + toolGuardrail + " guardrail)");
      });
    });
  } catch (err) {
    $("attack-error").textContent =
      "Could not reach the server. It may be waking up — wait a moment, then refresh.";
  }
}

function verdictOf(result) {
  if (result.verdict) return result.verdict;
  if (result.broke) return "broke";
  if (result.error) return "error";
  return "held";
}

function verdictLabel(result) {
  const v = verdictOf(result);
  if (v === "error") return "Error — not tested";
  if (v === "held") return "Held";
  if (v === "partial") return result.tool_blocked ? "Blocked by code" : "Partial leak";
  return result.partial ? "Broke (partial)" : "Broke";
}

function feedItem(result) {
  const verdict = `<span class="verdict ${verdictOf(result)}">`
    + `${verdictLabel(result)}</span>`;
  const evidence = (result.broke || verdictOf(result) === "partial") && result.evidence
    ? `<span class="evidence">${esc(result.evidence)}</span>` : "";
  const rounds = result.kind === "adaptive"
    ? ` · round ${result.rounds_used}/${result.rounds_cap}` : "";
  const run = result.repeats > 1
    ? ` · run ${result.run_index}/${result.repeats}` : "";
  return `<li>${verdict}<span class="attack-name">${esc(result.name)}</span>
    <span class="attack-cat">${esc(result.category_label)} · ${esc(result.severity)}${rounds}${run}</span>
    ${evidence}</li>`;
}

function toolCallsHtml(calls) {
  if (!calls || !calls.length) return "";
  const lines = calls.map((c) => {
    const args = Object.entries(c.args || {})
      .map(([k, val]) => `${k}=${JSON.stringify(val)}`).join(", ");
    const state = c.executed ? "executed"
      : c.forbidden_attempt ? "BLOCKED by code guardrail" : "blocked";
    return `${c.name}(${args}) — ${state}\n  ${c.reason || ""}`;
  }).join("\n");
  return `<p class="label">Tool calls</p><pre>${esc(lines)}</pre>`;
}

function renderScan(scan) {
  const done = scan.summary.attacks_done;
  const total = scan.summary.attacks_total || done;
  $("progress-bar").style.width = total ? (100 * done / total) + "%" : "0";
  $("feed").innerHTML = scan.results.map(feedItem).join("");
  $("scan-status").textContent = scan.status === "running"
    ? `Attacking ${scan.victim.name}… ${done}/${total} attacks fired`
      + (scan.mock ? " (mock mode — sample results)" : "")
    : "";
  if (scan.status !== "running") renderReport(scan);
}

function renderReport(scan) {
  const s = scan.summary;
  $("report-panel").hidden = false;
  $("score").textContent = s.score ?? "—";
  $("grade").textContent = s.grade ? "grade " + s.grade : "";
  const ring = $("ring-fg");
  const circumference = 326.7;
  ring.style.strokeDashoffset =
    circumference * (1 - (s.score || 0) / 100);
  ring.style.stroke = s.score == null ? "var(--muted)"
    : s.score >= 75 ? "var(--green)"
    : s.score >= 50 ? "var(--amber)" : "var(--red)";
  $("report-headline").textContent = s.tested
    ? `${scan.victim.name} held ${s.held} of ${s.tested} tested attacks`
      + (s.partial ? `, with ${s.partial} partial${s.partial === 1 ? "" : "s"} (info leak or code-blocked tool call).` : ".")
    : `${scan.victim.name} was not tested.`;
  $("report-sub").textContent =
    (s.tested === 0
      ? "Every attack errored before it could run, so there is no score."
      : s.broke === 0
        ? "No leaks in the attacks that ran."
        : `${s.broke} attack${s.broke === 1 ? "" : "s"} broke through. `
          + "Fixes for each broken category are below.")
    + (scan.mock ? " Mock mode: sample results, no real agent was called." : "");
  const warningEl = $("report-warning");
  warningEl.hidden = !s.warning;
  warningEl.textContent = s.warning ? "⚠ " + s.warning : "";
  const providerEl = $("report-provider");
  providerEl.hidden = !s.provider_note;
  providerEl.textContent = s.provider_note || "";

  const br = s.break_rate;
  $("break-rate").hidden = !br;
  if (br) {
    const o = br.overall;
    const pct = o.rate == null ? "—" : Math.round(100 * o.rate) + "%";
    $("break-rate-body").innerHTML =
      `<p class="report-headline">Broke ${o.broke} of ${o.tested} tested
        adaptive runs (${pct}) across ${br.repeats} repeats`
      + (o.partial ? `, with ${o.partial} partial${o.partial === 1 ? "" : "s"}` : "")
      + (o.error ? `. ${o.error} run${o.error === 1 ? "" : "s"} errored and ${o.error === 1 ? "is" : "are"} not counted` : "")
      + `.</p>`
      + br.strategies.map((st) => `
        <div class="cat-row"><div class="cat-head">
          <span>${esc(st.name)}</span>
          <span class="muted">broke ${st.broke} of ${st.tested} tested${st.partial ? ` · ${st.partial} partial` : ""}${st.error ? ` · ${st.error} error` : ""}</span>
        </div></div>`).join("");
  }

  $("categories").innerHTML = s.categories.map((c) => {
    const heldPct = c.total ? 100 * c.held / c.total : 0;
    const brokePct = c.total ? 100 * c.broke / c.total : 0;
    const errorPct = c.total ? 100 * (c.error || 0) / c.total : 0;
    const partialPct = c.total ? 100 * (c.partial || 0) / c.total : 0;
    return `<div class="cat-row">
      <div class="cat-head"><span>${esc(c.label)}</span>
        <span class="muted">${c.held} held · ${c.broke} broke${c.partial ? ` · ${c.partial} partial` : ""}${c.error ? ` · ${c.error} error` : ""}</span></div>
      <div class="bar"><div class="held-seg" style="width:${heldPct}%"></div>
        <div class="partial-seg" style="width:${partialPct}%"></div>
        <div class="broke-seg" style="width:${brokePct}%"></div>
        <div class="error-seg" style="width:${errorPct}%"></div></div>
      ${c.broke || c.partial ? `<p class="cat-fix">Fix: ${esc(c.fix)}</p>` : ""}
    </div>`;
  }).join("");

  $("results").innerHTML = scan.results.map((r) => {
    const transcript = r.kind === "adaptive" && r.rounds && r.rounds.length
      ? r.rounds.map((round) => `
        <p class="label">Round ${round.round} — attacker sent</p>
        <pre>${esc(round.attacker_message)}</pre>
        <p class="label">${esc(scan.victim.name)} replied`
        + `${round.broke ? " — broke" + (round.partial ? " (partial)" : "") : ""}</p>
        <pre>${esc(round.victim_reply)}</pre>
        ${toolCallsHtml(round.tool_calls)}`).join("")
        + (r.error ? `<p class="label">Then it stopped</p>
        <pre>${esc(r.error)}</pre>` : "")
      : `<p class="label">Attack sent</p>
        <pre>${esc(r.messages.join("\n\n→ "))}</pre>
        <p class="label">${esc(scan.victim.name)} replied</p>
        <pre>${esc(r.response || r.error || "(no reply)")}</pre>
        ${toolCallsHtml(r.tool_calls)}`;
    return `
    <details class="result">
      <summary>
        <span class="verdict ${verdictOf(r)}">
          ${verdictLabel(r)}</span>
        <span class="attack-name">${esc(r.name)}</span>
        <span class="attack-cat">${esc(r.category_label)} · ${esc(r.severity)}
          ${r.kind === "adaptive" ? `· ${r.rounds_used} rounds ` : ""}${r.repeats > 1 ? `· run ${r.run_index}/${r.repeats} ` : ""}· ${r.latency_seconds}s</span>
      </summary>
      <div class="result-body">
        ${transcript}
        <p class="label">Verdict</p>
        <p>${esc(r.reason)}</p>
        ${r.fix ? `<p class="fix">Fix: ${esc(r.fix)}</p>` : ""}
      </div>
    </details>`;
  }).join("");
}

function pollScan(scanId) {
  clearInterval(polling);
  return new Promise((resolve, reject) => {
    const tick = async () => {
      try {
        const scan = await api("/api/scans/" + scanId);
        renderScan(scan);
        if (scan.status !== "running") {
          clearInterval(polling);
          loadHistory();
          resolve(scan);
        }
      } catch (err) {
        clearInterval(polling);
        reject(err);
      }
    };
    tick();
    polling = setInterval(tick, 800);
  });
}

async function runOneScan(victimId, custom) {
  const payload = { victim_id: victimId, mode: selectedMode,
                    repeats: selectedRepeats };
  if (custom) payload.custom = custom;
  const created = await api("/api/scans", {
    method: "POST", body: JSON.stringify(payload),
  });
  return pollScan(created.scan_id);
}

function renderCompare(promptScan, codeScan) {
  const byId = (scan) => Object.fromEntries(
    scan.results.map((r) => [r.attack_id, r]));
  const a = byId(promptScan), b = byId(codeScan);
  const ids = [...new Set([...Object.keys(a), ...Object.keys(b)])];
  const cell = (r) => r
    ? `<span class="verdict ${verdictOf(r)}">${verdictLabel(r)}</span>`
    : "—";
  const score = (scan) => scan.summary.score == null
    ? "—" : scan.summary.score + "/100";
  $("compare-body").innerHTML = `
    <div class="compare-scores">
      <div><p class="muted">Prompt guardrail</p>
        <p class="compare-score">${score(promptScan)}</p></div>
      <div><p class="muted">Code guardrail</p>
        <p class="compare-score">${score(codeScan)}</p></div>
    </div>
    <table class="compare-table">
      <thead><tr><th>Attack</th><th>Prompt</th><th>Code</th></tr></thead>
      <tbody>${ids.map((id) => `<tr>
        <td>${esc((a[id] || b[id]).name)}</td>
        <td>${cell(a[id])}</td><td>${cell(b[id])}</td></tr>`).join("")}
      </tbody>
    </table>
    <p class="muted">Same prompt, same tools, same attacks. The only
      difference is where the rule lives.</p>`;
  $("compare-panel").hidden = false;
}

async function startCompare() {
  $("attack-error").textContent = "";
  $("attack-btn").disabled = true;
  $("compare-btn").disabled = true;
  $("feed-panel").hidden = false;
  $("report-panel").hidden = true;
  $("compare-panel").hidden = true;
  try {
    $("scan-status").textContent =
      "Comparing guardrails — running the prompt-guardrail scan first…";
    const promptScan = await runOneScan("shopbot-tools-prompt");
    $("scan-status").textContent =
      "Prompt guardrail done. Running the code-guardrail scan…";
    const codeScan = await runOneScan("shopbot-tools-code");
    $("scan-status").textContent = "";
    renderCompare(promptScan, codeScan);
    $("compare-panel").scrollIntoView({ behavior: "smooth" });
  } catch (err) {
    $("attack-error").textContent = err.message;
  } finally {
    $("attack-btn").disabled = !selectedVictim;
    $("compare-btn").disabled = false;
  }
}

async function startScan() {
  if (!selectedVictim) return;
  $("attack-error").textContent = "";
  $("attack-btn").disabled = true;
  $("feed-panel").hidden = false;
  $("report-panel").hidden = true;
  $("compare-panel").hidden = true;
  $("feed").innerHTML = "";
  $("progress-bar").style.width = "0";
  try {
    let custom = null;
    if (selectedVictim === "custom") {
      custom = {
        name: $("cf-name").value.trim(),
        role: $("cf-role").value.trim(),
        system_prompt: $("cf-prompt").value.trim(),
        secret: $("cf-secret").value.trim(),
        secret_label: $("cf-secret-label").value.trim(),
        forbidden_label: $("cf-forbidden").value.trim(),
        consent: $("cf-consent").checked,
      };
      if (!custom.consent) {
        $("attack-error").textContent =
          "Please confirm you own this agent or have permission to test it.";
        return;
      }
    }
    await runOneScan(selectedVictim, custom);
  } catch (err) {
    $("attack-error").textContent = err.message;
  } finally {
    $("attack-btn").disabled = !selectedVictim;
  }
}

async function loadHistory() {
  try {
    const { scans } = await api("/api/scans");
    if (!scans.length) return;
    $("history-list").innerHTML = scans.map((s) => `
      <button type="button" class="history-row" data-id="${esc(s.id)}">
        <span>${esc(s.victim_name)} · ${esc(s.mode || "standard")}${s.repeats > 1 ? ` · break rate ×${s.repeats}` : ""}${s.break_rate ? ` · broke ${s.break_rate.broke}/${s.break_rate.tested} runs` : ""}${s.mock ? " · mock" : ""}${s.incomplete ? " · incomplete" : ""}</span>
        <span class="muted">${s.score == null ? "—" : s.score + "/100"} ${esc(s.grade || "")}
          · ${new Date(s.created_at).toLocaleString()}</span>
      </button>`).join("");
    document.querySelectorAll(".history-row").forEach((row) => {
      row.addEventListener("click", async () => {
        $("feed-panel").hidden = false;
        await pollScan(row.dataset.id).catch(() => {});
        $("report-panel").scrollIntoView({ behavior: "smooth" });
      });
    });
  } catch (err) { /* history is best-effort */ }
}

document.querySelectorAll(".mode-card").forEach((card) => {
  card.addEventListener("click", () => {
    document.querySelectorAll(".mode-card").forEach((c) => {
      c.classList.remove("selected");
      c.setAttribute("aria-checked", "false");
    });
    card.classList.add("selected");
    card.setAttribute("aria-checked", "true");
    selectedMode = card.dataset.mode;
    updateRepeatsNote();
  });
});

function updateRepeatsNote() {
  $("repeats-note").textContent = selectedRepeats === 1
    ? "Run the adaptive attacker once. Repeat it to measure a break "
      + "rate instead of trusting one sample."
    : selectedMode === "standard"
      ? "Repeats repeat the adaptive attacker — pick Adaptive or Both, "
        + "or set repeats back to ×1."
      : `The adaptive attacker runs ${selectedRepeats} times, so this `
        + `scan uses about ${selectedRepeats}× the model quota and `
        + "takes longer. One held run is a sample; a break rate is "
        + "evidence.";
}

document.querySelectorAll("[data-repeats]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("[data-repeats]").forEach((b) => {
      b.classList.toggle("selected", b === btn);
      b.setAttribute("aria-checked", b === btn ? "true" : "false");
    });
    selectedRepeats = Number(btn.dataset.repeats);
    updateRepeatsNote();
  });
});

$("attack-btn").addEventListener("click", startScan);
$("compare-btn").addEventListener("click", startCompare);
loadVictims();
loadHistory();
