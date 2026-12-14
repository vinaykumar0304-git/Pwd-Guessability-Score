const $ = (s) => document.querySelector(s);
const el = (tag, props = {}, ...kids) => { const e = document.createElement(tag); Object.assign(e, props); kids.forEach(k => e.append(k)); return e; };
let extracted = [];

$("#toggle").onclick = () => { const p = $("#pw"); p.type = p.type === "password" ? "text" : "password"; $("#toggle").textContent = p.type === "password" ? "Show" : "Hide"; };

function addDate(label = "", value = "") {
  const row = el("div", { className: "daterow" },
    el("input", { type: "text", placeholder: "e.g. My birthday, Anniversary", value: label }),
    el("input", { type: "date", value }),
    el("button", { type: "button", className: "secondary", textContent: "×", onclick: () => row.remove() }));
  $("#dates").append(row);
}
$("#addDate").onclick = () => addDate();
addDate("My birthday"); addDate("Child's birthday"); addDate("Anniversary");

function renderChips() {
  const box = $("#chips"); box.replaceChildren();
  extracted.forEach((t, i) => box.append(el("span", { className: "chip" },
    t.value, el("small", { textContent: t.category.replace(" (from page)", "") }),
    el("button", { type: "button", textContent: "×", title: "Remove (not about me)", onclick: () => { extracted.splice(i, 1); renderChips(); } }))));
  if (extracted.length) box.prepend(el("div", { className: "note full", textContent: `${extracted.length} items found. Remove any that aren't about you:` }));
}

$("#fetch").onclick = async () => {
  const urls = $("#urls").value.split(/\s+/).filter(Boolean);
  if (!urls.length) return;
  $("#fetch").disabled = true; $("#sources").textContent = "Reading pages…";
  try {
    const r = await fetch("/api/extract", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ urls }) });
    const data = await r.json();
    if (data.error) { $("#sources").textContent = data.error; $("#fetch").disabled = false; return; }
    $("#sources").replaceChildren(...data.sources.map(s => el("div", { className: s.ok ? "ok" : "err",
      textContent: s.ok ? `✓ ${s.url}: ${s.count} items` : `✗ ${s.url}: ${s.error}` })));
    const have = new Set(extracted.map(t => t.value.toLowerCase()));
    extracted.push(...data.tokens.filter(t => !have.has(t.value.toLowerCase())));
    renderChips();
  } catch (e) { $("#sources").textContent = "Could not read pages."; }
  $("#fetch").disabled = false;
};

function collect() {
  const info = {};
  document.querySelectorAll("[data-field]").forEach(t => info[t.dataset.field] = t.value.split(/[,\n]/).map(s => s.trim()).filter(Boolean));
  info.dates = [...document.querySelectorAll(".daterow")].map(r => ({ label: r.children[0].value || "Date", value: r.children[1].value })).filter(d => d.value);
  return info;
}

function render(res) {
  const out = $("#result"); out.replaceChildren(el("h2", { textContent: "Result" }));
  if (res.error) { out.append(el("p", { className: "err", textContent: res.error })); return; }
  const color = { good: "var(--good)", weak: "var(--weak)", bad: "var(--bad)" }[res.verdict_level];
  const ring = el("div", { className: "ring" }, el("span", { textContent: res.score }));
  ring.style.background = `conic-gradient(${color} ${res.score * 3.6}deg, #e9ecf1 0)`;
  out.append(el("div", { className: "gauge" }, ring, el("div", {},
    el("div", { className: `verdict ${res.verdict_level}`, textContent: res.verdict }),
    el("div", { className: "note", textContent: `Score out of 100. Offline crack time (fast hash): ${res.strength.crack_time_offline_fast}` }))));

  // Password with personal parts highlighted (shown only in this browser)
  const pw = $("#pw").value, marks = new Array(pw.length).fill(false);
  res.personal_matches.forEach(m => { for (let i = m.start; i < m.end; i++) marks[i] = true; });
  if (res.personal_matches.length && $("#pw").type === "text") {
    const viz = el("div", { className: "pwviz" });
    [...pw].forEach((c, i) => viz.append(marks[i] ? el("mark", { textContent: c }) : c));
    out.append(viz);
  }

  out.append(el("h2", { textContent: "Personal info found in the password", className: "mt18" }));
  if (!res.personal_matches.length) out.append(el("p", { className: "ok", textContent: "None of the details you entered were found." }));
  else {
    const tb = el("table", {}, el("tr", {}, el("th", { textContent: "Item" }), el("th", { textContent: "Your detail" }), el("th", { textContent: "Found as" }), el("th", { textContent: "How" })));
    res.personal_matches.forEach(m => tb.append(el("tr", {}, el("td", { textContent: m.category }), el("td", { textContent: m.value }), el("td", { textContent: m.matched_as }), el("td", { textContent: m.how }))));
    out.append(tb, el("p", { className: "note", textContent: `${Math.round(res.personal_coverage * 100)}% of the password comes from your personal info.` }));
  }

  if (res.breach) out.append(el("p", { className: res.breach.count ? "err" : (res.breach.checked ? "ok" : "note"),
    textContent: res.breach.checked ? (res.breach.count ? `Found in data breaches ${res.breach.count.toLocaleString()} times.` : "Not found in known data breaches.") : `Breach check unavailable (${res.breach.error}).` }));

  if (res.reasons.length) { out.append(el("h2", { textContent: "Why", className: "mt18" }), el("ul", {}, ...res.reasons.map(r => el("li", { textContent: r })))); }
  if (res.suggestions.length) { out.append(el("h2", { textContent: "How to improve", className: "mt18" }), el("ul", {}, ...res.suggestions.map(r => el("li", { textContent: r })))); }

  const s = res.strength;
  out.append(el("p", { className: "note", textContent: `Length ${s.length} · zxcvbn ${s.zxcvbn_score}/4 · ~10^${s.guesses_log10} guesses · strength before personal info: ${s.baseline_points}/100 · online crack time: ${s.crack_time_online}` }));
}

$("#score").onclick = async () => {
  const password = $("#pw").value;
  if (!password) { $("#pw").focus(); return; }
  $("#score").disabled = true; $("#score").textContent = "Scoring…";
  try {
    const r = await fetch("/api/score", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password, info: collect(), extracted, check_breach: $("#breach").checked }) });
    render(await r.json());
  } catch (e) { render({ error: "Could not reach the scorer." }); }
  $("#score").disabled = false; $("#score").textContent = "Score password";
};
$("#pw").addEventListener("keydown", e => { if (e.key === "Enter") $("#score").click(); });

document.getElementById("year").textContent = new Date().getFullYear();
fetch("/api/visitors").then(r => r.json()).then(d => {
  if (typeof d.count === "number") document.getElementById("visitors").textContent = d.count.toLocaleString();
}).catch(() => {});
