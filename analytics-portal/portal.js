const SUPABASE_JS_URL = "https://esm.sh/@supabase/supabase-js@2.120.0?bundle";
const $ = (selector) => document.querySelector(selector);
let supabase;
let apiUrl = "";
let currentSession = null;
let loading = false;

function safe(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
}
function setStatus(message, bad = false) {
  const target = $("#dashboard-status");
  if (target) { target.textContent = message; target.classList.toggle("error", bad); }
}
function show(view) {
  $("#login").hidden = view !== "login";
  $("#dashboard").hidden = view !== "dashboard";
  $("#denied").hidden = view !== "denied";
}
function prettyDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "—" : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
function count(value) { return Number(value || 0).toLocaleString(); }

async function loadConfig() {
  const config = window.TRUSTPULL_ANALYTICS_CONFIG || {};
  if (!config.supabaseUrl || !config.supabaseAnonKey || !config.analyticsApiUrl) {
    throw new Error("The owner portal is not configured yet. Contact the site operator.");
  }
  apiUrl = config.analyticsApiUrl;
  const supabaseOrigin = new URL(config.supabaseUrl).origin;
  const apiOrigin = new URL(apiUrl).origin;
  const csp = document.createElement("meta");
  csp.httpEquiv = "Content-Security-Policy";
  csp.content = `default-src 'self'; base-uri 'none'; object-src 'none'; form-action 'self'; script-src 'self' https://esm.sh; style-src 'self'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ${supabaseOrigin} ${apiOrigin}`;
  document.head.append(csp);
  const { createClient } = await import(SUPABASE_JS_URL);
  supabase = createClient(config.supabaseUrl, config.supabaseAnonKey, {
    auth: { flowType: "pkce", persistSession: true, autoRefreshToken: true, detectSessionInUrl: true, storage: localStorage },
  });
  supabase.auth.onAuthStateChange((event, session) => {
    currentSession = session;
    if (session?.access_token && ["SIGNED_IN", "INITIAL_SESSION", "TOKEN_REFRESHED"].includes(event)) void loadSummary();
    else if (!session && event === "SIGNED_OUT") show("login");
  });
  const { data } = await supabase.auth.getSession();
  currentSession = data.session;
  if (currentSession) await loadSummary();
  else show("login");
}

let liveChannel;
let liveRefreshTimer;
let refreshQueued = false;
function subscribeToLiveEvents() {
  if (liveChannel || !supabase || !currentSession) return;
  liveChannel = supabase.channel("trustpull-usage-live")
    .on("postgres_changes", { event: "INSERT", schema: "public", table: "trustpull_usage_events" }, () => {
      clearTimeout(liveRefreshTimer);
      liveRefreshTimer = setTimeout(() => {
        if (loading) refreshQueued = true;
        else void loadSummary();
      }, 300);
    })
    .subscribe((status) => {
      const indicator = $("#live-connection");
      if (!indicator) return;
      indicator.textContent = status === "SUBSCRIBED" ? "Live · WebSocket connected" : `Live · ${status.toLowerCase()}`;
      indicator.classList.toggle("connected", status === "SUBSCRIBED");
    });
}

function buildMetrics(totals = {}, days = 30) {
  const entries = [
    ["Visits", totals.visits, `Opted-in sessions · ${days === 365 ? "12 months" : days === 1 ? "today" : `${days} days`}`],
    ["Completed scans", totals.scans, "Successful GitHub and ZIP analyses"],
    ["Unique scanners", totals.unique_scanners_90d, "Opted-in browsers/accounts · 90 days"],
    ["Unique browsers", totals.unique_browsers_90d, "Opted-in · 90 days"],
    ["Sign-ins", totals.logins, "Successful sign-ins · selected period"],
  ];
  $("#metrics").innerHTML = entries.map(([title, value, note]) => `<article class="metric"><span>${safe(title)}</span><strong>${count(value)}</strong><small>${safe(note)}</small></article>`).join("");
}

function chartSeries(daily, days) {
  const byDate = new Map(daily.map((row) => [row.day, row]));
  if (days === 365) {
    const monthly = new Map();
    for (const [day, row] of byDate) {
      const key = day.slice(0, 7);
      const item = monthly.get(key) || { day: `${key}-01`, visits: 0, scans: 0, logins: 0 };
      item.visits += Number(row.visits || 0); item.scans += Number(row.scans || 0); item.logins += Number(row.logins || 0);
      monthly.set(key, item);
    }
    return [...monthly.values()].sort((a, b) => a.day.localeCompare(b.day));
  }
  const generated = new Date();
  const present = [...byDate.keys()].sort();
  if (present.length) generated.setTime(Date.parse(`${present[present.length - 1]}T23:59:59Z`));
  const series = [];
  for (let offset = days - 1; offset >= 0; offset--) {
    const date = new Date(Date.UTC(generated.getUTCFullYear(), generated.getUTCMonth(), generated.getUTCDate() - offset));
    const key = date.toISOString().slice(0, 10);
    series.push(byDate.get(key) || { day: key, visits: 0, scans: 0, logins: 0 });
  }
  return series;
}

function drawChart(daily, days) {
  const series = chartSeries(daily || [], days);
  if (!series.length) { $("#chart").innerHTML = '<p class="empty">No usage events recorded for this period.</p>'; return; }
  const width = 920, height = 290, left = 46, right = 14, top = 14, bottom = 40;
  const plotW = width - left - right, plotH = height - top - bottom;
  const max = Math.max(1, ...series.flatMap((item) => [item.visits, item.scans, item.logins].map(Number)));
  const x = (index) => left + (series.length < 2 ? plotW / 2 : index * plotW / (series.length - 1));
  const y = (value) => top + plotH - Number(value || 0) / max * plotH;
  const names = [["visits", "#6c58ed"], ["scans", "#16a078"], ["logins", "#e3a53a"]];
  const grid = [0, .25, .5, .75, 1].map((fraction) => {
    const yy = top + plotH * fraction;
    return `<line x1="${left}" y1="${yy}" x2="${width - right}" y2="${yy}" class="gridline"/><text x="${left - 9}" y="${yy + 4}" text-anchor="end" class="axis">${Math.round(max * (1 - fraction))}</text>`;
  }).join("");
  const lines = names.map(([key, color]) => {
    const points = series.map((item, index) => `${x(index)},${y(item[key])}`).join(" ");
    const dots = series.map((item, index) => `<circle cx="${x(index)}" cy="${y(item[key])}" r="${series.length > 60 ? 1.8 : 3}" fill="${color}"><title>${safe(item.day)} · ${key}: ${count(item[key])}</title></circle>`).join("");
    return `<polyline points="${points}" fill="none" stroke="${color}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>${dots}`;
  }).join("");
  const labelIndexes = [...new Set([0, Math.floor((series.length - 1) / 3), Math.floor((series.length - 1) * 2 / 3), series.length - 1])];
  const labels = labelIndexes.map((index) => `<text x="${x(index)}" y="${height - 11}" text-anchor="middle" class="axis">${safe(days === 365 ? new Date(`${series[index].day}T00:00:00Z`).toLocaleDateString(undefined, { month: "short", year: "2-digit", timeZone: "UTC" }) : new Date(`${series[index].day}T00:00:00Z`).toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" }))}</text>`).join("");
  $("#chart").innerHTML = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Visits, scans, and sign-ins over the selected period">${grid}${lines}${labels}</svg>`;
  $("#chart-caption").textContent = days === 365 ? "Monthly totals · anonymous trend data retained for up to 12 months" : days === 1 ? "Today · hourly totals are not retained; counts are daily" : "Daily totals · opt-in activity only";
}

function buildPeople(people = []) {
  $("#people").innerHTML = people.map((person) => `<tr><td>${safe(person.name)}</td><td>${count(person.scans)}</td><td>${safe(prettyDate(person.first_login))}</td><td>${safe(prettyDate(person.last_login))}</td><td>${safe(prettyDate(person.last_scan))}</td></tr>`).join("");
  $("#people-empty").hidden = people.length > 0;
}
function buildActivity(activity = []) {
  const labels = { page_view: "Visit", scan_completed: "Repository scan", login: "Sign-in" };
  $("#activity").innerHTML = activity.length ? activity.map((item) => `<div class="activity-row"><i class="activity-${safe(item.event_type)}"></i><div><b>${safe(labels[item.event_type] || "Activity")}</b><small>${safe(item.name)}</small></div><time>${safe(prettyDate(item.occurred_at))}</time></div>`).join("") : '<p class="empty">No detailed activity yet.</p>';
}

async function loadSummary() {
  if (!currentSession?.access_token || loading) return;
  loading = true;
  show("dashboard");
  setStatus("Loading analytics…");
  const days = Number($("#period").value || 30);
  try {
    const response = await fetch(`${apiUrl}/api/analytics_summary?days=${days}`, {
      headers: { Authorization: `Bearer ${currentSession.access_token}` },
      cache: "no-store",
    });
    const data = await response.json();
    if (response.status === 403) {
      $("#denied-message").textContent = data.error || "This account is not allowed to view analytics.";
      show("denied"); return;
    }
    if (!response.ok) throw new Error(data.error || "Could not load analytics. Check the portal configuration.");
    const totals = data.totals || {};
    buildMetrics(totals, days); drawChart(data.daily || [], days);
    buildPeople(data.people || []); buildActivity(data.recent_activity || []);
    $("#updated").textContent = prettyDate(data.generated_at);
    setStatus(`Showing opt-in usage for ${days === 365 ? "the last 12 months" : days === 1 ? "today" : `the last ${days} days`}.`);
    subscribeToLiveEvents();
  } catch (error) {
    setStatus(error.message || "Could not load analytics.", true);
  } finally {
    loading = false;
    if (refreshQueued) { refreshQueued = false; void loadSummary(); }
  }
}

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.currentTarget.querySelector("button");
  button.disabled = true;
  $("#login-status").textContent = "Verifying owner sign-in…";
  try {
    const { error } = await supabase.auth.signInWithPassword({ email: $("#email").value.trim(), password: $("#password").value });
    if (error) throw error;
    currentSession = (await supabase.auth.getSession()).data.session;
    await loadSummary();
    if (!$("#dashboard").hidden) $("#login-status").textContent = "";
  } catch {
    $("#login-status").textContent = "Sign-in could not be verified. Check your credentials and portal access.";
  } finally { button.disabled = false; $("#password").value = ""; }
});
async function signOut() { if (liveChannel) { await supabase.removeChannel(liveChannel); liveChannel = null; } await supabase?.auth.signOut({ scope: "local" }); currentSession = null; show("login"); }
$("#signout").addEventListener("click", signOut);
$("#denied-signout").addEventListener("click", signOut);
$("#refresh").addEventListener("click", loadSummary);
$("#period").addEventListener("change", loadSummary);

loadConfig().then(() => { $("#login-status").textContent = "Use the owner account to continue."; }).catch((error) => {
  $("#login-status").textContent = error.message || "Portal setup is incomplete.";
});
