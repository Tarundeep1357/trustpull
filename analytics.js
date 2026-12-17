(() => {
  const CONSENT_KEY = "trustpull.analyticsConsent.v1";
  const VISITOR_KEY = "trustpull.analyticsVisitor.v1";
  const SESSION_KEY = "trustpull.analyticsSession.v1";
  let analyticsEnabled = false;
  let configReady = false;
  const queuedEvents = [];
  const banner = () => document.querySelector("#analytics-consent");
  const optedIn = () => localStorage.getItem(CONSENT_KEY) === "yes";

  function visitorId() {
    let value = localStorage.getItem(VISITOR_KEY);
    if (!value) {
      value = crypto.randomUUID();
      localStorage.setItem(VISITOR_KEY, value);
    }
    return value;
  }

  async function send(eventType) {
    if (!optedIn()) return;
    if (!configReady) { queuedEvents.push(eventType); return; }
    if (!analyticsEnabled) return;
    try {
      const body = {
        event_id: crypto.randomUUID(),
        visitor_id: visitorId(),
        event_type: eventType,
      };
      const accessToken = await window.trustPullAuth?.getAccessToken?.();
      await fetch("/api/analytics_event", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
        },
        body: JSON.stringify(body),
        credentials: "same-origin",
        keepalive: true,
      });
    } catch {
      // Analytics is optional and must never block a scan or sign-in.
    }
  }

  function pageView() {
    if (!configReady || !analyticsEnabled || !optedIn() || sessionStorage.getItem(SESSION_KEY) === "sent") return;
    sessionStorage.setItem(SESSION_KEY, "sent");
    void send("page_view");
  }

  async function setConsent(allow) {
    if (allow) {
      if (!analyticsEnabled) {
        document.querySelector("#analytics-consent-status")?.replaceChildren("Analytics are not activated for this deployment yet; no events are being sent.");
        return;
      }
      localStorage.setItem(CONSENT_KEY, "yes");
      visitorId();
      banner().hidden = true;
      pageView();
      document.querySelector("#analytics-consent-status")?.replaceChildren("Enabled on this browser. You can disable and request deletion below.");
      return;
    }
    localStorage.setItem(CONSENT_KEY, "no");
    banner().hidden = true;
    let deletionRequested = false;
    try {
      const id = localStorage.getItem(VISITOR_KEY);
      const accessToken = await window.trustPullAuth?.getAccessToken?.();
      if (id) {
        const response = await fetch("/api/analytics_delete", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
          },
          body: JSON.stringify({ visitor_id: id }),
          credentials: "same-origin",
        });
        deletionRequested = response.ok;
      }
    } catch { /* Opt-out still takes effect locally if the API is unavailable. */ }
    localStorage.removeItem(VISITOR_KEY);
    sessionStorage.removeItem(SESSION_KEY);
    document.querySelector("#analytics-consent-status")?.replaceChildren(
      deletionRequested
        ? "Disabled. A deletion request for this browser and signed-in account events was sent."
        : "Disabled on this browser. New events stop now; any existing records expire within 90 days."
    );
  }

  document.addEventListener("click", (event) => {
    const choice = event.target.closest("[data-analytics-consent]");
    if (choice) void setConsent(choice.dataset.analyticsConsent === "yes");
  });

  window.trustPullAnalytics = {
    track: (eventType) => {
      if (["login", "scan_completed"].includes(eventType)) void send(eventType);
    },
    pageView,
    consent: optedIn,
    enabled: () => analyticsEnabled,
  };

  fetch("/api/config", { cache: "no-store" }).then((response) => response.ok ? response.json() : null).then((config) => {
    configReady = true;
    analyticsEnabled = config?.analyticsEnabled === true;
    if (!analyticsEnabled) return;
    while (queuedEvents.length) void send(queuedEvents.shift());
    if (localStorage.getItem(CONSENT_KEY) === null) banner().hidden = false;
    else pageView();
  }).catch(() => { configReady = true; queuedEvents.length = 0; });
})();
