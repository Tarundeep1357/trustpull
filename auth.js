const SUPABASE_JS_URL = "https://esm.sh/@supabase/supabase-js@2.120.0?bundle";
let authClient;
let authClientPromise;
let configPromise;
let authMode = "login";
let authView = "standard";
let busy = false;
let config = cleanConfig(window.TRUSTPULL_AUTH_CONFIG || {});

const statusBox = () => document.querySelector("#auth-status");
function status(message, bad = false) {
  const el = statusBox();
  if (el) {
    el.textContent = message;
    el.classList.toggle("error", bad);
  }
}

function isPublicSupabaseKey(value) {
  const key = String(value || "").trim();
  if (key.startsWith("sb_publishable_")) return true;
  try {
    const payload = key.split(".")[1];
    if (!payload) return false;
    const decoded = JSON.parse(atob(payload.replace(/-/g, "+").replace(/_/g, "/")));
    return decoded.role === "anon";
  } catch {
    return false;
  }
}

function cleanConfig(input) {
  try {
    const url = new URL(String(input?.supabaseUrl || ""));
    const isLocal = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    const validUrl = (url.protocol === "https:" || (isLocal && url.protocol === "http:"))
      && !url.username && !url.password && !url.search && !url.hash
      && ["", "/"].includes(url.pathname);
    const anonKey = String(input?.supabaseAnonKey || "").trim();
    if (!validUrl || !isPublicSupabaseKey(anonKey)) return { supabaseUrl: "", supabaseAnonKey: "" };
    return { supabaseUrl: url.origin, supabaseAnonKey: anonKey };
  } catch {
    return { supabaseUrl: "", supabaseAnonKey: "" };
  }
}

function configured() {
  return Boolean(config.supabaseUrl && config.supabaseAnonKey);
}

async function loadRuntimeConfig() {
  if (configured()) return config;
  if (!configPromise) {
    configPromise = (async () => {
      try {
        const response = await fetch("/api/config", { cache: "no-store", credentials: "same-origin" });
        if (!response.ok) return config;
        const payload = await response.json();
        config = cleanConfig(payload);
        window.TRUSTPULL_AUTH_CONFIG = config;
      } catch {
        config = { supabaseUrl: "", supabaseAnonKey: "" };
      }
      return config;
    })();
  }
  return configPromise;
}

function setMode(mode) {
  authMode = mode === "signup" ? "signup" : "login";
  document.querySelectorAll("[data-auth-mode]").forEach((button) => {
    const selected = button.dataset.authMode === authMode;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-selected", String(selected));
  });
  const submit = document.querySelector("#email-auth-submit");
  if (submit) submit.textContent = authMode === "signup" ? "Create account" : "Log in";
  const nameLabel = document.querySelector("#auth-name-label");
  const nameInput = document.querySelector("#auth-name");
  if (nameLabel) nameLabel.hidden = authMode !== "signup";
  if (nameInput) nameInput.hidden = authMode !== "signup";
  const password = document.querySelector("#auth-password");
  if (password) {
    password.autocomplete = authMode === "signup" ? "new-password" : "current-password";
    password.minLength = authMode === "signup" ? 12 : 8;
    password.placeholder = authMode === "signup" ? "At least 12 characters" : "Enter your password";
  }
  const forgot = document.querySelector("#forgot-password-button");
  if (forgot) forgot.hidden = authMode === "signup";
}

function setView(view) {
  authView = view;
  const standard = document.querySelector("#auth-standard");
  const reset = document.querySelector("#password-reset-form");
  const update = document.querySelector("#password-update-form");
  const title = document.querySelector("#modal-title");
  const description = document.querySelector("#auth-description");
  if (standard) standard.hidden = view !== "standard";
  if (reset) reset.hidden = view !== "reset";
  if (update) update.hidden = view !== "update";
  if (view === "standard") {
    const codeRow = document.querySelector("#phone-code-row");
    const codeInput = document.querySelector("#auth-phone-code");
    if (codeRow) codeRow.hidden = true;
    if (codeInput) codeInput.value = "";
  }
  if (title) title.textContent = view === "update" ? "Choose a new password" : view === "reset" ? "Reset your password" : "Sign in or create an account";
  if (description) description.textContent = view === "standard"
    ? "Sign-in and account features are still being configured. You can scan a public repository without an account."
    : view === "reset" ? "Enter your email and we’ll send a password reset link if an account can be found."
      : "Choose a new password for your TrustPull account.";
}

function openModal() {
  const modal = document.querySelector("#modal");
  modal?.classList.add("open");
  modal?.setAttribute("aria-hidden", "false");
  const target = authView === "update" ? "#new-password" : authView === "reset" ? "#reset-email" : "#auth-email";
  setTimeout(() => document.querySelector(target)?.focus(), 60);
}

function closeModal() {
  const modal = document.querySelector("#modal");
  modal?.classList.remove("open");
  modal?.setAttribute("aria-hidden", "true");
  setView("standard");
}

function updateAccountButton(session) {
  const button = document.querySelector(".top-actions [data-action='sign-in'], .top-actions [data-action='sign-out']");
  if (!button) return;
  if (session?.user) {
    button.dataset.action = "sign-out";
    button.textContent = "Sign out";
    button.setAttribute("aria-label", "Sign out of TrustPull");
  } else {
    button.dataset.action = "sign-in";
    button.innerHTML = 'Sign in <span aria-hidden="true">↗</span>';
    button.setAttribute("aria-label", "Sign in to TrustPull");
  }
}

function safeError(error) {
  const code = String(error?.code || error?.name || "").toLowerCase();
  const message = String(error?.message || "").toLowerCase();
  if (error?.status === 429 || code.includes("rate") || message.includes("rate limit")) {
    return "Too many attempts. Wait a little while and try again.";
  }
  if (message.includes("fetch") || message.includes("network")) {
    return "Could not reach the sign-in service. Check your connection and try again.";
  }
  return "We couldn’t complete that request. Check your details or try another sign-in method.";
}

async function client() {
  await loadRuntimeConfig();
  if (!configured()) throw new Error("Authentication is unavailable until the site owner finishes provider setup.");
  if (!authClientPromise) {
    authClientPromise = import(SUPABASE_JS_URL).then(({ createClient }) => {
      authClient = createClient(config.supabaseUrl, config.supabaseAnonKey, {
        auth: {
          flowType: "pkce",
          persistSession: true,
          autoRefreshToken: true,
          detectSessionInUrl: true,
          storage: window.localStorage,
        },
      });
      authClient.auth.onAuthStateChange((event, session) => {
        updateAccountButton(session);
        if (event === "PASSWORD_RECOVERY") {
          setView("update");
          openModal();
          status("Reset link verified. Choose a new password.");
        } else if (session?.user && ["SIGNED_IN", "TOKEN_REFRESHED"].includes(event)) {
          closeModal();
          if (event === "SIGNED_IN") window.trustPullAnalytics?.track("login");
        }
      });
      authClient.auth.getSession().then(({ data }) => updateAccountButton(data?.session));
      return authClient;
    }).catch((error) => {
      authClientPromise = null;
      throw error;
    });
  }
  return authClientPromise;
}

async function safely(action, button = null) {
  if (busy) return;
  busy = true;
  if (button) {
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
  }
  try {
    await action(await client());
  } catch (error) {
    status(configured() ? safeError(error) : "Sign-in is not configured on this site yet. The public repository scanner remains available.", true);
  } finally {
    busy = false;
    if (button) {
      button.disabled = false;
      button.removeAttribute("aria-busy");
    }
  }
}

function authRedirect() {
  return new URL(window.location.pathname, window.location.origin).toString();
}

function validateForm(form) {
  if (!form?.checkValidity()) {
    form?.reportValidity();
    return false;
  }
  return true;
}

document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-auth-action]");
  if (!button) return;
  const action = button.dataset.authAction;
  if (action === "toggle-mode") {
    setMode(authMode === "login" ? "signup" : "login");
    return;
  }
  if (action === "back-to-login") {
    setView("standard");
    setMode("login");
    status("Enter your sign-in details.");
    return;
  }
  if (action === "forgot-password") {
    const email = document.querySelector("#auth-email")?.value || "";
    document.querySelector("#reset-email").value = email;
    setView("reset");
    status("Use the email address associated with your account.");
    document.querySelector("#reset-email")?.focus();
    return;
  }
  if (action === "google" || action === "apple") {
    const provider = action;
    status(`Connecting to ${provider === "google" ? "Google" : "Apple"}…`);
    safely(async (sb) => {
      const { error } = await sb.auth.signInWithOAuth({ provider, options: { redirectTo: authRedirect() } });
      if (error) throw error;
    }, button);
    return;
  }
  if (action === "phone-verify") {
    const phone = document.querySelector("#auth-phone").value.trim();
    const token = document.querySelector("#auth-phone-code").value.trim();
    if (!/^\+[1-9]\d{7,14}$/.test(phone) || !/^\d{4,12}$/.test(token)) {
      status("Enter the valid mobile number and the code from your SMS.", true);
      return;
    }
    safely(async (sb) => {
      const { error } = await sb.auth.verifyOtp({ phone, token, type: "sms" });
      if (error) throw error;
      status("Phone verified. You’re signed in.");
    }, button);
  }
});

document.addEventListener("click", (event) => {
  const tab = event.target.closest("[data-auth-mode]");
  if (tab) {
    setMode(tab.dataset.authMode);
    status(tab.dataset.authMode === "signup" ? "Create an account with a verified email address." : "Enter your sign-in details.");
  }
});

document.querySelector("#email-auth-form")?.addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!validateForm(form)) return;
  const email = document.querySelector("#auth-email").value.trim();
  const password = document.querySelector("#auth-password").value;
  if (authMode === "signup" && password.length < 12) {
    status("For a new account, use a password with at least 12 characters.", true);
    return;
  }
  status(authMode === "signup" ? "Creating your account…" : "Signing in…");
  const button = document.querySelector("#email-auth-submit");
  safely(async (sb) => {
    const displayName = document.querySelector("#auth-name")?.value.trim().slice(0, 80) || "";
    const result = authMode === "signup"
      ? await sb.auth.signUp({ email, password, options: { emailRedirectTo: authRedirect(), data: displayName ? { full_name: displayName } : {} } })
      : await sb.auth.signInWithPassword({ email, password });
    if (result.error) throw result.error;
    if (authMode === "signup" && !result.data.session) {
      status("If this address can be registered, check your email for a verification link before signing in.");
    } else {
      status("Signed in successfully.");
    }
  }, button);
});

document.querySelector("#password-reset-form")?.addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!validateForm(form)) return;
  const email = document.querySelector("#reset-email").value.trim();
  const button = form.querySelector("button[type='submit']");
  status("Requesting a password reset link…");
  safely(async (sb) => {
    const { error } = await sb.auth.resetPasswordForEmail(email, { redirectTo: authRedirect() });
    if (error) throw error;
    status("If an account is associated with that address, a reset link will arrive shortly.");
  }, button);
});

document.querySelector("#password-update-form")?.addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!validateForm(form)) return;
  const password = document.querySelector("#new-password").value;
  if (password.length < 12) {
    status("Choose a password with at least 12 characters.", true);
    return;
  }
  const button = form.querySelector("button[type='submit']");
  status("Updating your password…");
  safely(async (sb) => {
    const { error } = await sb.auth.updateUser({ password });
    if (error) throw error;
    await sb.auth.signOut({ scope: "local" });
    setView("standard");
    setMode("login");
    openModal();
    status("Password updated. Sign in with your new password.");
  }, button);
});

document.querySelector("#phone-auth-form")?.addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!validateForm(form)) return;
  const phone = document.querySelector("#auth-phone").value.trim();
  if (!/^\+[1-9]\d{7,14}$/.test(phone)) {
    status("Use an international phone number, such as +14155550123.", true);
    return;
  }
  const button = document.querySelector("#phone-send");
  status("Sending a verification code…");
  safely(async (sb) => {
    const { error } = await sb.auth.signInWithOtp({ phone });
    if (error) throw error;
    document.querySelector("#phone-code-row").hidden = false;
    document.querySelector("#auth-phone-code")?.focus();
    status("If SMS sign-in is enabled, a code will arrive shortly.");
  }, button);
});

window.trustPullAuth = {
  isConfigured: configured,
  async getAccessToken() {
    try {
      const sb = await client();
      const { data } = await sb.auth.getSession();
      return data?.session?.access_token || null;
    } catch {
      return null;
    }
  },
  resetView() {
    setView("standard");
    setMode("login");
    status(configured() ? "Choose a sign-in method." : "Account sign-in is not configured on this site yet.");
  },
  setMode(mode) { setView("standard"); setMode(mode); },
  async signOut() {
    await safely(async (sb) => {
      const { error } = await sb.auth.signOut({ scope: "local" });
      if (error) throw error;
      updateAccountButton(null);
      status("You have signed out.");
    });
  },
};

loadRuntimeConfig().then(async () => {
  if (!configured()) {
    status("Account sign-in is not configured on this site yet. Public repository scans remain available.");
    document.querySelectorAll("#auth-standard input, #auth-standard form button[type='submit'], #password-reset-form input, #password-reset-form button[type='submit'], [data-auth-action='google'], [data-auth-action='apple'], [data-auth-action='phone-verify']").forEach((element) => { element.disabled = true; });
    return;
  }
  status("Authentication service connected. Choose a sign-in method.");
  const description = document.querySelector("#auth-description");
  if (description) description.textContent = "Sign-in does not unlock paid plans or sync scan history yet. Public scans remain available without an account.";
  try {
    await client();
  } catch {
    status("Could not initialize the sign-in service. Please reload and try again.", true);
  }
});
