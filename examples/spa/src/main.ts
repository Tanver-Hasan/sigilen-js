import {
  ACCOUNT_SCOPES,
  accountReturnHint,
  AuthError,
  createAuthClient,
  isAuthorizationCallback,
  myAccountAudience,
  safeReturnTo,
  sessionTokenCache,
  withoutAccountResult,
  type AccountProfile,
  type AuthClient,
  type AuthenticationMethod,
  type SessionSnapshot,
  type TokenSet,
  type User,
  type UserInfo,
} from "@verifyx/auth";

const CONFIG_KEY = "verifyx.example.config";
const ACCOUNT_RETURN_KEY = "verifyx.example.account_return";
const SSO_ACTIVE_KEY = "verifyx.example.sso_active";
const SSO_CHECKED_TAB_KEY = "verifyx.example.sso_checked";
const BAG_KEY = "marlow.bag";
const PLACED_KEY = "marlow.orders";
const THEME_KEY = "marlow.theme";
const SYNC_CHANNEL = "verifyx.example.sync";

interface AppConfig {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly resource: string;
  readonly scope: string;
  readonly organization: string;
  readonly storage: "memory" | "session";
  readonly dpop: "required" | "on" | "auto" | "off";
  readonly enableMyAccount: boolean;
  readonly par: boolean;
  readonly jarm: boolean;
}

interface Line {
  readonly sku: string;
  readonly name: string;
  readonly price: number;
  readonly qty: number;
}

type View = "shop" | "orders" | "account";
type ThemeMode = "auto" | "light" | "dark";
type InspectorTab = "id" | "access" | "raw";
type MyAccountTab = "profile" | "security" | "sessions" | "apps" | "privacy";

const TITLES: Record<View, string> = {
  shop: "The winter edit",
  orders: "Your orders",
  account: "Account",
};

const setupDialog = requiredElement<HTMLDialogElement>("#setup-dialog");
const setupClose = requiredElement<HTMLButtonElement>("#setup-close");
const form = requiredElement<HTMLFormElement>("#setup");
const mobileDrawer = requiredElement<HTMLDialogElement>("#mobile-drawer");
const drawerOpenBtn = requiredElement<HTMLButtonElement>("#drawer-open");
const drawerCloseBtn = requiredElement<HTMLButtonElement>("#drawer-close");
const drawerScroller = requiredElement<HTMLElement>(".Drawer-scroller");
const drawerSheet = requiredElement<HTMLElement>(".Drawer-sheet");

const globalAlert = requiredElement<HTMLElement>("#global-alert");
const globalAlertTitle = requiredElement<HTMLElement>("#global-alert-title");
const globalAlertBody = requiredElement<HTMLElement>("#global-alert-body");
const alertActionBtn = requiredElement<HTMLButtonElement>("#alert-action");
const alertDismissBtn = requiredElement<HTMLButtonElement>("#alert-dismiss");
const ssoSyncBanner = requiredElement<HTMLElement>("#sso-sync-banner");
const ssoResumeBtn = requiredElement<HTMLButtonElement>("#sso-resume-btn");

const signInBar = requiredElement<HTMLButtonElement>("#sign-in-bar");
const signOutBar = requiredElement<HTMLButtonElement>("#sign-out");
const drawerAuthBtn = requiredElement<HTMLButtonElement>("#drawer-auth-btn");
const drawerSignOutBtn = requiredElement<HTMLButtonElement>("#drawer-sign-out");
const who = requiredElement<HTMLAnchorElement>("#who");
const whoName = requiredElement<HTMLElement>("#who-name");
const whoAvatar = requiredElement<HTMLElement>("#who-avatar");
const authDot = requiredElement<HTMLElement>("#auth-dot");
const sessionCheckingPill = requiredElement<HTMLElement>("#session-checking");
const tenantPill = requiredElement<HTMLButtonElement>("#tenant-pill");
const tenantPillLabel = requiredElement<HTMLElement>("#tenant-pill-label");
const connectionBadge = requiredElement<HTMLElement>("#connection-badge");
const connectionSummary = requiredElement<HTMLElement>("#connection-summary");
const themeToggle = requiredElement<HTMLButtonElement>("#theme-toggle");
const themeIcon = requiredElement<HTMLElement>("#theme-icon");
const drawerThemeBtn = requiredElement<HTMLButtonElement>("#drawer-theme-btn");

const heading = requiredElement<HTMLHeadingElement>("#content");
const bagStatus = requiredElement<HTMLElement>("#bag-status");
const bagCount = requiredElement<HTMLElement>("#bag-count");
const drawerBagCount = requiredElement<HTMLElement>("#drawer-bag-count");
const toastRegion = requiredElement<HTMLElement>("#toast-region");
const showEmptyProfile = requiredElement<HTMLInputElement>("#show-empty-profile");

const enableMyAccountInput = requiredInput("enable-my-account");
const enableParInput = requiredInput("enable-par");
const enableJarmInput = requiredInput("enable-jarm");
const fields = {
  issuer: requiredInput("issuer"),
  clientId: requiredInput("client-id"),
  redirect: requiredInput("redirect"),
  resource: requiredInput("resource"),
  scope: requiredInput("scope"),
  organization: requiredInput("organization"),
};

let client: AuthClient | null = null;
let activeConfig: AppConfig | null = null;
let lastStatus: SessionSnapshot["status"] = "anonymous";
let cachedProfile: User | UserInfo | null = null;
let activeInspectorTab: InspectorTab = "id";
let activeMyAccountTab: MyAccountTab = "profile";
let pendingSsoSync = false;
let accountGeneration = 0;
let suppressNextAccountRender = false;
let myAccountLoadedForSub: string | null = null;
let totpChallengeId = "";
let emailChangeChallengeId = "";
let phoneChangeChallengeId = "";
let emailFactorChallengeId = "";
let smsFactorChallengeId = "";
let pendingReturnNote = "";
let expiryTimer: number | undefined;
let activeExpiresAt: number | null = null;
let alertActionHandler: (() => void) | null = null;

if (relayPopupCallback()) {
  throw new Error("Popup callback relayed.");
}
captureAccountReturnHint();

const syncChannel = openSyncChannel();

initTheme();
initSetupDialog();
initMobileDrawer();
initAccessibleFormValidation();
initInspectorTabs();
initMyAccountTabs();
installCopy();
bindGlobalEvents();

fields.redirect.value = defaultRedirectUri();
const initialConfig = resolveInitialConfig();
if (initialConfig !== null) {
  applyConfigToForm(initialConfig);
  updateConnectionUi(initialConfig);
  mountClient(initialConfig, true);
} else {
  applyEnvDefaultsToForm();
  updateConnectionUi(null);
  paintSnapshotState(null, { status: "anonymous", user: null, error: null });
}

showView(viewFromHash(), false);
renderBag();
updateCount();

function defaultRedirectUri(): string {
  return `${location.origin}${location.pathname}`;
}

function currentAppPath(): string {
  const view = viewFromHash();
  return view === "shop" ? "/" : `/#${view}`;
}

function resolveInitialConfig(): AppConfig | null {
  const stored = readConfig();
  if (stored !== null) return stored;
  const envIssuer = import.meta.env.VITE_VERIFYX_ISSUER?.trim() ?? "";
  const envClient = import.meta.env.VITE_VERIFYX_CLIENT_ID?.trim() ?? "";
  if (envIssuer.length > 0 && envClient.length > 0 && !envIssuer.includes("<tenant>")) {
    return {
      issuer: envIssuer,
      clientId: envClient,
      redirectUri: defaultRedirectUri(),
      resource: import.meta.env.VITE_VERIFYX_RESOURCE?.trim() ?? "",
      scope: import.meta.env.VITE_VERIFYX_SCOPE?.trim() || "openid profile email offline_access",
      organization: import.meta.env.VITE_VERIFYX_ORGANIZATION?.trim() ?? "",
      storage: "memory",
      dpop: parseDpopEnv(import.meta.env.VITE_VERIFYX_DPOP),
      enableMyAccount: false,
      par: parseBoolEnv(import.meta.env.VITE_VERIFYX_PAR),
      jarm: parseBoolEnv(import.meta.env.VITE_VERIFYX_JARM),
    };
  }
  return null;
}

function relayPopupCallback(): boolean {
  if (window.name === "verifyx-login" && window.opener !== null && isAuthorizationCallback(location.href)) {
    const callbackUrl = location.href;
    history.replaceState(null, "", location.pathname);
    window.opener.postMessage({ type: "authorization_response", url: callbackUrl }, location.origin);
    window.close();
    return true;
  }
  return false;
}

function captureAccountReturnHint(): void {
  const hint = accountReturnHint(location.href);
  if (hint === null) return;
  sessionStorage.setItem(ACCOUNT_RETURN_KEY, hint);
  sessionStorage.removeItem(SSO_CHECKED_TAB_KEY);
  history.replaceState(history.state, "", withoutAccountResult(location.href));
}

function openSyncChannel(): BroadcastChannel | undefined {
  if (typeof BroadcastChannel === "undefined") return undefined;
  try {
    const channel = new BroadcastChannel(SYNC_CHANNEL);
    channel.addEventListener("message", (event: MessageEvent<unknown>) => {
      if (typeof event.data !== "object" || event.data === null) return;
      const msg = event.data as Record<string, unknown>;
      if (msg["type"] === "signed-in") {
        handleCrossTabSignedIn();
      } else if (msg["type"] === "config-updated") {
        const next = readConfig();
        if (next !== null && !sameConfig(next, activeConfig)) {
          applyConfigToForm(next);
          updateConnectionUi(next);
          mountClient(next, false);
        }
      }
    });
    return channel;
  } catch {
    return undefined;
  }
}

function handleCrossTabSignedIn(): void {
  if (client === null) {
    const cfg = readConfig();
    if (cfg !== null) {
      applyConfigToForm(cfg);
      updateConnectionUi(cfg);
      mountClient(cfg, false);
    } else {
      return;
    }
  }
  if (client?.getSnapshot().status === "authenticated") return;
  pendingSsoSync = true;
  sessionStorage.removeItem(SSO_CHECKED_TAB_KEY);
  ssoSyncBanner.hidden = false;
  if (document.visibilityState === "visible") {
    void attemptSilentSync(client);
  }
}

function effectiveResources(config: AppConfig): string | readonly string[] | undefined {
  const list: string[] = [];
  if (config.enableMyAccount) list.push(myAccountAudience(config.issuer));
  if (config.resource.length > 0 && !list.includes(config.resource)) list.push(config.resource);
  if (list.length === 0) return undefined;
  return list.length === 1 ? list[0] : list;
}

function effectiveScopes(config: AppConfig): string {
  const set = new Set(config.scope.split(/\s+/).filter((s) => s.length > 0));
  if (config.enableMyAccount) {
    for (const s of ACCOUNT_SCOPES) set.add(s);
  }
  return [...set].join(" ");
}

function mountClient(config: AppConfig, isInitialBoot: boolean): void {
  const prev = activeConfig;
  if (prev !== null && (prev.issuer !== config.issuer || prev.clientId !== config.clientId)) {
    sessionStorage.removeItem(tokenCacheKey(prev));
    sessionStorage.removeItem(SSO_CHECKED_TAB_KEY);
  }
  client?.destroy();
  activeConfig = config;
  cachedProfile = null;
  myAccountLoadedForSub = null;
  lastStatus = "loading";
  paintSnapshotState(null, { status: "loading", user: null, error: null });

  const resource = effectiveResources(config);
  const auth = createAuthClient({
    issuer: config.issuer,
    clientId: config.clientId,
    redirectUri: config.redirectUri,
    scope: effectiveScopes(config),
    ...(resource !== undefined ? { resource } : {}),
    ...(config.storage === "session" ? { tokenCache: sessionTokenCache(tokenCacheKey(config)) } : {}),
    ...(config.dpop === "required" ? { dpop: "required" } : config.dpop === "on" ? { dpop: true } : config.dpop === "off" ? { dpop: false } : {}),
    ...(config.par ? { par: true } : {}),
    fetch: tenantFetch(config.issuer),
  });
  client = auth;
  auth.subscribe(() => {
    const snap = auth.getSnapshot();
    const prevStatus = lastStatus;
    lastStatus = snap.status;
    if (prevStatus === "authenticated" && snap.status === "anonymous" && snap.error === null) {
      showToast("Signed out in another tab.");
    }
    paintSnapshotState(auth, snap);
  });
  void bootClient(auth, isInitialBoot);
}

async function bootClient(auth: AuthClient, isInitialBoot: boolean): Promise<void> {
  try {
    await auth.whenReady();
    if (client !== auth) return;
    const result = await auth.handleRedirect(location.href);
    if (client !== auth) return;
    if (result !== null) {
      if (result.appState !== undefined) {
        const target = safeReturnTo(result.appState, "/");
        const nextView = viewFromHashString(target);
        if (nextView !== viewFromHash()) {
          history.replaceState(null, "", nextView === "shop" ? location.pathname : `#${nextView}`);
          showView(nextView, false);
        }
      }
      if (result.snapshot.status === "authenticated") {
        localStorage.setItem(SSO_ACTIVE_KEY, "1");
        sessionStorage.removeItem(SSO_CHECKED_TAB_KEY);
        pendingSsoSync = false;
        ssoSyncBanner.hidden = true;
        syncChannel?.postMessage({ type: "signed-in" });
        showToast("Signed in with VerifyX.");
      } else if (result.silent === true) {
        localStorage.removeItem(SSO_ACTIVE_KEY);
        sessionStorage.setItem(SSO_CHECKED_TAB_KEY, "1");
        pendingSsoSync = false;
        ssoSyncBanner.hidden = true;
      }
      lastStatus = auth.getSnapshot().status;
      paintSnapshotState(auth, auth.getSnapshot());
      applyAccountReturnAfterAuth(auth);
      return;
    }

    const snap = auth.getSnapshot();
    lastStatus = snap.status;
    paintSnapshotState(auth, snap);

    if (snap.status === "authenticated") {
      localStorage.setItem(SSO_ACTIVE_KEY, "1");
      ssoSyncBanner.hidden = true;
      applyAccountReturnAfterAuth(auth);
      return;
    }

    if (
      isInitialBoot &&
      localStorage.getItem(SSO_ACTIVE_KEY) === "1" &&
      sessionStorage.getItem(SSO_CHECKED_TAB_KEY) !== "1"
    ) {
      await attemptSilentSync(auth);
    }
  } catch (error) {
    if (client !== auth) return;
    lastStatus = auth.getSnapshot().status;
    paintSnapshotState(auth, auth.getSnapshot());
    showGlobalError(error, {
      title: "Sign-in could not be completed",
      actionLabel: "Open setup",
      onAction: () => openSetupDialog(),
    });
  }
}

function applyAccountReturnAfterAuth(auth: AuthClient): void {
  const hint = sessionStorage.getItem(ACCOUNT_RETURN_KEY);
  if (hint === null) return;
  sessionStorage.removeItem(ACCOUNT_RETURN_KEY);
  if (auth.getSnapshot().status !== "authenticated") return;
  const note = `Returned from hosted page with hint "${hint}" (unverified). Authoritative state refreshed from /me/v1.`;
  pendingReturnNote = note;
  showToast(`Returned from hosted account (${hint}). Re-reading profile…`);
  text("#my-account-note", note);
  if (viewFromHash() !== "account") {
    navigateToView("account");
  }
  void Promise.allSettled([loadMyAccountProfile(auth), loadMyAccountMethods(auth)]).then(() => {
    pendingReturnNote = "";
    text("#my-account-note", note);
  });
}

async function attemptSilentSync(auth: AuthClient | null): Promise<void> {
  if (auth === null || client !== auth) return;
  if (auth.getSnapshot().status === "authenticated") return;
  sessionStorage.setItem(SSO_CHECKED_TAB_KEY, "1");
  try {
    await auth.checkSession({ appState: currentAppPath() });
  } catch {
    if (localStorage.getItem(SSO_ACTIVE_KEY) === "1") {
      ssoSyncBanner.hidden = false;
    }
  }
}

function paintSnapshotState(auth: AuthClient | null, snapshot: SessionSnapshot): void {
  const isLoading = snapshot.status === "loading";
  const isAuthed = snapshot.status === "authenticated";

  authDot.dataset["state"] = snapshot.status;
  sessionCheckingPill.hidden = !isLoading;

  if (isLoading) {
    who.hidden = true;
    signInBar.hidden = true;
    signOutBar.hidden = true;
    drawerAuthBtn.hidden = true;
    drawerSignOutBtn.hidden = true;
  } else if (isAuthed) {
    const user = snapshot.user;
    paintIdentity(user?.name ?? user?.email ?? "Member", user?.email ?? "", user?.picture, user?.emailVerified);
    signInBar.hidden = true;
    signOutBar.hidden = false;
    drawerAuthBtn.hidden = true;
    drawerSignOutBtn.hidden = false;
    setSigningIn(false);
    ssoSyncBanner.hidden = true;
  } else {
    myAccountLoadedForSub = null;
    who.hidden = true;
    signInBar.hidden = false;
    signOutBar.hidden = true;
    drawerAuthBtn.hidden = false;
    drawerSignOutBtn.hidden = true;
    setSigningIn(false);
    const expired =
      snapshot.error?.code === "invalid_grant" ||
      snapshot.error?.code === "invalid_client" ||
      snapshot.error?.code === "unauthorized_client";
    if (expired) {
      localStorage.removeItem(SSO_ACTIVE_KEY);
      showGlobalError("Your session expired. Please sign in again.", {
        title: "Session expired",
        actionLabel: "Sign in",
        onAction: () => void triggerSignIn(),
      });
    }
  }

  const currentView = viewFromHash();
  if (currentView === "orders") void renderOrders();
  if (currentView === "account") {
    if (suppressNextAccountRender && snapshot.status === "authenticated") return;
    if (auth !== null) void renderAccount(auth, snapshot);
    else showAccountState("guest");
  }
}

function bindGlobalEvents(): void {
  // Unified router for every [data-view] link
  document.addEventListener("click", (event) => {
    const target = event.target;
    if (!(target instanceof Element)) return;

    const viewLink = target.closest<HTMLElement>("a[data-view]");
    if (viewLink !== null) {
      const view = viewLink.dataset["view"];
      if (view === "shop" || view === "orders" || view === "account") {
        event.preventDefault();
        if (mobileDrawer.open) closeDrawer();
        navigateToView(view);
        return;
      }
    }

    const actionBtn = target.closest<HTMLElement>("[data-action]");
    if (actionBtn !== null) {
      const action = actionBtn.dataset["action"];
      if (action === "sign-in") {
        if (mobileDrawer.open) closeDrawer();
        void triggerSignIn();
      } else if (action === "open-setup") {
        if (mobileDrawer.open) closeDrawer();
        openSetupDialog();
      }
    }
  });

  window.addEventListener("hashchange", () => {
    showView(viewFromHash(), true);
  });

  window.addEventListener("popstate", () => {
    showView(viewFromHash(), false);
  });

  window.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && pendingSsoSync && client?.getSnapshot().status === "anonymous") {
      pendingSsoSync = false;
      void attemptSilentSync(client);
    }
  });

  window.addEventListener("storage", (event) => {
    if (event.key === BAG_KEY) {
      renderBag();
      updateCount();
    } else if (event.key === PLACED_KEY) {
      if (viewFromHash() === "orders") void renderOrders();
    } else if (event.key === CONFIG_KEY) {
      const next = readConfig();
      if (next !== null && !sameConfig(next, activeConfig)) {
        applyConfigToForm(next);
        updateConnectionUi(next);
        mountClient(next, false);
      }
    } else if (event.key === THEME_KEY) {
      applyTheme(readTheme());
    }
  });

  // Catalog filter pills
  document.querySelector(".filter-pills")?.addEventListener("click", (event) => {
    const button = event.target instanceof Element ? event.target.closest<HTMLButtonElement>(".filter-pill") : null;
    if (button === null) return;
    const filter = button.dataset["filter"] ?? "all";
    document.querySelectorAll<HTMLButtonElement>(".filter-pill").forEach((pill) => {
      pill.setAttribute("aria-pressed", String(pill === button));
    });
    document.querySelectorAll<HTMLElement>(".product").forEach((card) => {
      const category = card.dataset["category"] ?? "";
      card.hidden = filter !== "all" && category !== filter;
    });
  });

  // Add to bag
  document.querySelector(".catalog-grid")?.addEventListener("click", (event) => {
    const button = event.target instanceof Element ? event.target.closest<HTMLButtonElement>("button.add") : null;
    if (button === null) return;
    const sku = button.dataset["sku"];
    const name = button.dataset["name"];
    const priceRaw = button.dataset["price"];
    const price = priceRaw !== undefined ? Number(priceRaw) : Number.NaN;
    if (sku === undefined || name === undefined || !Number.isFinite(price)) return;
    addLine(sku, name, price);
    bagStatus.textContent = `${name} added to your bag.`;
    showToast(`${name} added to bag.`);
    const hiddenLabel = button.querySelector("span.visually-hidden");
    const firstNode = button.firstChild;
    const prevText = firstNode?.nodeType === Node.TEXT_NODE ? (firstNode.textContent ?? "Add to bag") : "Add to bag";
    if (firstNode?.nodeType === Node.TEXT_NODE) {
      firstNode.textContent = "Added ✓";
    } else {
      button.textContent = "Added ✓";
    }
    window.setTimeout(() => {
      if (firstNode?.nodeType === Node.TEXT_NODE && button.contains(firstNode)) {
        firstNode.textContent = prevText;
      } else {
        button.textContent = prevText;
        if (hiddenLabel !== null) button.append(hiddenLabel);
      }
    }, 900);
  });

  // Bag quantity controls
  document.querySelector("#bag")?.addEventListener("click", (event) => {
    const btn = event.target instanceof Element ? event.target.closest<HTMLButtonElement>("button[data-bag-action]") : null;
    if (btn === null) return;
    const sku = btn.dataset["sku"];
    const action = btn.dataset["bagAction"];
    if (sku === undefined || action === undefined) return;
    if (action === "inc") updateLineQty(sku, 1);
    else if (action === "dec") updateLineQty(sku, -1);
    else if (action === "remove") removeLine(sku);
  });

  document.querySelector("#clear-bag")?.addEventListener("click", () => {
    writeLines(BAG_KEY, []);
    renderBag();
    updateCount();
    showToast("Bag cleared.");
  });

  document.querySelector("#place")?.addEventListener("click", () => {
    void placeOrder();
  });

  document.querySelector("#reload-orders")?.addEventListener("click", () => {
    void renderOrders();
  });

  document.querySelector("#orders-stepup-btn")?.addEventListener("click", () => {
    void triggerStepUp();
  });

  // Account & My Account actions
  document.querySelector("#refresh-user-btn")?.addEventListener("click", () => {
    if (client !== null) void refreshProfile(client);
  });

  document.querySelector("#force-refresh-btn")?.addEventListener("click", () => {
    if (client !== null) void rotateRefreshToken(client);
  });

  document.querySelector("#stepup-btn")?.addEventListener("click", () => {
    void triggerStepUp();
  });

  showEmptyProfile.addEventListener("change", () => {
    paintProfile(cachedProfile);
  });

  document.querySelector("#discover-passkeys-btn")?.addEventListener("click", () => {
    if (client !== null) void discoverPasskeys(client);
  });

  document.querySelector("#enable-my-account-cta")?.addEventListener("click", () => {
    const cfg = activeConfig ?? readConfig();
    if (cfg === null) {
      openSetupDialog();
      return;
    }
    const next: AppConfig = { ...cfg, enableMyAccount: true };
    applyConfigToForm(next);
    persistConfig(next);
    void triggerSignIn();
  });

  document.querySelector("#profile-edit-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void saveMyAccountProfile(client);
  });

  document.querySelector("#load-ma-profile-btn")?.addEventListener("click", () => {
    if (client !== null) void loadMyAccountProfile(client);
  });

  document.querySelector("#load-methods-btn")?.addEventListener("click", () => {
    if (client !== null) void loadMyAccountMethods(client);
  });

  document.querySelector("#totp-start")?.addEventListener("click", () => {
    if (client !== null) void startTotpEnrollment(client);
  });

  document.querySelector("#totp-confirm")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void confirmTotpEnrollment(client);
  });

  document.querySelector("#recovery-codes-btn")?.addEventListener("click", () => {
    if (client !== null) void generateRecoveryCodes(client);
  });

  document.querySelector("#password-change-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void submitPasswordChange(client);
  });

  document.querySelector("#load-sessions-btn")?.addEventListener("click", () => {
    if (client !== null) void loadMyAccountSessions(client);
  });

  document.querySelector("#revoke-other-sessions-btn")?.addEventListener("click", () => {
    if (client !== null) void revokeOtherMyAccountSessions(client);
  });

  document.querySelector("#load-apps-btn")?.addEventListener("click", () => {
    if (client !== null) void loadMyAccountAppsAndIdentities(client);
  });

  document.querySelector("#export-data-btn")?.addEventListener("click", () => {
    if (client !== null) void exportMyAccountData(client);
  });

  document.querySelector("#delete-account-btn")?.addEventListener("click", () => {
    if (client !== null) void deleteMyAccount(client);
  });

  document.querySelector("#email-change-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void startEmailChangeFlow(client);
  });

  document.querySelector("#email-verify-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void verifyEmailChangeFlow(client);
  });

  document.querySelector("#phone-change-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void startPhoneChangeFlow(client);
  });

  document.querySelector("#phone-verify-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void verifyPhoneChangeFlow(client);
  });

  document.querySelector("#passkey-enroll-btn")?.addEventListener("click", () => {
    if (client !== null) void enrollPasskeyFlow(client);
  });

  document.querySelector("#email-factor-start-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void startEmailFactorFlow(client);
  });

  document.querySelector("#email-factor-verify-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void verifyEmailFactorFlow(client);
  });

  document.querySelector("#sms-factor-start-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void startSmsFactorFlow(client);
  });

  document.querySelector("#sms-factor-verify-form")?.addEventListener("submit", (event) => {
    event.preventDefault();
    if (client !== null) void verifySmsFactorFlow(client);
  });

  document.querySelector("#ma-methods-list")?.addEventListener("click", (event) => {
    const btn = event.target instanceof Element ? event.target.closest<HTMLButtonElement>("button[data-method-action]") : null;
    if (btn === null || client === null) return;
    const id = btn.dataset["id"];
    const action = btn.dataset["methodAction"];
    if (id === undefined || action === undefined) return;
    if (action === "rename") void renameAuthMethod(client, id);
    else if (action === "delete") void deleteAuthMethod(client, id);
  });

  document.querySelector("#ma-sessions-list")?.addEventListener("click", (event) => {
    const btn = event.target instanceof Element ? event.target.closest<HTMLButtonElement>("button[data-session-id]") : null;
    if (btn === null || client === null) return;
    const id = btn.dataset["sessionId"];
    if (id !== undefined) void revokeSingleSession(client, id);
  });

  document.querySelector("#ma-consents-list")?.addEventListener("click", (event) => {
    const btn = event.target instanceof Element ? event.target.closest<HTMLButtonElement>("button[data-consent-id]") : null;
    if (btn === null || client === null) return;
    const id = btn.dataset["consentId"];
    if (id !== undefined) void revokeSingleConsent(client, id);
  });

  document.querySelector("#ma-identities-list")?.addEventListener("click", (event) => {
    const btn = event.target instanceof Element ? event.target.closest<HTMLButtonElement>("button[data-identity-id]") : null;
    if (btn === null || client === null) return;
    const id = btn.dataset["identityId"];
    if (id !== undefined) void unlinkSingleIdentity(client, id);
  });

  // Sign out buttons
  for (const selector of ["#sign-out", "#drawer-sign-out", "#account-signout-btn"]) {
    document.querySelector(selector)?.addEventListener("click", () => {
      void triggerSignOut();
    });
  }

  // Tenant setup openers
  tenantPill.addEventListener("click", openSetupDialog);
  document.querySelector("#badge-setup-btn")?.addEventListener("click", openSetupDialog);
  document.querySelector("#drawer-tenant-btn")?.addEventListener("click", () => {
    closeDrawer();
    openSetupDialog();
  });

  // Theme toggles
  themeToggle.addEventListener("click", cycleTheme);
  drawerThemeBtn.addEventListener("click", cycleTheme);

  // Alert & SSO banner
  alertDismissBtn.addEventListener("click", () => {
    globalAlert.hidden = true;
    alertActionHandler = null;
  });

  alertActionBtn.addEventListener("click", () => {
    alertActionHandler?.();
  });

  ssoResumeBtn.addEventListener("click", () => {
    sessionStorage.removeItem(SSO_CHECKED_TAB_KEY);
    if (client !== null) {
      void client.checkSession({ appState: currentAppPath() }).catch(() => {
        void triggerSignIn();
      });
    }
  });
}

function navigateToView(view: View): void {
  const nextHash = `#${view}`;
  if (location.hash !== nextHash) {
    history.pushState(null, "", nextHash);
  }
  showView(view, true);
}

function showView(view: View, moveFocus: boolean): void {
  for (const name of ["shop", "orders", "account"] as const) {
    const section = document.querySelector(`#${name}`);
    if (section instanceof HTMLElement) section.hidden = name !== view;
  }
  document.querySelectorAll<HTMLAnchorElement>("a[data-view]").forEach((link) => {
    if (link.dataset["view"] === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  heading.textContent = TITLES[view];
  document.title = `${TITLES[view]} · Marlow`;
  if (moveFocus) heading.focus();
  if (view === "orders") void renderOrders();
  if (view === "account") {
    if (client !== null) void renderAccount(client, client.getSnapshot());
    else showAccountState("guest");
  } else {
    stopExpiryCountdown();
  }
}

async function triggerSignIn(): Promise<void> {
  const config = activeConfig ?? readConfig();
  if (config === null || !isValidConfig(config)) {
    openSetupDialog();
    return;
  }
  globalAlert.hidden = true;
  setSigningIn(true);
  try {
    if (client === null) mountClient(config, false);
    const auth = client;
    if (auth === null) return;
    await auth.startLogin({
      appState: currentAppPath(),
      ...(config.organization.length > 0 ? { organization: config.organization } : {}),
      ...(config.jarm ? { responseMode: "query.jwt" } : {}),
    });
  } catch (error) {
    setSigningIn(false);
    showGlobalError(error, {
      title: "Unable to open VerifyX sign-in",
      actionLabel: "Tenant setup",
      onAction: () => openSetupDialog(),
    });
  }
}

async function triggerStepUp(): Promise<void> {
  if (client === null || activeConfig === null) {
    openSetupDialog();
    return;
  }
  try {
    await client.stepUp({
      appState: currentAppPath(),
      scope: activeConfig.scope,
      ...(activeConfig.organization.length > 0 ? { organization: activeConfig.organization } : {}),
    });
  } catch (error) {
    showGlobalError(error, { title: "Step-up sign-in failed" });
  }
}

async function triggerSignOut(): Promise<void> {
  if (client === null) return;
  const returnTo = activeConfig?.redirectUri ?? fields.redirect.value.trim();
  localStorage.removeItem(SSO_ACTIVE_KEY);
  sessionStorage.removeItem(SSO_CHECKED_TAB_KEY);
  ssoSyncBanner.hidden = true;
  try {
    await client.logout({ returnTo });
    showToast("Signed out.");
  } catch (error) {
    showGlobalError(error, { title: "Sign-out failed" });
  }
}

/* ==========================================================================
   Tenant Setup Modal (light-dismiss-a-dialog + accessible-error-announcement)
   ========================================================================== */

function initSetupDialog(): void {
  setupClose.addEventListener("click", () => setupDialog.close());

  // Mandatory light-dismiss fallback for browsers without <dialog closedby="any">
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    setupDialog.addEventListener("click", (event) => {
      if (event.target !== setupDialog) return;
      const rect = setupDialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) setupDialog.close();
    });
  }

  document.querySelector("#copy-redirect-btn")?.addEventListener("click", () => {
    void copyPlain(fields.redirect.value.trim(), "Redirect URI copied.");
  });

  document.querySelector("#save-only-btn")?.addEventListener("click", () => {
    const config = validateAndReadSetup();
    if (config === null) return;
    persistConfig(config);
    setupDialog.close();
    showToast("Tenant settings saved.");
  });

  document.querySelector("#reset-config-btn")?.addEventListener("click", () => {
    localStorage.removeItem(CONFIG_KEY);
    localStorage.removeItem(SSO_ACTIVE_KEY);
    sessionStorage.removeItem(SSO_CHECKED_TAB_KEY);
    client?.destroy();
    client = null;
    activeConfig = null;
    form.reset();
    fields.redirect.value = defaultRedirectUri();
    fields.scope.value = "openid profile email offline_access";
    applyEnvDefaultsToForm();
    updateConnectionUi(null);
    paintSnapshotState(null, { status: "anonymous", user: null, error: null });
    showToast("Tenant settings cleared.");
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const config = validateAndReadSetup();
    if (config === null) return;
    persistConfig(config);
    setupDialog.close();
    void triggerSignIn();
  });
}

function openSetupDialog(): void {
  if (!setupDialog.open) {
    setupDialog.showModal();
  }
  fields.issuer.focus();
}

function validateAndReadSetup(): AppConfig | null {
  validateFieldCustom(fields.issuer);
  validateFieldCustom(fields.scope);
  validateFieldCustom(fields.organization);
  if (!form.checkValidity()) {
    const controls = Array.from(form.querySelectorAll<HTMLInputElement>("input"));
    let firstInvalid: HTMLInputElement | null = null;
    for (const control of controls) {
      if (!control.validity.valid) {
        control.dispatchEvent(new Event("invalid", { cancelable: true }));
        if (firstInvalid === null) firstInvalid = control;
      }
    }
    if (firstInvalid !== null) {
      const details = firstInvalid.closest("details");
      if (details instanceof HTMLDetailsElement) details.open = true;
      firstInvalid.focus();
    }
    return null;
  }
  return configFromForm();
}

function validateFieldCustom(input: HTMLInputElement): void {
  input.setCustomValidity("");
  const val = input.value.trim();
  if (input === fields.issuer && val.length > 0) {
    try {
      const url = new URL(val);
      const local = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "::1" || url.hostname === "[::1]";
      if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) {
        input.setCustomValidity("Issuer must use https:// (or http://localhost).");
      }
    } catch {
      input.setCustomValidity("Enter a valid issuer URL.");
    }
  } else if (input === fields.scope && val.length > 0) {
    const parts = val.split(/\s+/).filter((p) => p.length > 0);
    if (!parts.includes("openid")) {
      input.setCustomValidity("Include openid in scopes.");
    }
  } else if (input === fields.organization && val.length > 0 && /\s/.test(val)) {
    input.setCustomValidity("Organization cannot contain spaces.");
  }
}

function persistConfig(config: AppConfig): void {
  localStorage.setItem(CONFIG_KEY, JSON.stringify(config));
  updateConnectionUi(config);
  mountClient(config, false);
  syncChannel?.postMessage({ type: "config-updated" });
}

function initAccessibleFormValidation(): void {
  const announcer = document.createElement("div");
  announcer.setAttribute("aria-live", "polite");
  announcer.classList.add("visually-hidden");
  document.body.append(announcer);

  let announceTimer: number | undefined;
  let announcedField: HTMLInputElement | null = null;
  const flagged = new WeakSet<HTMLInputElement>();
  const announced = new WeakSet<HTMLInputElement>();
  const dirtyFallback = new WeakMap<HTMLInputElement, { hasInteracted: boolean; hasBlurred: boolean }>();
  const supportsUserInvalid = CSS.supports("selector(:user-invalid)");

  const linkError = (el: HTMLInputElement, shown: boolean): void => {
    const errorId = el.dataset["error"];
    if (errorId === undefined) return;
    const ids = (el.getAttribute("aria-describedby") ?? "")
      .split(/\s+/)
      .filter((id) => id.length > 0 && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length > 0) el.setAttribute("aria-describedby", ids.join(" "));
    else el.removeAttribute("aria-describedby");
  };

  const announceError = (el: HTMLInputElement): void => {
    const errorId = el.dataset["error"];
    if (errorId === undefined) return;
    const errorNode = document.getElementById(errorId);
    if (errorNode === null) return;
    const labelText = el.labels?.[0]?.textContent?.replace(/\*/g, "").trim() ?? "";
    const prefix = labelText.length > 0 ? `${labelText}: ` : "";
    window.clearTimeout(announceTimer);
    announcer.textContent = "";
    announcedField = el;
    announceTimer = window.setTimeout(() => {
      announcer.textContent = `${prefix}${errorNode.textContent?.trim() ?? ""}`;
    }, 500);
  };

  const isFieldUserInvalid = (el: HTMLInputElement): boolean => {
    if (supportsUserInvalid) return el.matches(":user-invalid");
    const state = dirtyFallback.get(el);
    return state !== undefined && state.hasBlurred && !el.validity.valid;
  };

  const syncAria = (el: EventTarget | null, announce = false): void => {
    if (!(el instanceof HTMLInputElement)) return;
    validateFieldCustom(el);
    const invalid = isFieldUserInvalid(el);
    if (!supportsUserInvalid) {
      el.classList.toggle("user-invalid-fallback", invalid);
    }
    if (invalid) {
      if (announce && !announced.has(el)) {
        announceError(el);
        announced.add(el);
      }
      el.setAttribute("aria-invalid", "true");
      linkError(el, true);
      flagged.add(el);
    } else if (flagged.has(el) || el.getAttribute("aria-invalid") !== "true") {
      el.setAttribute("aria-invalid", "false");
      linkError(el, false);
      flagged.delete(el);
      announced.delete(el);
      if (announcedField === el) {
        window.clearTimeout(announceTimer);
        announcer.textContent = "";
      }
    }
  };

  form.querySelectorAll<HTMLInputElement>("input").forEach((el) => {
    if (el.type !== "radio") el.setAttribute("aria-invalid", "false");
  });

  form.addEventListener(
    "blur",
    (e) => {
      if (e.target instanceof HTMLInputElement && !supportsUserInvalid) {
        const state = dirtyFallback.get(e.target) ?? { hasInteracted: false, hasBlurred: false };
        state.hasBlurred = true;
        dirtyFallback.set(e.target, state);
      }
      syncAria(e.target, true);
    },
    true,
  );

  form.addEventListener("input", (e) => {
    if (e.target instanceof HTMLInputElement) {
      if (!supportsUserInvalid) {
        const state = dirtyFallback.get(e.target) ?? { hasInteracted: false, hasBlurred: false };
        state.hasInteracted = true;
        dirtyFallback.set(e.target, state);
      }
      if (e.target.hasAttribute("aria-invalid")) syncAria(e.target);
    }
  });

  form.addEventListener("change", (e) => syncAria(e.target, true), true);

  form.addEventListener(
    "invalid",
    (e) => {
      if (e.target instanceof HTMLInputElement) {
        if (!supportsUserInvalid) {
          dirtyFallback.set(e.target, { hasInteracted: true, hasBlurred: true });
        }
        announced.add(e.target);
        syncAria(e.target);
      }
    },
    true,
  );

  form.addEventListener(
    "reset",
    () => {
      window.setTimeout(() => {
        form.querySelectorAll<HTMLInputElement>("input").forEach((el) => {
          dirtyFallback.delete(el);
          el.classList.remove("user-invalid-fallback");
          el.setCustomValidity("");
          if (el.type !== "radio") syncAria(el);
        });
      });
    },
    true,
  );
}

/* ==========================================================================
   Mobile Navigation Drawer (modern-web-guidance: navigation-drawer)
   ========================================================================== */

function openDrawer(): void {
  void (async () => {
    mobileDrawer.showModal();
    if (!CSS.supports("scroll-initial-target", "nearest")) {
      drawerScroller.scrollTo({ left: drawerScroller.offsetWidth, behavior: "instant" });
      await new Promise<void>((resolve) =>
        requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
      );
    }
    drawerScroller.scrollTo({ left: 0, behavior: "auto" });
  })();
}

function closeDrawer(): void {
  if (!mobileDrawer.open) return;
  drawerScroller.scrollTo({ left: drawerScroller.offsetWidth, behavior: "auto" });
}

function initMobileDrawer(): void {
  drawerOpenBtn.addEventListener("click", openDrawer);
  drawerCloseBtn.addEventListener("click", closeDrawer);

  mobileDrawer.addEventListener("click", (event) => {
    if (event.target instanceof Node && !drawerSheet.contains(event.target)) {
      closeDrawer();
    }
  });

  mobileDrawer.addEventListener("cancel", (event) => {
    if (event.cancelable) {
      event.preventDefault();
      closeDrawer();
    }
  });

  if (!CSS.supports("animation-timeline: scroll()")) {
    drawerScroller.addEventListener("scroll", () => {
      const width = drawerSheet.offsetWidth;
      if (width > 0) {
        const ratio = Math.max(0, Math.min(1, 1 - drawerScroller.scrollLeft / width));
        mobileDrawer.style.setProperty("--drawer-backdrop", String(ratio));
      }
    });
  }

  const visibleThreshold = Math.max(0.001, 1 / Math.max(window.innerWidth, 320));
  const observer = new IntersectionObserver(
    (entries) => {
      const entry = entries.at(-1);
      if (entry === undefined) return;
      if (entry.intersectionRatio < visibleThreshold && mobileDrawer.open) {
        mobileDrawer.close();
        drawerOpenBtn.setAttribute("aria-expanded", "false");
      } else if (entry.intersectionRatio >= 0.99 && mobileDrawer.open) {
        drawerOpenBtn.setAttribute("aria-expanded", "true");
      }
    },
    { root: mobileDrawer, threshold: [visibleThreshold, 1] },
  );
  observer.observe(drawerSheet);
}

/* ==========================================================================
   Orders & Bag
   ========================================================================== */

function renderBag(): void {
  const bag = readLines(BAG_KEY);
  const list = requiredElement<HTMLElement>("#bag");
  const empty = requiredElement<HTMLElement>("#bag-empty");
  const summary = requiredElement<HTMLElement>("#bag-summary");
  const clearBtn = requiredElement<HTMLButtonElement>("#clear-bag");
  const subtotalEl = requiredElement<HTMLElement>("#bag-subtotal");
  const placeBtn = requiredElement<HTMLButtonElement>("#place");
  const signInCta = requiredElement<HTMLButtonElement>("#orders-signin-cta");

  list.replaceChildren();
  empty.hidden = bag.length > 0;
  summary.hidden = bag.length === 0;
  clearBtn.hidden = bag.length === 0;

  let subtotal = 0;
  for (const line of bag) {
    subtotal += line.price * line.qty;
    const item = document.createElement("li");

    const meta = document.createElement("div");
    meta.className = "bag-item-meta";
    const title = document.createElement("strong");
    title.textContent = line.name;
    const unit = document.createElement("span");
    unit.className = "hint";
    unit.textContent = `$${line.price} each`;
    meta.append(title, unit);

    const controls = document.createElement("div");
    controls.className = "bag-item-controls";

    const dec = document.createElement("button");
    dec.type = "button";
    dec.className = "qty-btn";
    dec.dataset["bagAction"] = "dec";
    dec.dataset["sku"] = line.sku;
    dec.setAttribute("aria-label", `Decrease quantity of ${line.name}`);
    dec.textContent = "−";

    const qty = document.createElement("span");
    qty.className = "qty-val";
    qty.textContent = String(line.qty);

    const inc = document.createElement("button");
    inc.type = "button";
    inc.className = "qty-btn";
    inc.dataset["bagAction"] = "inc";
    inc.dataset["sku"] = line.sku;
    inc.setAttribute("aria-label", `Increase quantity of ${line.name}`);
    inc.textContent = "+";

    const lineTotal = document.createElement("strong");
    lineTotal.textContent = `$${line.price * line.qty}`;

    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "quiet small-btn";
    remove.dataset["bagAction"] = "remove";
    remove.dataset["sku"] = line.sku;
    remove.textContent = "Remove";

    controls.append(dec, qty, inc, lineTotal, remove);
    item.append(meta, controls);
    list.append(item);
  }

  subtotalEl.textContent = `$${subtotal}`;
  const isAuthed = client?.getSnapshot().status === "authenticated";
  placeBtn.hidden = !isAuthed;
  signInCta.hidden = isAuthed;
}

async function renderOrders(): Promise<void> {
  renderBag();
  const loading = requiredElement<HTMLElement>("#orders-loading");
  const guest = requiredElement<HTMLElement>("#orders-guest");
  const member = requiredElement<HTMLElement>("#orders-member");
  const reloadBtn = requiredElement<HTMLButtonElement>("#reload-orders");
  const telemetry = requiredElement<HTMLElement>("#api-telemetry");
  const rawBox = requiredElement<HTMLElement>("#orders-raw");
  const stepUpWrap = requiredElement<HTMLElement>("#orders-stepup-wrap");
  const note = requiredElement<HTMLElement>("#orders-note");

  const status = client?.getSnapshot().status ?? "anonymous";
  loading.hidden = status !== "loading";
  guest.hidden = status !== "anonymous";
  member.hidden = status !== "authenticated";
  reloadBtn.hidden = status !== "authenticated" || apiTargetUrl().length === 0;
  stepUpWrap.hidden = true;
  rawBox.hidden = true;
  telemetry.hidden = true;

  if (status !== "authenticated" || client === null) return;

  paintPlacedLines("#placed", readLines(PLACED_KEY), "#placed-empty");

  const apiUrl = apiTargetUrl();
  if (apiUrl.length === 0) {
    note.textContent = "Showing local orders. Add an API resource in Tenant setup to query a protected endpoint.";
    return;
  }

  note.textContent = `Querying ${apiUrl} via grant handle…`;
  const startMs = performance.now();
  try {
    const grant = await client.getGrant({ resource: activeConfig?.resource || undefined });
    const response = await client.fetch(apiUrl);
    const elapsedMs = Math.round(performance.now() - startMs);
    telemetry.hidden = false;
    telemetry.replaceChildren(
      badge(`HTTP ${response.status}`, response.ok),
      badge(`${elapsedMs} ms`, true),
      badge(`aud: ${grant.audience}`, true),
    );
    if (!response.ok) {
      if (response.status === 403) stepUpWrap.hidden = false;
      throw new Error(`The shop API returned HTTP ${response.status}.`);
    }
    const json: unknown = await response.json();
    const lines = linesFromJson(json);
    if (lines !== null) {
      const list = requiredElement<HTMLElement>("#placed");
      const empty = requiredElement<HTMLElement>("#placed-empty");
      empty.hidden = lines.length > 0;
      list.replaceChildren();
      for (const line of lines) {
        list.append(simpleLineItem(line.name, `$${line.price}`));
      }
      note.textContent = lines.length === 0 ? "The shop API returned no orders." : "Orders loaded from your protected API.";
    } else {
      rawBox.hidden = false;
      rawBox.textContent = JSON.stringify(json, null, 2);
      note.textContent = "Protected API response received.";
    }
  } catch (error) {
    if (error instanceof AuthError && error.code === "insufficient_scope") {
      stepUpWrap.hidden = false;
    }
    note.textContent = errorMessage(error);
  }
}

function apiTargetUrl(): string {
  const envApi = import.meta.env.VITE_VERIFYX_API?.trim() ?? "";
  if (envApi.length > 0) return envApi;
  return activeConfig?.resource ?? "";
}

async function placeOrder(): Promise<void> {
  if (client?.getSnapshot().status !== "authenticated") {
    navigateToView("account");
    return;
  }
  const bag = readLines(BAG_KEY);
  if (bag.length === 0) return;
  const placed = readLines(PLACED_KEY);
  writeLines(PLACED_KEY, [...bag, ...placed]);
  writeLines(BAG_KEY, []);
  updateCount();
  await renderOrders();
  text("#orders-note", "Order placed.");
  showToast("Order placed.");
}

/* ==========================================================================
   Account & Token Inspector
   ========================================================================== */

function showAccountState(state: "loading" | "guest" | "member"): void {
  requiredElement<HTMLElement>("#account-loading").hidden = state !== "loading";
  requiredElement<HTMLElement>("#account-guest").hidden = state !== "guest";
  requiredElement<HTMLElement>("#account-member").hidden = state !== "member";
  if (state !== "member") stopExpiryCountdown();
}

async function renderAccount(auth: AuthClient, snapshot: SessionSnapshot): Promise<void> {
  const generation = ++accountGeneration;
  if (snapshot.status === "loading") {
    showAccountState("loading");
    return;
  }
  if (snapshot.status !== "authenticated") {
    showAccountState("guest");
    return;
  }
  showAccountState("member");
  const user = snapshot.user;
  paintIdentity(user?.name ?? user?.email ?? "Member", user?.email ?? "", user?.picture, user?.emailVerified);
  if (cachedProfile === null) cachedProfile = user;
  paintProfile(cachedProfile);
  paintHostedLinks(auth);
  paintScopeChips(auth);
  text("#meta-storage", activeConfig?.storage === "session" ? "This tab (sessionTokenCache)" : "Memory + Web Worker vault");
  text("#account-note", "");
  if (activeConfig?.enableMyAccount === true) {
    requiredElement<HTMLElement>("#my-account-callout").hidden = true;
    const subKey = snapshot.user?.sub ?? "member";
    if (myAccountLoadedForSub !== subKey) {
      myAccountLoadedForSub = subKey;
      void loadMyAccountProfile(auth);
    }
  } else {
    showMyAccountCallout(
      "My Account API is optional and disabled in settings",
      "Enable \"My Account self-service API\" in Tenant setup to test /me/v1 profile edits, MFA, sessions, and GDPR export.",
    );
  }

  const primaryAudience = activeConfig?.resource || (activeConfig?.enableMyAccount ? myAccountAudience(activeConfig.issuer) : undefined);
  const [tokensResult, grantResult, profileResult] = await Promise.allSettled([
    auth.getTokens(),
    auth.getGrant({ resource: primaryAudience }),
    auth.fetchUser(),
  ]);
  if (generation !== accountGeneration || client !== auth) return;

  if (tokensResult.status === "fulfilled") {
    paintTokens(tokensResult.value);
  } else {
    text("#account-note", errorMessage(tokensResult.reason));
  }

  if (grantResult.status === "fulfilled") {
    const grant = grantResult.value;
    text("#meta-audience", grant.audience);
    startExpiryCountdown(grant.expiresAt);
    paintScopeChips(auth);
  }

  if (profileResult.status === "fulfilled") {
    const profile = profileResult.value;
    cachedProfile = profile;
    paintIdentity(
      profile.name ?? profile.email ?? snapshot.user?.name ?? "Member",
      profile.email ?? snapshot.user?.email ?? "",
      profile.picture ?? snapshot.user?.picture,
      profile.emailVerified ?? snapshot.user?.emailVerified,
    );
    paintProfile(profile);
  } else if (tokensResult.status === "fulfilled") {
    text("#account-note", errorMessage(profileResult.reason));
  }
}

async function refreshProfile(auth: AuthClient): Promise<void> {
  try {
    const profile = await auth.fetchUser();
    cachedProfile = profile;
    paintProfile(profile);
    showToast("Profile refreshed from UserInfo.");
  } catch (error) {
    showGlobalError(error, { title: "UserInfo request failed" });
  }
}

async function rotateRefreshToken(auth: AuthClient): Promise<void> {
  const audience = activeConfig?.resource || (activeConfig?.enableMyAccount ? myAccountAudience(activeConfig.issuer) : undefined);
  suppressNextAccountRender = true;
  try {
    const before = await auth.getTokens();
    const prevJti = typeof before.accessClaims["jti"] === "string" ? before.accessClaims["jti"] : "unknown";
    const grant = await auth.getGrant({ resource: audience, forceRefresh: true });
    await Promise.resolve();
    const after = await auth.getTokens();
    paintTokens(after);
    startExpiryCountdown(grant.expiresAt);
    const nextJti = typeof after.accessClaims["jti"] === "string" ? after.accessClaims["jti"] : "unknown";
    text("#account-note", `Refresh token rotated cleanly (jti ${prevJti} -> ${nextJti}).`);
    showToast("Refresh token rotated.");
  } catch (error) {
    showGlobalError(error, { title: "Refresh token rotation failed" });
  } finally {
    await Promise.resolve();
    suppressNextAccountRender = false;
  }
}

function paintScopeChips(auth: AuthClient): void {
  const container = requiredElement<HTMLElement>("#scope-chips");
  container.replaceChildren();
  const scopeSource = activeConfig !== null ? effectiveScopes(activeConfig) : fields.scope.value;
  const scopes = scopeSource.split(/\s+/).filter((s) => s.length > 0);
  const myAccAud = activeConfig !== null ? myAccountAudience(activeConfig.issuer) : undefined;
  for (const scope of scopes) {
    const resourceOpt =
      scope.startsWith("account:") && activeConfig?.enableMyAccount && myAccAud !== undefined
        ? { resource: myAccAud }
        : activeConfig !== null && activeConfig.resource.length > 0
          ? { resource: activeConfig.resource }
          : undefined;
    const granted = auth.hasScope(scope, resourceOpt);
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.dataset["granted"] = String(granted);
    chip.textContent = granted ? `✓ ${scope}` : `✕ ${scope}`;
    container.append(chip);
  }
}

/* ==========================================================================
   My Account Workspace (/me/v1 + Hosted Links + Passkey Discovery)
   ========================================================================== */

function initMyAccountTabs(): void {
  const tabs: readonly { readonly id: MyAccountTab; readonly btn: string; readonly panel: string }[] = [
    { id: "profile", btn: "#ma-tab-profile", panel: "#ma-panel-profile" },
    { id: "security", btn: "#ma-tab-security", panel: "#ma-panel-security" },
    { id: "sessions", btn: "#ma-tab-sessions", panel: "#ma-panel-sessions" },
    { id: "apps", btn: "#ma-tab-apps", panel: "#ma-panel-apps" },
    { id: "privacy", btn: "#ma-tab-privacy", panel: "#ma-panel-privacy" },
  ];
  for (const tab of tabs) {
    document.querySelector(tab.btn)?.addEventListener("click", () => {
      activeMyAccountTab = tab.id;
      for (const item of tabs) {
        const selected = item.id === activeMyAccountTab;
        document.querySelector(item.btn)?.setAttribute("aria-selected", String(selected));
        const panel = document.querySelector(item.panel);
        if (panel instanceof HTMLElement) panel.hidden = !selected;
      }
      if (client !== null && client.getSnapshot().status === "authenticated" && activeConfig?.enableMyAccount) {
        if (tab.id === "security") void loadMyAccountMethods(client);
        else if (tab.id === "sessions") void loadMyAccountSessions(client);
        else if (tab.id === "apps") void loadMyAccountAppsAndIdentities(client);
      }
    });
  }
}

function paintHostedLinks(auth: AuthClient): void {
  const map: readonly { readonly id: string; readonly page: "profile" | "passkey" | "security" | "sessions" | "apps" | "email" | "phone" }[] = [
    { id: "#hosted-profile", page: "profile" },
    { id: "#hosted-passkey", page: "passkey" },
    { id: "#hosted-security", page: "security" },
    { id: "#hosted-sessions", page: "sessions" },
    { id: "#hosted-apps", page: "apps" },
    { id: "#hosted-email", page: "email" },
    { id: "#hosted-phone", page: "phone" },
  ];
  for (const entry of map) {
    const link = requiredElement<HTMLAnchorElement>(entry.id);
    try {
      link.href = auth.account.hostedUrl(entry.page);
      link.hidden = false;
    } catch {
      link.hidden = true;
      link.removeAttribute("href");
    }
  }
}

async function discoverPasskeys(auth: AuthClient): Promise<void> {
  const out = requiredElement<HTMLElement>("#passkey-discovery-result");
  out.hidden = false;
  out.textContent = "Querying /.well-known/passkey-endpoints…";
  try {
    const endpoints = await auth.account.passkeyEndpoints();
    out.textContent = `Enroll: ${endpoints.enroll} · Manage: ${endpoints.manage}`;
  } catch (error) {
    out.textContent = errorMessage(error);
  }
}

function showMyAccountCallout(title: string, body: string, hostedUrl?: string): void {
  const box = requiredElement<HTMLElement>("#my-account-callout");
  box.hidden = false;
  text("#my-account-callout-title", title);
  text("#my-account-callout-body", body);
  const fallback = requiredElement<HTMLAnchorElement>("#my-account-hosted-fallback");
  if (hostedUrl !== undefined) {
    fallback.href = hostedUrl;
    fallback.hidden = false;
  } else {
    fallback.hidden = true;
    fallback.removeAttribute("href");
  }
}

function handleMyAccountError(error: unknown): void {
  if (error instanceof AuthError) {
    const fieldSummary =
      error.fields !== undefined
        ? ` (${error.fields.map((f) => `${f.attribute}: ${f.message}`).join("; ")})`
        : "";
    text("#my-account-note", `${errorMessage(error)}${fieldSummary}`);
    if (error.code === "invalid_target" || error.code === "insufficient_scope") {
      showMyAccountCallout(
        "My Account access required",
        `${errorMessage(error)}. Enable My Account API and sign in with a client granted the my-account resource.`,
        error.hostedUrl,
      );
      return;
    }
    if (error.hostedUrl !== undefined) {
      showMyAccountCallout("Use hosted account page", errorMessage(error), error.hostedUrl);
    }
    return;
  }
  text("#my-account-note", errorMessage(error));
}

function renderMyAccountProfile(profile: AccountProfile): void {
  requiredElement<HTMLElement>("#my-account-callout").hidden = true;
  const list = requiredElement<HTMLElement>("#ma-profile-attrs");
  list.replaceChildren();
  for (const attr of profile.attributes) {
    if (attr.name === "given_name") requiredInput("ma-given-name").value = attr.value === null ? "" : String(attr.value);
    else if (attr.name === "family_name") requiredInput("ma-family-name").value = attr.value === null ? "" : String(attr.value);
    else if (attr.name === "locale") requiredInput("ma-locale").value = attr.value === null ? "" : String(attr.value);

    const item = document.createElement("li");
    const left = document.createElement("div");
    left.className = "bag-item-meta";
    const label = document.createElement("strong");
    label.textContent = `${attr.displayName} (${attr.name})`;
    const meta = document.createElement("span");
    meta.className = "hint";
    meta.textContent = `${attr.policy} · source: ${attr.source}${attr.verified === true ? " · verified" : ""}`;
    left.append(label, meta);
    const val = document.createElement("span");
    val.textContent = attr.value === null ? "—" : String(attr.value);
    item.append(left, val);
    list.append(item);
  }
}

async function loadMyAccountProfile(auth: AuthClient): Promise<void> {
  try {
    const profile = await auth.account.getProfile();
    renderMyAccountProfile(profile);
    if (pendingReturnNote.length === 0) {
      text("#my-account-note", `Loaded My Account profile for ${profile.username}.`);
    }
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function saveMyAccountProfile(auth: AuthClient): Promise<void> {
  const givenName = requiredInput("ma-given-name").value.trim();
  const familyName = requiredInput("ma-family-name").value.trim();
  const locale = requiredInput("ma-locale").value.trim();
  const patch: Record<string, string | null> = {
    given_name: givenName.length > 0 ? givenName : null,
    family_name: familyName.length > 0 ? familyName : null,
    locale: locale.length > 0 ? locale : null,
  };
  try {
    const updated = await auth.account.patchProfile(patch);
    renderMyAccountProfile(updated);
    text("#my-account-note", "Profile saved via PATCH /me/v1/profile.");
    showToast("Profile updated.");
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function startEmailChangeFlow(auth: AuthClient): Promise<void> {
  const email = requiredInput("ma-new-email").value.trim();
  if (email.length === 0) {
    text("#my-account-note", "Enter a new email address.");
    return;
  }
  try {
    const res = await auth.account.startEmailChange(email);
    emailChangeChallengeId = res.challengeId;
    requiredElement<HTMLElement>("#email-verify-form").hidden = false;
    text("#my-account-note", `Verification code sent to ${res.emailMasked}.`);
    requiredInput("ma-email-code").focus();
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function verifyEmailChangeFlow(auth: AuthClient): Promise<void> {
  const code = requiredInput("ma-email-code").value.trim();
  if (emailChangeChallengeId.length === 0 || code.length === 0) {
    text("#my-account-note", "Enter the email verification code.");
    return;
  }
  try {
    const res = await auth.account.verifyEmailChange(emailChangeChallengeId, code);
    emailChangeChallengeId = "";
    requiredInput("ma-new-email").value = "";
    requiredInput("ma-email-code").value = "";
    requiredElement<HTMLElement>("#email-verify-form").hidden = true;
    text("#my-account-note", `Email updated to ${res.email} (verified: ${String(res.emailVerified)}).`);
    showToast("Email updated.");
    await loadMyAccountProfile(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function startPhoneChangeFlow(auth: AuthClient): Promise<void> {
  const phone = requiredInput("ma-new-phone").value.trim();
  if (phone.length === 0) {
    text("#my-account-note", "Enter a phone number in E.164 format.");
    return;
  }
  try {
    const res = await auth.account.startPhoneChange(phone);
    phoneChangeChallengeId = res.challengeId;
    requiredElement<HTMLElement>("#phone-verify-form").hidden = false;
    text("#my-account-note", `SMS code sent to ${res.phoneMasked}.`);
    requiredInput("ma-phone-code").focus();
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function verifyPhoneChangeFlow(auth: AuthClient): Promise<void> {
  const code = requiredInput("ma-phone-code").value.trim();
  if (phoneChangeChallengeId.length === 0 || code.length === 0) {
    text("#my-account-note", "Enter the SMS verification code.");
    return;
  }
  try {
    const res = await auth.account.verifyPhoneChange(phoneChangeChallengeId, code);
    phoneChangeChallengeId = "";
    requiredInput("ma-new-phone").value = "";
    requiredInput("ma-phone-code").value = "";
    requiredElement<HTMLElement>("#phone-verify-form").hidden = true;
    text("#my-account-note", `Phone updated to ${res.phoneNumber} (verified: ${String(res.phoneNumberVerified)}).`);
    showToast("Phone updated.");
    await loadMyAccountProfile(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function enrollPasskeyFlow(auth: AuthClient): Promise<void> {
  if (typeof navigator.credentials?.create !== "function" || typeof PublicKeyCredential === "undefined") {
    text("#my-account-note", "WebAuthn passkeys are not supported in this browser.");
    return;
  }
  try {
    const started = await auth.account.startPasskey();
    const publicKey = webAuthnCreationOptions(started.options);
    const created = await navigator.credentials.create({ publicKey });
    if (!(created instanceof PublicKeyCredential) || !(created.response instanceof AuthenticatorAttestationResponse)) {
      throw new Error("Passkey creation did not return an attestation response.");
    }
    const attestationResponse = {
      id: created.id,
      rawId: bytesToBase64Url(new Uint8Array(created.rawId)),
      type: created.type,
      response: {
        clientDataJSON: bytesToBase64Url(new Uint8Array(created.response.clientDataJSON)),
        attestationObject: bytesToBase64Url(new Uint8Array(created.response.attestationObject)),
      },
    };
    await auth.account.verifyPasskey({ challengeId: started.challengeId, attestationResponse });
    text("#my-account-note", "Passkey enrolled.");
    showToast("Passkey added.");
    await loadMyAccountMethods(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function startEmailFactorFlow(auth: AuthClient): Promise<void> {
  const email = requiredInput("ma-factor-email").value.trim();
  try {
    const res = await auth.account.startEmailFactor(email.length > 0 ? email : undefined);
    emailFactorChallengeId = res.challengeId;
    requiredElement<HTMLElement>("#email-factor-verify-form").hidden = false;
    text("#my-account-note", `Email MFA code sent to ${res.destinationMasked}.`);
    requiredInput("ma-factor-email-code").focus();
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function verifyEmailFactorFlow(auth: AuthClient): Promise<void> {
  const code = requiredInput("ma-factor-email-code").value.trim();
  if (emailFactorChallengeId.length === 0 || code.length === 0) {
    text("#my-account-note", "Enter the Email MFA code.");
    return;
  }
  try {
    await auth.account.verifyEmailFactor({ challengeId: emailFactorChallengeId, code });
    emailFactorChallengeId = "";
    requiredInput("ma-factor-email").value = "";
    requiredInput("ma-factor-email-code").value = "";
    requiredElement<HTMLElement>("#email-factor-verify-form").hidden = true;
    text("#my-account-note", "Email MFA factor enrolled.");
    showToast("Email MFA enabled.");
    await loadMyAccountMethods(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function startSmsFactorFlow(auth: AuthClient): Promise<void> {
  const phone = requiredInput("ma-factor-sms").value.trim();
  try {
    const res = await auth.account.startSmsFactor(phone.length > 0 ? phone : undefined);
    smsFactorChallengeId = res.challengeId;
    requiredElement<HTMLElement>("#sms-factor-verify-form").hidden = false;
    text("#my-account-note", `SMS MFA code sent to ${res.phoneMasked}.`);
    requiredInput("ma-factor-sms-code").focus();
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function verifySmsFactorFlow(auth: AuthClient): Promise<void> {
  const code = requiredInput("ma-factor-sms-code").value.trim();
  if (smsFactorChallengeId.length === 0 || code.length === 0) {
    text("#my-account-note", "Enter the SMS MFA code.");
    return;
  }
  try {
    await auth.account.verifySmsFactor({ challengeId: smsFactorChallengeId, code });
    smsFactorChallengeId = "";
    requiredInput("ma-factor-sms").value = "";
    requiredInput("ma-factor-sms-code").value = "";
    requiredElement<HTMLElement>("#sms-factor-verify-form").hidden = true;
    text("#my-account-note", "SMS MFA factor enrolled.");
    showToast("SMS MFA enabled.");
    await loadMyAccountMethods(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

function webAuthnCreationOptions(raw: Readonly<Record<string, unknown>>): PublicKeyCredentialCreationOptions {
  const challengeRaw = raw["challenge"];
  if (typeof challengeRaw !== "string") throw new Error("Passkey challenge missing.");
  const userObj = raw["user"];
  if (typeof userObj !== "object" || userObj === null || Array.isArray(userObj)) {
    throw new Error("Passkey user descriptor missing.");
  }
  const userRecord = userObj as Record<string, unknown>;
  const userIdRaw = userRecord["id"];
  const userName = userRecord["name"];
  const userDisplayName = userRecord["displayName"];
  if (typeof userIdRaw !== "string" || typeof userName !== "string") {
    throw new Error("Passkey user fields invalid.");
  }
  const rpObj = raw["rp"];
  const rpRecord = typeof rpObj === "object" && rpObj !== null ? (rpObj as Record<string, unknown>) : {};
  const rpName = typeof rpRecord["name"] === "string" ? rpRecord["name"] : "VerifyX";
  const rpId = typeof rpRecord["id"] === "string" ? rpRecord["id"] : undefined;
  const paramsRaw = Array.isArray(raw["pubKeyCredParams"]) ? raw["pubKeyCredParams"] : [{ type: "public-key", alg: -7 }];
  const pubKeyCredParams: PublicKeyCredentialParameters[] = [];
  for (const entry of paramsRaw) {
    if (typeof entry === "object" && entry !== null) {
      const rec = entry as Record<string, unknown>;
      if (rec["type"] === "public-key" && typeof rec["alg"] === "number") {
        pubKeyCredParams.push({ type: "public-key", alg: rec["alg"] });
      }
    }
  }
  const excludeList: PublicKeyCredentialDescriptor[] = [];
  if (Array.isArray(raw["excludeCredentials"])) {
    for (const item of raw["excludeCredentials"]) {
      if (typeof item === "object" && item !== null) {
        const rec = item as Record<string, unknown>;
        if (typeof rec["id"] === "string") {
          excludeList.push({ type: "public-key", id: base64UrlToBytes(rec["id"]) });
        }
      }
    }
  }
  return {
    challenge: base64UrlToBytes(challengeRaw),
    rp: { name: rpName, ...(rpId !== undefined ? { id: rpId } : {}) },
    user: {
      id: base64UrlToBytes(userIdRaw),
      name: userName,
      displayName: typeof userDisplayName === "string" ? userDisplayName : userName,
    },
    pubKeyCredParams,
    ...(excludeList.length > 0 ? { excludeCredentials: excludeList } : {}),
    ...(typeof raw["timeout"] === "number" ? { timeout: raw["timeout"] } : {}),
  };
}

function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4);
  const decoded = atob(padded);
  const buffer = new ArrayBuffer(decoded.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < decoded.length; i += 1) bytes[i] = decoded.charCodeAt(i);
  return bytes;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function renderMethodsList(methods: readonly AuthenticationMethod[]): void {
  const list = requiredElement<HTMLElement>("#ma-methods-list");
  list.replaceChildren();
  if (methods.length === 0) {
    list.append(simpleLineItem("No enrolled authentication methods.", ""));
    return;
  }
  for (const method of methods) {
    const li = document.createElement("li");
    const left = document.createElement("div");
    left.className = "bag-item-meta";
    const title = document.createElement("strong");
    title.textContent = `${method.type.toUpperCase()} · ${method.name ?? method.id}`;
    const meta = document.createElement("span");
    meta.className = "hint";
    meta.textContent =
      method.type === "passkey"
        ? `${method.deviceType} · backedUp: ${String(method.backedUp)} · transports: ${method.transports.join(", ") || "none"}`
        : `Created ${new Date(method.createdAt * 1000).toLocaleDateString()}`;
    left.append(title, meta);

    const actions = document.createElement("div");
    actions.className = "bag-item-controls";
    const rename = document.createElement("button");
    rename.type = "button";
    rename.className = "quiet small-btn";
    rename.dataset["methodAction"] = "rename";
    rename.dataset["id"] = method.id;
    rename.textContent = "Rename";
    const del = document.createElement("button");
    del.type = "button";
    del.className = "quiet small-btn";
    del.dataset["methodAction"] = "delete";
    del.dataset["id"] = method.id;
    del.textContent = "Remove";
    actions.append(rename, del);
    li.append(left, actions);
    list.append(li);
  }
}

async function loadMyAccountMethods(auth: AuthClient): Promise<void> {
  try {
    const methods = await auth.account.listAuthenticationMethods();
    renderMethodsList(methods);
    if (pendingReturnNote.length === 0) {
      text("#my-account-note", `Loaded ${methods.length} authentication method(s).`);
    }
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function startTotpEnrollment(auth: AuthClient): Promise<void> {
  try {
    const enrollment = await auth.account.startTotp();
    totpChallengeId = enrollment.challengeId;
    requiredElement<HTMLElement>("#totp-box").hidden = false;
    text("#totp-secret", `Secret: ${enrollment.secret} · URI: ${enrollment.otpauthUri}`);
    requiredInput("totp-code").focus();
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function confirmTotpEnrollment(auth: AuthClient): Promise<void> {
  const code = requiredInput("totp-code").value.trim();
  if (totpChallengeId.length === 0 || !/^[0-9]{6,8}$/.test(code)) {
    text("#my-account-note", "Enter a 6 to 8 digit authenticator code.");
    return;
  }
  try {
    await auth.account.verifyTotp({ challengeId: totpChallengeId, code });
    totpChallengeId = "";
    requiredInput("totp-code").value = "";
    requiredElement<HTMLElement>("#totp-box").hidden = true;
    text("#my-account-note", "TOTP authenticator verified and enrolled.");
    showToast("Authenticator added.");
    await loadMyAccountMethods(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function generateRecoveryCodes(auth: AuthClient): Promise<void> {
  try {
    const res = await auth.account.createRecoveryCodes();
    const box = requiredElement<HTMLElement>("#recovery-codes-box");
    box.hidden = false;
    box.textContent = res.codes.join("\n");
    text("#my-account-note", `Generated ${res.count} recovery codes.`);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function renameAuthMethod(auth: AuthClient, id: string): Promise<void> {
  const next = window.prompt("New label for this authentication method:");
  if (next === null || next.trim().length === 0) return;
  try {
    await auth.account.renameAuthenticationMethod(id, next.trim());
    showToast("Method renamed.");
    await loadMyAccountMethods(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function deleteAuthMethod(auth: AuthClient, id: string): Promise<void> {
  try {
    await auth.account.deleteAuthenticationMethod(id);
    showToast("Method removed.");
    await loadMyAccountMethods(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function submitPasswordChange(auth: AuthClient): Promise<void> {
  const currentPassword = requiredInput("current-password").value;
  const newPassword = requiredInput("new-password").value;
  if (currentPassword.length === 0 || newPassword.length < 8) {
    text("#my-account-note", "Enter your current password and a new password (min 8 chars).");
    return;
  }
  try {
    await auth.account.changePassword(currentPassword, newPassword);
    requiredInput("current-password").value = "";
    requiredInput("new-password").value = "";
    localStorage.removeItem(SSO_ACTIVE_KEY);
    showToast("Password changed. Session ended across tabs.");
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function loadMyAccountSessions(auth: AuthClient): Promise<void> {
  try {
    const sessions = await auth.account.listSessions();
    const list = requiredElement<HTMLElement>("#ma-sessions-list");
    list.replaceChildren();
    if (sessions.length === 0) {
      list.append(simpleLineItem("No active sessions found.", ""));
      return;
    }
    for (const s of sessions) {
      const li = document.createElement("li");
      const left = document.createElement("div");
      left.className = "bag-item-meta";
      const title = document.createElement("strong");
      title.textContent = `${s.device ?? "Browser session"}${s.current ? " (Current)" : ""}`;
      const meta = document.createElement("span");
      meta.className = "hint";
      meta.textContent = `${s.userAgent ?? "Unknown agent"} · DBSC: ${String(s.dbscBound)}`;
      left.append(title, meta);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "quiet small-btn";
      btn.dataset["sessionId"] = s.id;
      btn.textContent = "Revoke";
      li.append(left, btn);
      list.append(li);
    }
    text("#my-account-note", `Loaded ${sessions.length} active session(s).`);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function revokeSingleSession(auth: AuthClient, sessionId: string): Promise<void> {
  try {
    await auth.account.revokeSession(sessionId);
    showToast("Session revoked.");
    await loadMyAccountSessions(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function revokeOtherMyAccountSessions(auth: AuthClient): Promise<void> {
  try {
    const res = await auth.account.revokeOtherSessions();
    showToast(`Revoked ${res.revokedSessions} other session(s).`);
    await loadMyAccountSessions(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function loadMyAccountAppsAndIdentities(auth: AuthClient): Promise<void> {
  try {
    const [consents, identities] = await Promise.all([
      auth.account.listConsents(),
      auth.account.listIdentities(),
    ]);
    const cList = requiredElement<HTMLElement>("#ma-consents-list");
    cList.replaceChildren();
    if (consents.length === 0) cList.append(simpleLineItem("No connected apps.", ""));
    for (const c of consents) {
      const li = document.createElement("li");
      const left = document.createElement("div");
      left.className = "bag-item-meta";
      const title = document.createElement("strong");
      title.textContent = c.clientName ?? c.clientId;
      const meta = document.createElement("span");
      meta.className = "hint";
      meta.textContent = `Scopes: ${c.scopes.join(" ")}`;
      left.append(title, meta);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "quiet small-btn";
      btn.dataset["consentId"] = c.clientId;
      btn.textContent = "Revoke";
      li.append(left, btn);
      cList.append(li);
    }

    const iList = requiredElement<HTMLElement>("#ma-identities-list");
    iList.replaceChildren();
    if (identities.length === 0) iList.append(simpleLineItem("No linked social/enterprise identities.", ""));
    for (const id of identities) {
      const li = document.createElement("li");
      const left = document.createElement("div");
      left.className = "bag-item-meta";
      const title = document.createElement("strong");
      title.textContent = `${id.connectionName} (${id.connectionType})`;
      const meta = document.createElement("span");
      meta.className = "hint";
      meta.textContent = id.email ?? id.id;
      left.append(title, meta);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "quiet small-btn";
      btn.dataset["identityId"] = id.id;
      btn.textContent = "Unlink";
      li.append(left, btn);
      iList.append(li);
    }
    text("#my-account-note", "Loaded connected applications and linked identities.");
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function revokeSingleConsent(auth: AuthClient, clientId: string): Promise<void> {
  try {
    await auth.account.revokeConsent(clientId);
    showToast("Application access revoked.");
    await loadMyAccountAppsAndIdentities(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function unlinkSingleIdentity(auth: AuthClient, identityId: string): Promise<void> {
  try {
    await auth.account.unlinkIdentity(identityId);
    showToast("Identity unlinked.");
    await loadMyAccountAppsAndIdentities(auth);
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function exportMyAccountData(auth: AuthClient): Promise<void> {
  try {
    const exported = await auth.account.exportData();
    const json = JSON.stringify(exported, null, 2);
    const preview = requiredElement<HTMLElement>("#export-preview");
    preview.hidden = false;
    preview.textContent = json;
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    const safeUser = exported.profile.username.replace(/[^A-Za-z0-9._-]/g, "_") || "user";
    link.download = `verifyx-account-export-${safeUser}.json`;
    link.click();
    URL.revokeObjectURL(url);
    showToast("Account data exported.");
  } catch (error) {
    handleMyAccountError(error);
  }
}

async function deleteMyAccount(auth: AuthClient): Promise<void> {
  if (!window.confirm("Permanently delete your VerifyX account? This cannot be undone.")) return;
  try {
    await auth.account.deleteAccount();
    localStorage.removeItem(SSO_ACTIVE_KEY);
    showToast("Account deleted.");
  } catch (error) {
    handleMyAccountError(error);
  }
}

function startExpiryCountdown(expiresAt: number): void {
  activeExpiresAt = expiresAt;
  stopExpiryCountdown();
  const render = (): void => {
    if (activeExpiresAt === null) return;
    const diffSec = Math.max(0, Math.round((activeExpiresAt - Date.now()) / 1000));
    const min = Math.floor(diffSec / 60);
    const sec = diffSec % 60;
    const iso = new Date(activeExpiresAt).toLocaleTimeString();
    text("#meta-expiry", diffSec === 0 ? `Expired (${iso})` : `${min}m ${String(sec).padStart(2, "0")}s (${iso})`);
  };
  render();
  expiryTimer = window.setInterval(render, 1000);
}

function stopExpiryCountdown(): void {
  if (expiryTimer !== undefined) {
    window.clearInterval(expiryTimer);
    expiryTimer = undefined;
  }
}

function initInspectorTabs(): void {
  const tabs: readonly { readonly id: InspectorTab; readonly btn: string; readonly panel: string }[] = [
    { id: "id", btn: "#tab-id", panel: "#panel-id" },
    { id: "access", btn: "#tab-access", panel: "#panel-access" },
    { id: "raw", btn: "#tab-raw", panel: "#panel-raw" },
  ];
  for (const tab of tabs) {
    document.querySelector(tab.btn)?.addEventListener("click", () => {
      activeInspectorTab = tab.id;
      for (const item of tabs) {
        const selected = item.id === activeInspectorTab;
        document.querySelector(item.btn)?.setAttribute("aria-selected", String(selected));
        const panel = document.querySelector(item.panel);
        if (panel instanceof HTMLElement) panel.hidden = !selected;
      }
    });
  }
}

function paintIdentity(name: string, email: string, picture: string | undefined, emailVerified: boolean | undefined): void {
  who.hidden = false;
  whoName.textContent = name;
  text("#account-name", name);
  const emailNode = requiredElement<HTMLElement>("#account-email");
  emailNode.textContent = email;
  emailNode.hidden = email.length === 0;
  requiredElement<HTMLElement>("#verified-badge").hidden = emailVerified !== true;
  paintAvatar(whoAvatar, name, picture);
  paintAvatar(requiredElement<HTMLElement>("#account-avatar"), name, picture);
}

function paintAvatar(root: HTMLElement, name: string, picture: string | undefined): void {
  root.replaceChildren();
  if (picture !== undefined && isPictureUrl(picture)) {
    const image = document.createElement("img");
    image.alt = "";
    image.referrerPolicy = "no-referrer";
    image.src = picture;
    image.addEventListener("error", () => {
      root.replaceChildren(initialsNode(name));
    });
    root.append(image);
    return;
  }
  root.append(initialsNode(name));
}

function initialsNode(name: string): HTMLSpanElement {
  const node = document.createElement("span");
  node.textContent = initials(name);
  return node;
}

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter((part) => part.length > 0);
  const first = parts[0];
  const second = parts[1];
  if (first === undefined) return "?";
  if (second === undefined) return first.slice(0, 2).toUpperCase();
  return `${first.slice(0, 1)}${second.slice(0, 1)}`.toUpperCase();
}

function isPictureUrl(value: string): boolean {
  try {
    const url = new URL(value);
    if (url.protocol === "https:") return true;
    const local = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "::1" || url.hostname === "[::1]";
    return url.protocol === "http:" && local;
  } catch {
    return false;
  }
}

const PROFILE_ROWS: readonly { readonly label: string; readonly key: string }[] = [
  { label: "Subject", key: "sub" },
  { label: "Name", key: "name" },
  { label: "Given name", key: "givenName" },
  { label: "Family name", key: "familyName" },
  { label: "Email", key: "email" },
  { label: "Email verified", key: "emailVerified" },
  { label: "Phone", key: "phoneNumber" },
  { label: "Phone verified", key: "phoneNumberVerified" },
  { label: "Locale", key: "locale" },
  { label: "Nickname", key: "nickname" },
  { label: "Username", key: "preferredUsername" },
  { label: "Website", key: "website" },
  { label: "Time zone", key: "zoneinfo" },
];

function paintProfile(profile: User | UserInfo | null): void {
  const source: Record<string, unknown> = profile === null ? {} : { ...profile };
  const list = requiredElement<HTMLDListElement>("#profile-fields");
  list.replaceChildren();
  const showEmpty = showEmptyProfile.checked;
  for (const row of PROFILE_ROWS) {
    const value = fieldText(source[row.key]);
    if (!showEmpty && value.length === 0) continue;
    list.append(fact(row.label, value.length > 0 ? value : "Not provided"));
  }
  if (list.childElementCount === 0) {
    list.append(fact("Profile", "No OIDC profile fields returned yet."));
  }
}

function fieldText(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "boolean") return value ? "Yes" : "No";
  return "";
}

function paintTokens(tokens: TokenSet): void {
  const orgCard = requiredElement<HTMLElement>("#org-card");
  if (tokens.organization !== undefined) {
    orgCard.hidden = false;
    text("#org-name", tokens.organization.name);
    text("#org-id", tokens.organization.id);
    const rolesEl = requiredElement<HTMLElement>("#org-roles");
    rolesEl.replaceChildren();
    for (const role of tokens.organization.roles) {
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.textContent = role;
      rolesEl.append(chip);
    }
  } else {
    orgCard.hidden = true;
  }

  paintClaims("#id-claims", tokens.idClaims);
  paintClaims("#access-claims", tokens.accessClaims);
  const cnf = tokens.accessClaims["cnf"];
  const jkt = cnf !== null && typeof cnf === "object" && !Array.isArray(cnf) && "jkt" in cnf && typeof cnf.jkt === "string" ? cnf.jkt : null;
  if (tokens.tokenType === "DPoP" || jkt !== null) {
    text("#meta-dpop", jkt !== null ? `DPoP (ES256 · jkt ${jkt.slice(0, 12)}…)` : "DPoP (ES256)");
  } else {
    text("#meta-dpop", activeConfig?.dpop === "off" ? "Bearer (DPoP disabled)" : "Bearer");
  }
  textBlock("#id-token", tokens.idToken ?? "No ID token on this session.");
  textBlock("#access-token", tokens.accessToken);
  textBlock(
    "#refresh-token",
    tokens.refreshToken ??
      (activeConfig?.storage === "memory"
        ? "Held privately inside the RefreshVault (not exposed to page scripts)."
        : "No refresh token on this session."),
  );
}

function paintClaims(selector: string, claims: Readonly<Record<string, unknown>>): void {
  const list = requiredElement<HTMLDListElement>(selector);
  list.replaceChildren();
  const keys = Object.keys(claims).sort((left, right) => claimOrder(left) - claimOrder(right) || left.localeCompare(right));
  if (keys.length === 0) {
    list.append(fact("Claims", "None on this token (opaque or empty payload)."));
    return;
  }
  for (const key of keys) list.append(fact(key, claimText(key, claims[key])));
}

const CLAIM_ORDER = ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "org_id", "org_name", "org_roles", "name", "email", "scope", "client_id"];

function claimOrder(key: string): number {
  const index = CLAIM_ORDER.indexOf(key);
  return index === -1 ? CLAIM_ORDER.length : index;
}

function claimText(key: string, value: unknown): string {
  if (typeof value === "number" && (key === "exp" || key === "iat" || key === "nbf" || key === "auth_time")) {
    const date = new Date(value * 1000);
    return Number.isNaN(date.getTime()) ? String(value) : `${value} (${date.toISOString()})`;
  }
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

function fact(label: string, value: string): HTMLDivElement {
  const row = document.createElement("div");
  const term = document.createElement("dt");
  const detail = document.createElement("dd");
  term.textContent = label;
  detail.textContent = value;
  row.append(term, detail);
  return row;
}

function badge(label: string, ok: boolean): HTMLSpanElement {
  const el = document.createElement("span");
  el.className = `badge ${ok ? "badge-ok" : "badge-bad"}`;
  el.textContent = label;
  return el;
}

/* ==========================================================================
   Dev Proxy, Theme, Storage & Utilities
   ========================================================================== */

function tenantFetch(issuer: string): typeof fetch {
  const issuerOrigin = safeOrigin(issuer);
  return (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const targetOrigin = safeOrigin(url);
    if (import.meta.env.DEV && issuerOrigin !== null && targetOrigin === issuerOrigin && targetOrigin !== location.origin) {
      const headers = new Headers(input instanceof Request ? input.headers : undefined);
      if (init?.headers !== undefined) {
        new Headers(init.headers).forEach((value, key) => headers.set(key, value));
      }
      headers.set("x-verifyx-target", url);
      const method = init?.method ?? (input instanceof Request ? input.method : undefined);
      return fetch(`/__tenant-proxy?target=${encodeURIComponent(url)}`, {
        ...init,
        ...(method !== undefined ? { method } : {}),
        headers,
        cache: "no-store",
      });
    }
    return fetch(input, init);
  };
}

function safeOrigin(value: string): string | null {
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
}

function updateConnectionUi(config: AppConfig | null): void {
  connectionBadge.hidden = false;
  const dot = connectionBadge.querySelector<HTMLElement>(".pill-dot");
  if (config === null) {
    tenantPillLabel.textContent = "Tenant setup";
    connectionSummary.textContent = "No tenant configured";
    if (dot !== null) dot.dataset["ready"] = "false";
    return;
  }
  const host = safeHost(config.issuer);
  tenantPillLabel.textContent = host;
  connectionSummary.textContent = `${host} · ${config.clientId}`;
  if (dot !== null) dot.dataset["ready"] = "true";
}

function safeHost(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

function tokenCacheKey(config: AppConfig): string {
  return `verifyx.session.${config.issuer}::${config.clientId}`;
}

function initTheme(): void {
  applyTheme(readTheme());
}

function readTheme(): ThemeMode {
  const raw = localStorage.getItem(THEME_KEY);
  return raw === "light" || raw === "dark" ? raw : "auto";
}

function cycleTheme(): void {
  const current = readTheme();
  const next: ThemeMode = current === "auto" ? "light" : current === "light" ? "dark" : "auto";
  localStorage.setItem(THEME_KEY, next);
  applyTheme(next);
}

function applyTheme(mode: ThemeMode): void {
  if (mode === "auto") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", mode);
  const label = mode === "auto" ? "Auto" : mode === "light" ? "Light" : "Dark";
  themeIcon.textContent = mode === "auto" ? "◐" : mode === "light" ? "☀" : "☾";
  themeToggle.setAttribute("aria-label", `Theme: ${label}`);
  themeToggle.title = `Theme: ${label} (click to switch)`;
  drawerThemeBtn.textContent = `Theme: ${label}`;
}

function showGlobalError(
  error: unknown,
  options: { readonly title?: string; readonly actionLabel?: string; readonly onAction?: () => void } = {},
): void {
  globalAlert.hidden = false;
  globalAlertTitle.textContent = options.title ?? "Error";
  globalAlertBody.textContent = typeof error === "string" ? error : errorMessage(error);
  if (options.actionLabel !== undefined && options.onAction !== undefined) {
    alertActionBtn.hidden = false;
    alertActionBtn.textContent = options.actionLabel;
    alertActionHandler = options.onAction;
  } else {
    alertActionBtn.hidden = true;
    alertActionHandler = null;
  }
  globalAlert.focus();
}

function errorMessage(error: unknown): string {
  if (error instanceof AuthError) {
    return error.description !== undefined ? `${error.code}: ${error.description} (${error.message})` : `${error.code}: ${error.message}`;
  }
  if (error instanceof Error && error.message.length > 0) return error.message;
  return "Request could not be completed.";
}

function showToast(message: string): void {
  const toast = document.createElement("div");
  toast.className = "toast";
  toast.textContent = message;
  toastRegion.append(toast);
  window.setTimeout(() => {
    toast.remove();
  }, 2600);
}

function addLine(sku: string, name: string, price: number): void {
  const bag = readLines(BAG_KEY);
  const existing = bag.find((line) => line.sku === sku);
  const next =
    existing === undefined
      ? [...bag, { sku, name, price, qty: 1 }]
      : bag.map((line) => (line.sku === sku ? { ...line, qty: line.qty + 1 } : line));
  writeLines(BAG_KEY, next);
  renderBag();
  updateCount();
}

function updateLineQty(sku: string, delta: number): void {
  const next = readLines(BAG_KEY)
    .map((line) => (line.sku === sku ? { ...line, qty: line.qty + delta } : line))
    .filter((line) => line.qty > 0);
  writeLines(BAG_KEY, next);
  renderBag();
  updateCount();
}

function removeLine(sku: string): void {
  const next = readLines(BAG_KEY).filter((line) => line.sku !== sku);
  writeLines(BAG_KEY, next);
  renderBag();
  updateCount();
}

function updateCount(): void {
  const count = readLines(BAG_KEY).reduce((sum, line) => sum + line.qty, 0);
  bagCount.hidden = count === 0;
  bagCount.textContent = String(count);
  drawerBagCount.hidden = count === 0;
  drawerBagCount.textContent = String(count);
}

function paintPlacedLines(listId: string, lines: readonly Line[], emptyId: string): void {
  const list = requiredElement<HTMLElement>(listId);
  const empty = requiredElement<HTMLElement>(emptyId);
  list.replaceChildren();
  empty.hidden = lines.length > 0;
  for (const line of lines) {
    const label = line.qty > 1 ? `${line.name} × ${line.qty}` : line.name;
    list.append(simpleLineItem(label, `$${line.price * line.qty}`));
  }
}

function simpleLineItem(name: string, amountText: string): HTMLLIElement {
  const item = document.createElement("li");
  const title = document.createElement("span");
  const amount = document.createElement("span");
  title.textContent = name;
  amount.textContent = amountText;
  item.append(title, amount);
  return item;
}

function linesFromJson(body: unknown): Line[] | null {
  if (!Array.isArray(body)) return null;
  const lines: Line[] = [];
  for (const item of body) {
    if (typeof item !== "object" || item === null) return null;
    const record = item as Record<string, unknown>;
    const name = record["name"] ?? record["title"];
    if (typeof name !== "string" || name.length === 0) return null;
    const rawPrice = record["price"] ?? record["total"] ?? 0;
    const price = typeof rawPrice === "number" ? rawPrice : Number(String(rawPrice).replace(/[^0-9.]/g, "")) || 0;
    lines.push({
      sku: typeof record["id"] === "string" ? record["id"] : name,
      name,
      price,
      qty: typeof record["qty"] === "number" ? record["qty"] : 1,
    });
  }
  return lines;
}

function readLines(key: string): Line[] {
  const raw = localStorage.getItem(key);
  if (raw === null) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(isLine);
  } catch {
    return [];
  }
}

function isLine(value: unknown): value is Line {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record["sku"] === "string" &&
    typeof record["name"] === "string" &&
    typeof record["price"] === "number" &&
    typeof record["qty"] === "number"
  );
}

function writeLines(key: string, lines: readonly Line[]): void {
  localStorage.setItem(key, JSON.stringify(lines));
}

function viewFromHash(): View {
  return viewFromHashString(location.hash);
}

function viewFromHashString(raw: string): View {
  const cleaned = raw.replace(/^\/?#?/, "");
  if (cleaned === "orders" || cleaned === "account" || cleaned === "shop") return cleaned;
  return "shop";
}

function parseDpopEnv(raw: string | undefined): "required" | "on" | "auto" | "off" {
  const normalized = raw?.trim().toLowerCase();
  if (normalized === "required") return "required";
  if (normalized === "on" || normalized === "true" || normalized === "1") return "on";
  if (normalized === "off" || normalized === "false" || normalized === "0") return "off";
  return "auto";
}

function parseBoolEnv(raw: string | undefined): boolean {
  const normalized = raw?.trim().toLowerCase();
  return normalized === "true" || normalized === "1" || normalized === "on";
}

function configFromForm(): AppConfig {
  const storage = form.querySelector<HTMLInputElement>('input[name="storage"]:checked')?.value;
  const dpop = form.querySelector<HTMLInputElement>('input[name="dpop"]:checked')?.value;
  return {
    issuer: fields.issuer.value.trim().replace(/\/+$/, ""),
    clientId: fields.clientId.value.trim(),
    redirectUri: fields.redirect.value.trim(),
    resource: fields.resource.value.trim(),
    scope: fields.scope.value.trim(),
    organization: fields.organization.value.trim(),
    storage: storage === "session" ? "session" : "memory",
    dpop: dpop === "required" ? "required" : dpop === "on" ? "on" : dpop === "off" ? "off" : "auto",
    enableMyAccount: enableMyAccountInput.checked,
    par: enableParInput.checked,
    jarm: enableJarmInput.checked,
  };
}

function applyEnvDefaultsToForm(): void {
  const issuer = import.meta.env.VITE_VERIFYX_ISSUER;
  const clientId = import.meta.env.VITE_VERIFYX_CLIENT_ID;
  const resource = import.meta.env.VITE_VERIFYX_RESOURCE;
  const scope = import.meta.env.VITE_VERIFYX_SCOPE;
  const org = import.meta.env.VITE_VERIFYX_ORGANIZATION;
  const dpop = parseDpopEnv(import.meta.env.VITE_VERIFYX_DPOP);
  if (issuer !== undefined && issuer.length > 0 && !issuer.includes("<tenant>")) fields.issuer.value = issuer;
  if (clientId !== undefined && clientId.length > 0 && !clientId.includes("<client-id>")) fields.clientId.value = clientId;
  if (resource !== undefined && resource.length > 0) fields.resource.value = resource;
  if (scope !== undefined && scope.length > 0) fields.scope.value = scope;
  if (org !== undefined && org.length > 0) fields.organization.value = org;
  const dpopRadio = form.querySelector<HTMLInputElement>(`input[name="dpop"][value="${dpop}"]`);
  if (dpopRadio !== null) dpopRadio.checked = true;
  enableParInput.checked = parseBoolEnv(import.meta.env.VITE_VERIFYX_PAR);
  enableJarmInput.checked = parseBoolEnv(import.meta.env.VITE_VERIFYX_JARM);
}

function applyConfigToForm(config: AppConfig): void {
  fields.issuer.value = config.issuer;
  fields.clientId.value = config.clientId;
  fields.redirect.value = config.redirectUri;
  fields.resource.value = config.resource;
  fields.scope.value = config.scope;
  fields.organization.value = config.organization;
  const storageRadio = form.querySelector<HTMLInputElement>(`input[name="storage"][value="${config.storage}"]`);
  if (storageRadio !== null) storageRadio.checked = true;
  const dpopRadio = form.querySelector<HTMLInputElement>(`input[name="dpop"][value="${config.dpop}"]`);
  if (dpopRadio !== null) dpopRadio.checked = true;
  enableMyAccountInput.checked = config.enableMyAccount;
  enableParInput.checked = config.par;
  enableJarmInput.checked = config.jarm;
}

function readConfig(): AppConfig | null {
  const raw = localStorage.getItem(CONFIG_KEY);
  if (raw === null) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return parseStoredConfig(parsed);
  } catch {
    return null;
  }
}

function parseStoredConfig(value: unknown): AppConfig | null {
  if (typeof value !== "object" || value === null) return null;
  const record = value as Record<string, unknown>;
  if (
    typeof record["issuer"] !== "string" ||
    typeof record["clientId"] !== "string" ||
    typeof record["redirectUri"] !== "string" ||
    typeof record["resource"] !== "string" ||
    typeof record["scope"] !== "string" ||
    typeof record["organization"] !== "string" ||
    (record["storage"] !== "memory" && record["storage"] !== "session") ||
    (record["dpop"] !== "required" && record["dpop"] !== "on" && record["dpop"] !== "auto" && record["dpop"] !== "off")
  ) {
    return null;
  }
  return {
    issuer: record["issuer"],
    clientId: record["clientId"],
    redirectUri: record["redirectUri"],
    resource: record["resource"],
    scope: record["scope"],
    organization: record["organization"],
    storage: record["storage"],
    dpop: record["dpop"],
    enableMyAccount: record["enableMyAccount"] === true,
    par: record["par"] === true,
    jarm: record["jarm"] === true,
  };
}

function isValidConfig(config: AppConfig): boolean {
  return config.issuer.length > 0 && config.clientId.length > 0 && config.redirectUri.length > 0 && config.scope.length > 0;
}

function sameConfig(a: AppConfig, b: AppConfig | null): boolean {
  if (b === null) return false;
  return (
    a.issuer === b.issuer &&
    a.clientId === b.clientId &&
    a.redirectUri === b.redirectUri &&
    a.resource === b.resource &&
    a.scope === b.scope &&
    a.organization === b.organization &&
    a.storage === b.storage &&
    a.dpop === b.dpop &&
    a.enableMyAccount === b.enableMyAccount &&
    a.par === b.par &&
    a.jarm === b.jarm
  );
}

function setSigningIn(active: boolean): void {
  for (const btn of [signInBar, drawerAuthBtn]) {
    btn.disabled = active;
    btn.textContent = active ? "Opening sign-in…" : "Sign in";
  }
}

function installCopy(): void {
  if ("CommandEvent" in window) {
    document.addEventListener(
      "command",
      (event) => {
        if (!isCopyCommand(event)) return;
        void copyText(event.source, event.target, event.command);
      },
      true,
    );
    return;
  }
  document.addEventListener("click", (event) => {
    if (event.defaultPrevented || !(event.target instanceof Element)) return;
    const button = event.target.closest("button[command^='--copy']");
    if (!(button instanceof HTMLButtonElement)) return;
    const id = button.getAttribute("commandfor");
    const target = id === null ? null : document.getElementById(id);
    if (target !== null) void copyText(button, target, button.getAttribute("command") ?? "--copy");
  });
}

interface CopyCommand extends Event {
  readonly command: string;
  readonly source: HTMLButtonElement;
}

function isCopyCommand(event: Event): event is CopyCommand {
  if (!("command" in event) || typeof event.command !== "string" || !event.command.startsWith("--copy")) return false;
  return "source" in event && event.source instanceof HTMLButtonElement;
}

const copyTimers = new WeakMap<HTMLButtonElement, number>();

async function copyText(button: HTMLButtonElement, target: EventTarget | null, command: string): Promise<void> {
  if (!(target instanceof HTMLElement) || command === "--copy-selection") return;
  const value = target.innerText.trim();
  if (value.length === 0) return;
  try {
    await navigator.clipboard.writeText(value);
    reportCopy(button, true);
  } catch {
    reportCopy(button, false);
  }
}

async function copyPlain(value: string, successToast: string): Promise<void> {
  if (value.length === 0) return;
  try {
    await navigator.clipboard.writeText(value);
    showToast(successToast);
  } catch {
    showToast("Copy failed.");
  }
}

function reportCopy(button: HTMLButtonElement, ok: boolean): void {
  const tip = button.nextElementSibling;
  if (!(tip instanceof HTMLElement)) return;
  const pending = copyTimers.get(button);
  if (pending !== undefined) window.clearTimeout(pending);
  button.removeAttribute("data-copied");
  button.removeAttribute("data-failed");
  tip.textContent = "";
  void button.offsetWidth;
  button.setAttribute(ok ? "data-copied" : "data-failed", "");
  requestAnimationFrame(() => {
    tip.textContent = ok ? "Copied" : "Copy failed";
  });
  copyTimers.set(
    button,
    window.setTimeout(() => {
      button.removeAttribute("data-copied");
      button.removeAttribute("data-failed");
      tip.textContent = "";
    }, 2000),
  );
}

function text(selector: string, value: string): void {
  const node = document.querySelector(selector);
  if (node !== null) node.textContent = value;
}

function textBlock(selector: string, value: string): void {
  const node = document.querySelector(selector);
  if (node !== null) node.textContent = value;
}

function requiredElement<T extends Element>(selector: string): T {
  const node = document.querySelector<T>(selector);
  if (node === null) throw new Error(`Missing ${selector}.`);
  return node;
}

function requiredInput(id: string): HTMLInputElement {
  return requiredElement<HTMLInputElement>(`#${id}`);
}
