import {
  AuthError,
  createAuthClient,
  isAccountApiError,
  isStepUpRequiredError,
  myAccountAudience,
  sessionTokenCache,
  type AccountProfile,
  type AccountProfileAttribute,
  type AuthClient,
  type AuthenticationMethod,
  type SessionSnapshot,
  type StepUpRequiredError,
  type TokenSet,
  type TotpEnrollmentChallenge,
  type User,
  type UserInfo,
} from "@verifyx/auth";

const CONFIG_KEY = "verifyx.example.config";
const BAG_KEY = "marlow.bag";
const PLACED_KEY = "marlow.orders";
const ACCOUNT_DEMO_SCOPES = [
  "account:profile:read",
  "account:profile:write",
  "account:authenticators:read",
  "account:authenticators:manage",
] as const;

interface AppConfig {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly resource: string;
  readonly scope: string;
  readonly storage: "memory" | "session";
  readonly useAccountApi: boolean;
}

interface Line {
  readonly sku: string;
  readonly name: string;
  readonly price: string;
  readonly qty: number;
}

type View = "shop" | "orders" | "account";

const TITLES: Record<View, string> = {
  shop: "The winter edit",
  orders: "Your orders",
  account: "Account",
};

const form = requiredElement<HTMLFormElement>("#setup");
const connection = requiredElement<HTMLDetailsElement>("#connection");
const formError = requiredElement<HTMLElement>("#form-error");
const signInBar = requiredElement<HTMLButtonElement>("#sign-in-bar");
const signOut = requiredElement<HTMLButtonElement>("#sign-out");
const who = requiredElement<HTMLAnchorElement>("#who");
const whoName = requiredElement<HTMLElement>("#who-name");
const whoAvatar = requiredElement<HTMLElement>("#who-avatar");
const heading = requiredElement<HTMLHeadingElement>("#content");
const bagStatus = requiredElement<HTMLElement>("#bag-status");
const bagCount = requiredElement<HTMLElement>("#bag-count");
const nav = requiredElement<HTMLElement>("nav");

const fields = {
  issuer: requiredInput("issuer"),
  clientId: requiredInput("client-id"),
  redirect: requiredInput("redirect"),
  resource: requiredInput("resource"),
  scope: requiredInput("scope"),
  useAccountApi: requiredInput("use-account-api"),
};

fields.redirect.value = `${location.origin}${location.pathname}`;
const saved = readConfig();
if (saved !== null) applyConfig(saved);
else applyEnvDefaults();

let client: AuthClient | null = null;
let loadedAccountProfile: AccountProfile | null = null;
let pendingTotp: TotpEnrollmentChallenge | null = null;
let pendingStepUp: StepUpRequiredError | null = null;
let hostedReturnBanner: string | null = null;

form.addEventListener("submit", (event) => {
  event.preventDefault();
  clearFieldErrors();
  if (!form.reportValidity()) {
    const invalid = form.querySelector<HTMLInputElement>(":invalid");
    const details = invalid?.closest("details");
    if (details instanceof HTMLDetailsElement) details.open = true;
    invalid?.focus();
    return;
  }
  const config = configFromForm();
  sessionStorage.setItem(CONFIG_KEY, JSON.stringify(config));
  setSigningIn(true);
  void start(config);
});

nav.addEventListener("click", (event) => {
  const link = event.target instanceof Element ? event.target.closest("a") : null;
  const view = link?.dataset["view"];
  if (view !== "shop" && view !== "orders" && view !== "account") return;
  event.preventDefault();
  history.pushState(null, "", `#${view}`);
  showView(view, true);
});

window.addEventListener("hashchange", () => {
  showView(viewFromHash(), true);
});

document.querySelector(".catalog-grid")?.addEventListener("click", (event) => {
  const button = event.target instanceof Element ? event.target.closest("button") : null;
  if (!(button instanceof HTMLButtonElement)) return;
  const sku = button.dataset["sku"];
  const name = button.dataset["name"];
  const price = button.dataset["price"];
  if (sku === undefined || name === undefined || price === undefined) return;
  addLine(sku, name, price);
  bagStatus.textContent = `${name} added to your bag.`;
});

document.querySelector("#place")?.addEventListener("click", () => {
  void placeOrder();
});

document.querySelector("#sign-out")?.addEventListener("click", () => {
  void client?.logout({ returnTo: fields.redirect.value });
});

requiredElement<HTMLFormElement>("#profile-edit-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void saveAccountProfile();
});

requiredElement<HTMLButtonElement>("#profile-reload").addEventListener("click", () => {
  if (client !== null) void loadSelfServiceProfile(client);
});

requiredElement<HTMLButtonElement>("#totp-start").addEventListener("click", () => {
  if (client !== null) void beginTotp(client);
});

requiredElement<HTMLButtonElement>("#methods-reload").addEventListener("click", () => {
  if (client !== null) void loadAuthenticationMethods(client);
});

requiredElement<HTMLFormElement>("#totp-verify-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (client !== null) void finishTotp(client);
});

requiredElement<HTMLButtonElement>("#totp-cancel").addEventListener("click", () => {
  resetTotpForm();
});

requiredElement<HTMLButtonElement>("#passkey-enroll").addEventListener("click", () => {
  if (client === null) return;
  try {
    client.account.openHostedPasskeyManagement({ mode: "enroll" });
  } catch (error) {
    text("#methods-note", accountErrorMessage(error));
  }
});

requiredElement<HTMLButtonElement>("#passkey-manage").addEventListener("click", () => {
  if (client === null) return;
  try {
    client.account.openHostedPasskeyManagement({ mode: "manage" });
  } catch (error) {
    text("#methods-note", accountErrorMessage(error));
  }
});

requiredElement<HTMLButtonElement>("#step-up-action").addEventListener("click", () => {
  if (client === null || pendingStepUp === null) return;
  const step = pendingStepUp;
  void client.stepUp({
    resource: step.audience,
    scope: mergeScopes(fields.scope.value, [...ACCOUNT_DEMO_SCOPES, step.requiredScope]),
    ...(step.acrValues !== undefined ? { acrValues: step.acrValues } : {}),
    ...(step.maxAge !== undefined ? { maxAge: step.maxAge } : {}),
  });
});

const initial = saved ?? null;
if (initial !== null) {
  client = openClient(initial);
  const auth = client;
  auth.subscribe(() => paintSession(auth));
  void boot(auth);
}

showView(viewFromHash(), false);
updateCount();
installCopy();

async function start(config: AppConfig): Promise<void> {
  try {
    client = openClient(config);
    await client.startLogin();
  } catch (error) {
    setSigningIn(false);
    showFormError(error);
  }
}

function openClient(config: AppConfig): AuthClient {
  const resources: string[] = [];
  if (config.resource.length > 0) resources.push(config.resource);
  if (config.useAccountApi) resources.push(myAccountAudience(config.issuer));
  const scope = config.useAccountApi ? mergeScopes(config.scope, ACCOUNT_DEMO_SCOPES) : config.scope;
  return createAuthClient({
    issuer: config.issuer,
    clientId: config.clientId,
    redirectUri: config.redirectUri,
    scope,
    ...(resources.length === 1 ? { resource: resources[0] } : resources.length > 1 ? { resource: resources } : {}),
    ...(config.storage === "session" ? { tokenCache: sessionTokenCache() } : {}),
    fetch: tenantFetch(config.issuer),
  });
}

async function boot(auth: AuthClient): Promise<void> {
  try {
    await auth.whenReady();
    // Parse and clean ?result=<outcome> when returning from a hosted passkey/security page.
    // Remember: result is an unverified UX hint only; always re-read authoritative state via /me/v1.
    const hostedReturn = auth.account.handleHostedAccountReturn(location.href);
    if (hostedReturn !== null) {
      hostedReturnBanner = `Returned from hosted account page (hint: "${hostedReturn.result}"). Refreshing authoritative sign-in methods from /me/v1.`;
      history.replaceState(null, "", "#account");
      showView("account", false);
    }
    const result = await auth.handleRedirect(location.href);
    paintSession(auth);
    if (result === null && auth.getSnapshot().status !== "authenticated") await auth.checkSession();
  } catch (error) {
    showFormError(error);
    paintSession(auth);
  }
}

function paintSession(auth: AuthClient): void {
  const snapshot = auth.getSnapshot();
  if (snapshot.status === "authenticated") showSession(auth);
  else if (snapshot.status === "anonymous") showSignedOut(snapshot);
}

function showSignedOut(snapshot: SessionSnapshot): void {
  who.hidden = true;
  signInBar.hidden = false;
  signOut.hidden = true;
  const expired = snapshot.error?.code === "invalid_grant" || snapshot.error?.code === "invalid_client" || snapshot.error?.code === "unauthorized_client";
  if (!expired) return;
  formError.hidden = false;
  formError.textContent = "Your session expired. Sign in again.";
}

/** Dev-only. The browser cannot read the tenant directly, so the dev server forwards the call. */
function tenantFetch(issuer: string): typeof fetch {
  return (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (import.meta.env.DEV && url.startsWith(issuer)) {
      return fetch(`/tenant-proxy${url.slice(issuer.length)}`, init);
    }
    return fetch(input, init);
  };
}

function showSession(auth: AuthClient): void {
  const user = auth.getSnapshot().user;
  paintIdentity(user?.name ?? user?.email ?? "Member", user?.email ?? "", user?.picture);
  signInBar.hidden = true;
  signOut.hidden = false;
  setSigningIn(false);
  const view = viewFromHash();
  if (view === "orders") void renderOrders();
  if (view === "account") void renderAccount(auth.getSnapshot());
}

function showView(view: View, moveFocus: boolean): void {
  for (const name of ["shop", "orders", "account"] as const) {
    const section = document.querySelector(`#${name}`);
    if (section instanceof HTMLElement) section.hidden = name !== view;
  }
  nav.querySelectorAll("a").forEach((link) => {
    if (link.dataset["view"] === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  heading.textContent = TITLES[view];
  document.title = `${TITLES[view]} · Marlow`;
  if (moveFocus) heading.focus();
  if (view === "orders") void renderOrders();
  if (view === "account" && client !== null) void renderAccount(client.getSnapshot());
  else if (view === "account") showAccountGuest();
}

async function renderOrders(): Promise<void> {
  const guest = requiredElement<HTMLElement>("#orders-guest");
  const member = requiredElement<HTMLElement>("#orders-member");
  const signedIn = client?.getSnapshot().status === "authenticated";
  guest.hidden = signedIn;
  member.hidden = !signedIn;
  if (!signedIn || client === null) return;
  paintLines("#bag", readLines(BAG_KEY), "#bag-empty");
  const place = requiredElement<HTMLButtonElement>("#place");
  place.hidden = readLines(BAG_KEY).length === 0;
  paintLines("#placed", readLines(PLACED_KEY), "#placed-empty");
  const note = requiredElement<HTMLElement>("#orders-note");
  let remote: Line[] | null;
  try {
    remote = await loadRemoteOrders(client);
  } catch (error) {
    note.textContent = error instanceof AuthError ? `${error.code}: ${error.message}` : error instanceof Error && error.message.length > 0 ? error.message : "The shop API could not be reached.";
    return;
  }
  if (remote === null) {
    note.textContent = "";
    return;
  }
  if (remote.length === 0) {
    note.textContent = "The shop API returned no orders.";
    return;
  }
  const list = requiredElement<HTMLElement>("#placed");
  const empty = requiredElement<HTMLElement>("#placed-empty");
  empty.hidden = true;
  list.replaceChildren();
  for (const line of remote) list.append(lineItem(line.name, line.price));
  note.textContent = "Orders loaded from the shop API.";
}

async function loadRemoteOrders(auth: AuthClient): Promise<Line[] | null> {
  const config = configFromForm();
  const url = import.meta.env.VITE_VERIFYX_API ?? (config.resource.length > 0 ? config.resource : "");
  if (url.length === 0) return null;
  const response = await auth.fetch(url);
  if (!response.ok) throw new Error(`The shop API returned ${response.status}.`);
  return linesFromJson(await response.json());
}

let accountGeneration = 0;

function renderAccount(snapshot: SessionSnapshot): void {
  const generation = ++accountGeneration;
  const guest = requiredElement<HTMLElement>("#account-guest");
  const member = requiredElement<HTMLElement>("#account-member");
  if (snapshot.status !== "authenticated" || client === null) {
    showAccountGuest();
    return;
  }
  guest.hidden = true;
  member.hidden = false;
  const user = snapshot.user;
  paintIdentity(user?.name ?? user?.email ?? "Member", user?.email ?? "", user?.picture);
  paintProfile(user);
  text("#account-note", "");
  void loadAccount(snapshot, generation);
}

async function loadAccount(snapshot: SessionSnapshot, generation: number): Promise<void> {
  if (client === null) return;
  const auth = client;
  const [tokensResult, profileResult] = await Promise.allSettled([auth.getTokens(), auth.fetchUser()]);
  if (generation !== accountGeneration) return;
  if (tokensResult.status === "fulfilled") paintTokens(tokensResult.value);
  else text("#account-note", message(tokensResult.reason));
  if (profileResult.status === "fulfilled") {
    const profile = profileResult.value;
    paintIdentity(profile.name ?? profile.email ?? snapshot.user?.name ?? "Member", profile.email ?? snapshot.user?.email ?? "", profile.picture ?? snapshot.user?.picture);
    paintProfile(profile);
  } else if (tokensResult.status === "fulfilled") {
    text("#account-note", message(profileResult.reason));
  }
  const returnNote = requiredElement<HTMLElement>("#hosted-return-note");
  if (hostedReturnBanner !== null) {
    returnNote.textContent = hostedReturnBanner;
    returnNote.hidden = false;
  } else {
    returnNote.hidden = true;
  }
  if (auth.hasScope("account:profile:read", { resource: auth.account.audience })) {
    await loadSelfServiceProfile(auth);
  } else {
    paintEditableProfile(null);
    text("#profile-edit-note", "Enable My Account access in Tenant setup to edit profile attributes via /me/v1/profile.");
  }
  if (auth.hasScope("account:authenticators:read", { resource: auth.account.audience })) {
    await loadAuthenticationMethods(auth);
  } else {
    paintAuthMethods(auth, []);
    text("#methods-note", "Enable My Account access in Tenant setup to manage TOTP and view passkeys via /me/v1/authentication-methods.");
  }
}

async function loadSelfServiceProfile(auth: AuthClient): Promise<void> {
  clearStepUpBanner();
  try {
    const profile = await auth.account.getProfile();
    loadedAccountProfile = profile;
    paintEditableProfile(profile);
    text("#profile-edit-note", "");
  } catch (error) {
    handleAccountActionError(error, "#profile-edit-note");
  }
}

function paintEditableProfile(profile: AccountProfile | null): void {
  const container = requiredElement<HTMLElement>("#profile-edit-fields");
  container.replaceChildren();
  const saveButton = requiredElement<HTMLButtonElement>("#profile-save");
  if (profile === null) {
    saveButton.disabled = true;
    return;
  }
  let hasEditable = false;
  for (const attr of profile.attributes) {
    if (attr.type === "boolean") continue;
    const field = document.createElement("div");
    field.className = "field";
    const label = document.createElement("label");
    const inputId = `me-attr-${attr.name}`;
    label.htmlFor = inputId;
    label.textContent = attr.displayName;
    const input = document.createElement("input");
    input.id = inputId;
    input.name = attr.name;
    input.type = attr.type === "url" ? "url" : "text";
    input.value = attr.value === null ? "" : String(attr.value);
    input.dataset["attrName"] = attr.name;
    input.dataset["attrType"] = attr.type;
    if (attr.policy === "read_only") {
      input.disabled = true;
      const hint = document.createElement("p");
      hint.className = "hint";
      hint.textContent = readOnlyHint(attr);
      field.append(label, input, hint);
    } else {
      hasEditable = true;
      field.append(label, input);
    }
    container.append(field);
  }
  saveButton.disabled = !hasEditable;
}

function readOnlyHint(attr: AccountProfileAttribute): string {
  switch (attr.readOnlyReason) {
    case "verified_flow_only":
      return "Changed only through a verified email or phone change flow.";
    case "upstream_owned":
      return "Managed by your upstream identity provider.";
    case "system_managed":
      return "Managed by the system.";
    default:
      return "Read-only.";
  }
}

async function saveAccountProfile(): Promise<void> {
  if (client === null || loadedAccountProfile === null) return;
  clearStepUpBanner();
  const inputs = Array.from(document.querySelectorAll<HTMLInputElement>("#profile-edit-fields input[data-attr-name]"));
  const patch: Record<string, string | number | null> = {};
  for (const input of inputs) {
    if (input.disabled) continue;
    const attrName = input.dataset["attrName"];
    if (attrName === undefined) continue;
    const existing = loadedAccountProfile.attributes.find((item) => item.name === attrName);
    const trimmed = input.value.trim();
    const nextValue =
      trimmed.length === 0
        ? null
        : input.dataset["attrType"] === "number" && Number.isFinite(Number(trimmed))
          ? Number(trimmed)
          : trimmed;
    if (existing !== undefined && existing.value === nextValue) continue;
    patch[attrName] = nextValue;
  }
  if (Object.keys(patch).length === 0) {
    text("#profile-edit-note", "No profile changes to save.");
    return;
  }
  try {
    const updated = await client.account.updateProfile(patch);
    loadedAccountProfile = updated;
    paintEditableProfile(updated);
    text("#profile-edit-note", "Profile saved.");
  } catch (error) {
    handleAccountActionError(error, "#profile-edit-note");
  }
}

async function loadAuthenticationMethods(auth: AuthClient): Promise<void> {
  clearStepUpBanner();
  try {
    const methods = await auth.account.listAuthenticationMethods();
    paintAuthMethods(auth, methods);
    if (hostedReturnBanner !== null) {
      hostedReturnBanner = null;
    }
    text("#methods-note", methods.length > 0 ? "" : "No second-step methods or passkeys enrolled yet.");
  } catch (error) {
    handleAccountActionError(error, "#methods-note");
  }
}

function paintAuthMethods(auth: AuthClient, methods: readonly AuthenticationMethod[]): void {
  const list = requiredElement<HTMLElement>("#auth-methods");
  const empty = requiredElement<HTMLElement>("#methods-empty");
  list.replaceChildren();
  empty.hidden = methods.length > 0;
  const canManage = auth.hasScope("account:authenticators:manage", { resource: auth.account.audience });
  for (const method of methods) {
    const item = document.createElement("li");
    const row = document.createElement("div");
    row.className = "method-row";
    const info = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = method.name ?? methodLabel(method.type);
    const meta = document.createElement("div");
    meta.className = "method-meta";
    const added = new Date(method.createdAt * 1000).toLocaleDateString();
    meta.textContent = `${methodLabel(method.type)} · Added ${added}`;
    info.append(title, meta);
    row.append(info);
    if (canManage) {
      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "quiet";
      removeBtn.textContent = "Remove";
      removeBtn.addEventListener("click", () => {
        void removeMethod(auth, method.id);
      });
      row.append(removeBtn);
    }
    item.append(row);
    list.append(item);
  }
}

function methodLabel(type: AuthenticationMethod["type"]): string {
  if (type === "totp") return "Authenticator app (TOTP)";
  if (type === "passkey") return "Passkey";
  if (type === "sms") return "Text message (SMS)";
  return "Email code";
}

async function beginTotp(auth: AuthClient): Promise<void> {
  clearStepUpBanner();
  try {
    const challenge = await auth.account.startTotpEnrollment();
    pendingTotp = challenge;
    text("#totp-secret", challenge.secret);
    text("#totp-uri", challenge.otpauthUri);
    requiredElement<HTMLFormElement>("#totp-verify-form").hidden = false;
    requiredInput("totp-code").value = "";
    requiredInput("totp-name").value = "";
    requiredInput("totp-code").focus();
    text("#methods-note", "Enter the 6-digit code from your authenticator app to finish setup.");
  } catch (error) {
    handleAccountActionError(error, "#methods-note");
  }
}

async function finishTotp(auth: AuthClient): Promise<void> {
  if (pendingTotp === null) return;
  clearStepUpBanner();
  const code = requiredInput("totp-code").value.trim();
  const label = requiredInput("totp-name").value.trim();
  try {
    const created = await auth.account.verifyTotpEnrollment(
      pendingTotp.challengeId,
      code,
      label.length > 0 ? { name: label } : undefined,
    );
    resetTotpForm();
    text("#methods-note", `Activated ${created.name ?? "authenticator app"}.`);
    await loadAuthenticationMethods(auth);
  } catch (error) {
    handleAccountActionError(error, "#methods-note");
  }
}

async function removeMethod(auth: AuthClient, id: string): Promise<void> {
  clearStepUpBanner();
  try {
    await auth.account.removeAuthenticationMethod(id);
    text("#methods-note", "Authentication method removed.");
    await loadAuthenticationMethods(auth);
  } catch (error) {
    handleAccountActionError(error, "#methods-note");
  }
}

function resetTotpForm(): void {
  pendingTotp = null;
  text("#totp-secret", "");
  text("#totp-uri", "");
  requiredElement<HTMLFormElement>("#totp-verify-form").hidden = true;
}

function clearStepUpBanner(): void {
  pendingStepUp = null;
  requiredElement<HTMLElement>("#step-up-banner").hidden = true;
}

function handleAccountActionError(error: unknown, noteSelector: string): void {
  if (isStepUpRequiredError(error)) {
    pendingStepUp = error;
    text("#step-up-text", error.description ?? "Recent or stronger sign-in is required to complete this action.");
    requiredElement<HTMLElement>("#step-up-banner").hidden = false;
    text(noteSelector, "");
    return;
  }
  text(noteSelector, accountErrorMessage(error));
}

function accountErrorMessage(error: unknown): string {
  if (isAccountApiError(error)) {
    const details = error.errors?.map((item) => item.message).join(" ");
    return details !== undefined && details.length > 0 ? details : `${error.code}: ${error.message}`;
  }
  return message(error);
}

function mergeScopes(existing: string, required: readonly string[]): string {
  const scopes = new Set(existing.split(/\s+/).filter((item) => item.length > 0));
  for (const scope of required) scopes.add(scope);
  return [...scopes].join(" ");
}

function paintIdentity(name: string, email: string, picture: string | undefined): void {
  who.hidden = false;
  whoName.textContent = name;
  text("#account-name", name);
  const emailNode = requiredElement<HTMLElement>("#account-email");
  emailNode.textContent = email;
  emailNode.hidden = email.length === 0;
  paintAvatar(whoAvatar, name, picture);
  paintAvatar(requiredElement<HTMLElement>("#account-avatar"), name, picture);
}

function paintAvatar(root: HTMLElement, name: string, picture: string | undefined): void {
  root.replaceChildren();
  if (picture !== undefined && isPictureUrl(picture)) {
    const image = document.createElement("img");
    image.alt = "";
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
    return url.protocol === "https:" || url.protocol === "http:";
  } catch {
    return false;
  }
}

const PROFILE_ROWS: readonly { readonly label: string; readonly icon: string; readonly key: string }[] = [
  { label: "Name", icon: "fact-user", key: "name" },
  { label: "Given name", icon: "fact-user", key: "givenName" },
  { label: "Family name", icon: "fact-user", key: "familyName" },
  { label: "Email", icon: "fact-mail", key: "email" },
  { label: "Email verified", icon: "fact-check", key: "emailVerified" },
  { label: "Phone", icon: "fact-phone", key: "phoneNumber" },
  { label: "Phone verified", icon: "fact-check", key: "phoneNumberVerified" },
  { label: "Locale", icon: "fact-locale", key: "locale" },
  { label: "Nickname", icon: "fact-id", key: "nickname" },
  { label: "Username", icon: "fact-id", key: "preferredUsername" },
  { label: "Website", icon: "fact-id", key: "website" },
  { label: "Time zone", icon: "fact-locale", key: "zoneinfo" },
  { label: "Subject", icon: "fact-id", key: "sub" },
];

function paintProfile(profile: User | UserInfo | null): void {
  const source: Record<string, unknown> = profile === null ? {} : { ...profile };
  const list = requiredElement<HTMLDListElement>("#profile-fields");
  list.replaceChildren();
  for (const row of PROFILE_ROWS) {
    const value = fieldText(source[row.key]);
    list.append(fact(row.label, row.icon, value.length > 0 ? value : "Not provided"));
  }
}

function fieldText(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "boolean") return value ? "Yes" : "No";
  return "";
}

function paintTokens(tokens: TokenSet): void {
  paintClaims("#id-claims", tokens.idClaims);
  paintClaims("#access-claims", tokens.accessClaims);
  textBlock("#id-token", tokens.idToken ?? "No ID token on this session.");
  textBlock("#access-token", tokens.accessToken);
  textBlock("#refresh-token", tokens.refreshToken ?? "No refresh token on this session.");
}

function paintClaims(selector: string, claims: Readonly<Record<string, unknown>>): void {
  const list = requiredElement<HTMLDListElement>(selector);
  list.replaceChildren();
  const keys = Object.keys(claims).sort((left, right) => claimOrder(left) - claimOrder(right) || left.localeCompare(right));
  if (keys.length === 0) {
    list.append(fact("Claims", "fact-id", "None on this token."));
    return;
  }
  for (const key of keys) list.append(fact(key, "fact-id", claimText(key, claims[key])));
}

const CLAIM_ORDER = ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "name", "given_name", "family_name", "email", "email_verified", "scope", "client_id"];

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

function fact(label: string, icon: string, value: string): HTMLDivElement {
  const row = document.createElement("div");
  const term = document.createElement("dt");
  const name = document.createElement("span");
  const detail = document.createElement("dd");
  term.className = `icon-start ${icon}`;
  name.textContent = label;
  detail.textContent = value;
  term.append(name);
  row.append(term, detail);
  return row;
}

function textBlock(selector: string, value: string): void {
  const node = document.querySelector(selector);
  if (node !== null) node.textContent = value;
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
  const text = target.innerText.trim();
  if (text.length === 0) return;
  try {
    await navigator.clipboard.writeText(text);
    reportCopy(button, true);
  } catch {
    reportCopy(button, false);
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

function showAccountGuest(): void {
  requiredElement<HTMLElement>("#account-guest").hidden = false;
  requiredElement<HTMLElement>("#account-member").hidden = true;
}

async function placeOrder(): Promise<void> {
  if (client?.getSnapshot().status !== "authenticated") {
    history.pushState(null, "", "#account");
    showView("account", true);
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
}

function addLine(sku: string, name: string, price: string): void {
  const bag = readLines(BAG_KEY);
  const existing = bag.find((line) => line.sku === sku);
  const next = existing === undefined ? [...bag, { sku, name, price, qty: 1 }] : bag.map((line) => (line.sku === sku ? { ...line, qty: line.qty + 1 } : line));
  writeLines(BAG_KEY, next);
  updateCount();
}

function updateCount(): void {
  const count = readLines(BAG_KEY).reduce((sum, line) => sum + line.qty, 0);
  bagCount.hidden = count === 0;
  bagCount.textContent = String(count);
}

function paintLines(listId: string, lines: readonly Line[], emptyId: string): void {
  const list = requiredElement<HTMLElement>(listId);
  const empty = requiredElement<HTMLElement>(emptyId);
  list.replaceChildren();
  empty.hidden = lines.length > 0;
  for (const line of lines) {
    const label = line.qty > 1 ? `${line.name} × ${line.qty}` : line.name;
    list.append(lineItem(label, line.price));
  }
}

function lineItem(name: string, price: string): HTMLLIElement {
  const item = document.createElement("li");
  const title = document.createElement("span");
  const amount = document.createElement("span");
  title.textContent = name;
  amount.textContent = price;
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
    const price = record["price"] ?? record["total"] ?? record["status"] ?? "";
    lines.push({
      sku: typeof record["id"] === "string" ? record["id"] : name,
      name,
      price: typeof price === "string" ? price : "",
      qty: 1,
    });
  }
  return lines;
}

function readLines(key: string): Line[] {
  const raw = sessionStorage.getItem(key);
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
  return typeof record["sku"] === "string" && typeof record["name"] === "string" && typeof record["price"] === "string" && typeof record["qty"] === "number";
}

function writeLines(key: string, lines: readonly Line[]): void {
  sessionStorage.setItem(key, JSON.stringify(lines));
}

function viewFromHash(): View {
  const name = location.hash.replace("#", "");
  if (name === "orders" || name === "account" || name === "shop") return name;
  return "shop";
}

function configFromForm(): AppConfig {
  const storage = form.querySelector<HTMLInputElement>('input[name="storage"]:checked')?.value;
  return {
    issuer: fields.issuer.value.trim(),
    clientId: fields.clientId.value.trim(),
    redirectUri: fields.redirect.value.trim(),
    resource: fields.resource.value.trim(),
    scope: fields.scope.value.trim(),
    storage: storage === "session" ? "session" : "memory",
    useAccountApi: fields.useAccountApi.checked,
  };
}

function applyEnvDefaults(): void {
  const issuer = import.meta.env.VITE_VERIFYX_ISSUER;
  const clientId = import.meta.env.VITE_VERIFYX_CLIENT_ID;
  const resource = import.meta.env.VITE_VERIFYX_RESOURCE;
  const scope = import.meta.env.VITE_VERIFYX_SCOPE;
  if (issuer !== undefined && issuer.length > 0) fields.issuer.value = issuer;
  if (clientId !== undefined && clientId.length > 0) fields.clientId.value = clientId;
  if (resource !== undefined && resource.length > 0) fields.resource.value = resource;
  if (scope !== undefined && scope.length > 0) fields.scope.value = scope;
}

function applyConfig(config: AppConfig): void {
  fields.issuer.value = config.issuer;
  fields.clientId.value = config.clientId;
  fields.redirect.value = config.redirectUri;
  fields.resource.value = config.resource;
  fields.scope.value = config.scope;
  fields.useAccountApi.checked = config.useAccountApi;
  const choice = form.querySelector<HTMLInputElement>(`input[name="storage"][value="${config.storage}"]`);
  if (choice !== null) choice.checked = true;
}

function readConfig(): AppConfig | null {
  const raw = sessionStorage.getItem(CONFIG_KEY);
  if (raw === null) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!isConfig(parsed)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function isConfig(value: unknown): value is AppConfig {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record["issuer"] === "string" &&
    typeof record["clientId"] === "string" &&
    typeof record["redirectUri"] === "string" &&
    typeof record["resource"] === "string" &&
    typeof record["scope"] === "string" &&
    (record["storage"] === "memory" || record["storage"] === "session") &&
    typeof record["useAccountApi"] === "boolean"
  );
}

function setSigningIn(active: boolean): void {
  document.querySelectorAll<HTMLButtonElement>('button[form="setup"]').forEach((button) => {
    button.disabled = active;
    if (button.textContent === "Sign in" || button.textContent === "Opening sign-in…") {
      button.textContent = active ? "Opening sign-in…" : "Sign in";
    }
  });
}

function clearFieldErrors(): void {
  formError.hidden = true;
  formError.textContent = "";
}

function showFormError(error: unknown): void {
  connection.open = true;
  formError.hidden = false;
  formError.textContent = message(error);
  formError.focus();
}

function message(error: unknown): string {
  if (error instanceof AuthError) return `${error.code}: ${error.message}`;
  return "Sign-in could not be completed.";
}

function text(selector: string, value: string): void {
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
