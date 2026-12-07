import {
  accountReturnHint,
  AuthError,
  createAuthClient,
  isAuthorizationCallback,
  sessionTokenCache,
  withoutAccountResult,
  type AuthClient,
  type SessionSnapshot,
  type TokenSet,
  type User,
  type UserInfo,
} from "@verifyx/auth";

const CONFIG_KEY = "verifyx.example.config";
const ACCOUNT_RETURN_KEY = "verifyx.example.account-return";
const ACCOUNT_SCOPE = ["account:profile:read", "account:profile:write", "account:authenticators:read", "account:authenticators:manage"] as const;
const BAG_KEY = "marlow.bag";
const PLACED_KEY = "marlow.orders";

interface AppConfig {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly resource: string;
  readonly scope: string;
  readonly storage: "memory" | "session";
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
};

fields.redirect.value = `${location.origin}${location.pathname}`;
const saved = readConfig();
if (saved !== null) applyConfig(saved);
else applyEnvDefaults();

let client: AuthClient | null = null;

form.addEventListener(
  "invalid",
  (event) => {
    const field = event.target;
    if (!(field instanceof HTMLInputElement)) return;
    connection.open = true;
    if (field !== form.querySelector(":invalid")) return;
    field.scrollIntoView({ block: "center" });
  },
  true,
);

form.addEventListener("submit", (event) => {
  event.preventDefault();
  clearFieldErrors();
  if (!form.reportValidity()) {
    const invalid = form.querySelector<HTMLInputElement>(":invalid");
    connection.open = true;
    invalid?.scrollIntoView({ block: "center" });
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

document.querySelector("#profile-edit")?.addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!(form instanceof HTMLFormElement) || !form.reportValidity() || client === null) return;
  const givenName = requiredInput("given-name").value.trim();
  const auth = client;
  void auth.account
    .patchProfile({ given_name: givenName })
    .then((profile) => {
      const saved = profile.attributes.find((attribute) => attribute.name === "given_name");
      text("#account-note", saved === undefined ? "The profile was saved." : `Given name is now ${String(saved.value)}.`);
    })
    .catch((error: unknown) => {
      text("#account-note", message(error));
    });
});

document.querySelector("#totp-start")?.addEventListener("click", () => {
  if (client === null) return;
  const auth = client;
  void auth.account
    .startTotp()
    .then((enrollment) => {
      totpChallenge = enrollment.challengeId;
      const secret = requiredElement<HTMLElement>("#totp-secret");
      secret.hidden = false;
      secret.textContent = `Secret ${enrollment.secret}. Add ${enrollment.otpauthUri} in your authenticator, then enter the code.`;
      requiredElement<HTMLElement>("#totp-confirm").hidden = false;
    })
    .catch((error: unknown) => {
      text("#account-note", message(error));
    });
});

document.querySelector("#totp-confirm")?.addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!(form instanceof HTMLFormElement) || !form.reportValidity() || client === null || totpChallenge.length === 0) return;
  const auth = client;
  void auth.account
    .verifyTotp({ challengeId: totpChallenge, code: requiredInput("totp-code").value.trim() })
    .then(() => {
      requiredElement<HTMLElement>("#totp-secret").textContent = "";
      requiredElement<HTMLElement>("#totp-secret").hidden = true;
      requiredElement<HTMLElement>("#totp-confirm").hidden = true;
      text("#account-note", "Authenticator added.");
    })
    .catch((error: unknown) => {
      text("#account-note", message(error));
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
  const scope = new Set(config.scope.split(/\s+/).filter((part) => part.length > 0));
  for (const item of ACCOUNT_SCOPE) scope.add(item);
  return createAuthClient({
    issuer: config.issuer,
    clientId: config.clientId,
    redirectUri: config.redirectUri,
    scope: [...scope].join(" "),
    ...(config.resource.length > 0 ? { resource: config.resource } : {}),
    ...(config.storage === "session" ? { tokenCache: sessionTokenCache() } : {}),
    fetch: tenantFetch(config.issuer),
  });
}

async function boot(auth: AuthClient): Promise<void> {
  if (relayPopupCallback()) return;
  if (accountReturnHint(location.href) !== null) {
    sessionStorage.setItem(ACCOUNT_RETURN_KEY, "1");
    history.replaceState(history.state, "", withoutAccountResult(location.href));
  }
  try {
    await auth.whenReady();
    const result = await auth.handleRedirect(location.href);
    paintSession(auth);
    if (result === null && auth.getSnapshot().status !== "authenticated") {
      await auth.checkSession();
      return;
    }
  } catch (error) {
    showFormError(error);
    paintSession(auth);
  }
  showReturnedAccount(auth);
}

function relayPopupCallback(): boolean {
  if (window.name !== "verifyx-login" || window.opener === null || !isAuthorizationCallback(location.href)) return false;
  window.opener.postMessage({ type: "authorization_response", url: location.href }, location.origin);
  window.close();
  return true;
}

function showReturnedAccount(auth: AuthClient): void {
  if (sessionStorage.getItem(ACCOUNT_RETURN_KEY) !== "1") return;
  if (auth.getSnapshot().status !== "authenticated") {
    sessionStorage.removeItem(ACCOUNT_RETURN_KEY);
    return;
  }
  sessionStorage.removeItem(ACCOUNT_RETURN_KEY);
  accountReturnNote = "You came back from the hosted profile. This page reads your profile again.";
  if (location.hash !== "#account") location.hash = "#account";
  else showView("account", false);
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
let accountReturnNote = "";
let totpChallenge = "";

function renderAccount(snapshot: SessionSnapshot): void {
  const generation = ++accountGeneration;
  const note = accountReturnNote;
  accountReturnNote = "";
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
  paintHostedProfile();
  text("#account-note", note);
  void loadAccount(snapshot, generation);
}

function paintHostedProfile(): void {
  const profileLink = requiredElement<HTMLAnchorElement>("#edit-profile");
  const passkeyLink = requiredElement<HTMLAnchorElement>("#manage-passkey");
  const hint = requiredElement<HTMLElement>("#edit-profile-hint");
  if (client === null) return;
  try {
    profileLink.href = client.account.hostedUrl("profile");
    passkeyLink.href = client.account.hostedUrl("passkey");
    profileLink.hidden = false;
    passkeyLink.hidden = false;
    hint.hidden = false;
  } catch {
    profileLink.hidden = true;
    passkeyLink.hidden = true;
    hint.hidden = true;
    profileLink.removeAttribute("href");
    passkeyLink.removeAttribute("href");
  }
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
    (record["storage"] === "memory" || record["storage"] === "session")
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
  if (error instanceof AuthError) return error.description !== undefined ? `${error.code}: ${error.description}` : `${error.code}: ${error.message}`;
  if (error instanceof Error) return `${error.name}: ${error.message}`;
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
