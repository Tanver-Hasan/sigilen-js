import {
  AuthError,
  createAuthClient,
  memoryTokenCache,
  sessionTokenCache,
  type AuthClient,
  type SessionSnapshot,
} from "@verifyx/auth";

const CONFIG_KEY = "verifyx.example.config";

interface AppConfig {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly resource: string;
  readonly scope: string;
  readonly storage: "memory" | "session";
}

const form = requiredElement<HTMLFormElement>("#setup");
const sessionSection = requiredElement<HTMLElement>("#session");
const formError = requiredElement<HTMLElement>("#form-error");
const signIn = requiredElement<HTMLButtonElement>("#sign-in");
const status = requiredElement<HTMLElement>("#session-status");
const profileBody = requiredElement<HTMLElement>("#profile-body");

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

let client: AuthClient | null = null;

form.addEventListener("submit", (event) => {
  event.preventDefault();
  clearFieldErrors();
  if (!form.reportValidity()) {
    const invalid = form.querySelector<HTMLInputElement>(":invalid");
    invalid?.focus();
    return;
  }
  const config = configFromForm();
  sessionStorage.setItem(CONFIG_KEY, JSON.stringify(config));
  signIn.disabled = true;
  void start(config);
});

document.querySelector("#profile")?.addEventListener("click", () => {
  void readProfile();
});
document.querySelector("#sign-out")?.addEventListener("click", () => {
  void client?.logout({ returnTo: fields.redirect.value });
});

const initial = saved ?? null;
if (initial !== null) {
  client = openClient(initial);
  void client.handleRedirect(location.href).then((result) => {
    if (result?.snapshot.status === "authenticated") showSession(client as AuthClient);
  }).catch((error: unknown) => {
    showFormError(error);
  });
  if (client.getSnapshot().status === "authenticated") showSession(client);
  client.subscribe(() => {
    if (client?.getSnapshot().status === "authenticated") showSession(client);
  });
}

async function start(config: AppConfig): Promise<void> {
  try {
    client = openClient(config);
    await client.startLogin();
  } catch (error) {
    signIn.disabled = false;
    showFormError(error);
  }
}

async function readProfile(): Promise<void> {
  if (client === null) return;
  try {
    const profile = await client.fetchUser();
    profileBody.hidden = false;
    profileBody.textContent = JSON.stringify(profile, null, 2);
    document.title = "Profile | VerifyX sample";
  } catch (error) {
    status.textContent = message(error);
  }
}

function openClient(config: AppConfig): AuthClient {
  return createAuthClient({
    issuer: config.issuer,
    clientId: config.clientId,
    redirectUri: config.redirectUri,
    scope: config.scope,
    ...(config.resource.length > 0 ? { resource: config.resource } : {}),
    tokenCache: config.storage === "session" ? sessionTokenCache() : memoryTokenCache(),
  });
}

function showSession(auth: AuthClient): void {
  const snapshot = auth.getSnapshot();
  form.hidden = true;
  sessionSection.hidden = false;
  document.title = "Signed in | VerifyX sample";
  renderSnapshot(snapshot, auth);
}

function renderSnapshot(snapshot: SessionSnapshot, auth: AuthClient): void {
  const user = snapshot.user;
  text("#user-sub", user?.sub ?? "");
  text("#user-name", user?.name ?? "");
  text("#user-email", user?.email ?? "");
  status.textContent = snapshot.error === null ? "Signed in." : `Signed in, with ${snapshot.error.code}.`;
  const list = document.querySelector("#scopes");
  if (list === null) return;
  list.replaceChildren();
  for (const scope of fields.scope.value.split(" ").filter((part) => part.length > 0)) {
    const item = document.createElement("li");
    item.textContent = auth.hasScope(scope) ? scope : `${scope} (not granted)`;
    list.append(item);
  }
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

function clearFieldErrors(): void {
  formError.hidden = true;
  formError.textContent = "";
  form.querySelectorAll("input").forEach((input) => {
    input.removeAttribute("aria-invalid");
  });
}

function showFormError(error: unknown): void {
  formError.hidden = false;
  formError.textContent = message(error);
  const issuer = fields.issuer;
  issuer.setAttribute("aria-invalid", "true");
  issuer.focus();
}

function message(error: unknown): string {
  if (error instanceof AuthError) return `${error.code}: ${error.message}`;
  return "Sign-in could not be completed.";
}

function requiredElement<T extends Element>(selector: string): T {
  const node = document.querySelector<T>(selector);
  if (node === null) throw new Error(`Missing ${selector}.`);
  return node;
}

function requiredInput(id: string): HTMLInputElement {
  return requiredElement<HTMLInputElement>(`#${id}`);
}

function text(selector: string, value: string): void {
  const node = document.querySelector(selector);
  if (node !== null) node.textContent = value;
}
