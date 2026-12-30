## Manage the signed-in person's account

For settings you do not need to implement yourself, render an anchor whose `href` is `auth.account.hostedUrl("security")`. Other destinations include `home`, `profile`, `email`, `phone`, `password`, `passkey`, `sessions`, `apps` and `delete`. Hosted links use the client's registered redirect URI. The tenant may require a fresh login.

For a custom settings screen, authorize the My Account resource and the exact scopes you need. The audience ends in `/me/`, while the endpoints are under `/me/v1`. Use this configuration **instead of** a second client for the same sign-in:

```ts
import { createAuthClient, myAccountAudience } from "@sigilen/auth";

const issuer = "https://acme.sigilen.example";
export const auth = createAuthClient({
  issuer,
  clientId: "<client-id>",
  redirectUri: "http://localhost:5173/",
  resource: myAccountAudience(issuer),
  scope: "openid profile account:profile:read account:sessions:read",
});

export async function loadSettings() {
  const profile = await auth.account.getProfile();
  const sessions = await auth.account.listSessions();
  return { username: profile.username, sessionCount: sessions.length };
}
```

Use the [normal redirect flow](Quickstart.md) before calling `loadSettings()`. `accountReturnHint` recognizes a result hint on a hosted return; reload the profile rather than trusting the URL. Account writes may trigger one popup step-up and one retry. Configure a popup callback that returns the authorization response to the opener on the exact application origin; never redeem it in both windows. Prefer hosted enrollment if your app does not implement this path.

## Administer an organization

Organization administration is distinct from personal account settings. Use the server proxy from `@sigilen/auth/server` with a confidential client and your server's session store. The browser calls the same-origin proxy using its existing session cookie:

```ts
import { createOrganizationApi } from "@sigilen/auth";

export async function findMembers(search: string) {
  const api = createOrganizationApi({ apiBase: "/api/organization" });
  const { id } = await api.getOverview();
  return api.forOrganization(id).listMembers({ search });
}
```

Grant `org:members:read` for the member list. Request `{issuer}/org/` as the only resource for this sign-in and use DPoP. Check the overview's `sections` before displaying controls; enforce permissions on every call. A held change with `approval_id` is pending, not complete. On stronger-authentication requests, let the user sign in again and review the operation before resubmitting.

See the [server proxy setup](https://github.com/Tanver-Hasan/sigilen-js#organization-api) and [organization settings example](https://github.com/Tanver-Hasan/sigilen-react/tree/main/examples/organization-admin).
