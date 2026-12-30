## Configure one resource

Register your resource server identifier and grant the SPA the exact scope it needs. Add `resource: "https://api.example.com"` and `scope: "openid profile email orders.read"` to the [client options](Quickstart.md). Start a fresh sign-in after changing the grant.

```ts
import type { AuthClient } from "@sigilen/auth";

export async function readOrders(auth: AuthClient) {
  const resource = "https://api.example.com";
  const grant = await auth.getGrant({ resource, scope: "orders.read" });
  const response = await grant.fetch(`${resource}/orders`, {
    signal: AbortSignal.timeout(5000),
    redirect: "manual",
  });
  if (!response.ok) throw new Error(`Orders unavailable (${response.status})`);
  const orders: unknown = await response.json();
  return orders; // Validate the API-specific schema before use.
}
```

Use `auth.hasScope("orders.read", { resource })` to decide whether to show a control. It does not fetch or refresh and returns false for an expired or missing grant. The resource server must still verify the request and authorize access to the specific orders.

## Multiple resources

Pass an array of registered resources at sign-in. Obtain one grant for each audience, even when two services share a host. A refresh can narrow an existing grant, not add a resource that the user never authorized.

| Need | Use |
| --- | --- |
| A single default API | `auth.fetch(url, init)` |
| An explicit audience or scope | `auth.getGrant({ resource, scope })`, then `grant.fetch` |
| A separate trusted transport origin | Set `allowedOrigins` on the grant request to the narrow list you control |
| Issuer UserInfo | `auth.fetchUser()` with `openid` and an issuer grant |

The SDK supplies the authorization header and, when applicable, the DPoP proof. Do not parse access tokens, put tokens in application state or pass user-provided destinations to a grant. A `401` can trigger one refresh and API retry. Never implement a second refresh loop; make writes idempotent where possible.
