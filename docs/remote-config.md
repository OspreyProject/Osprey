# Remote configuration

> Managing a fleet? The [Osprey Management Console](https://console.osprey.ac) builds, signs, and hosts this
> configuration for each client. Plans are on the [pricing page](https://osprey.ac/pricing/). This page is for
> administrators who host their own.

A remote configuration is a signed JSON document you host. Endpoints fetch it and apply its policies, so you can change
settings for a whole fleet without re-pushing Group Policy or Intune.

## Setup

Set two keys in managed storage (Group Policy, Intune, or a plist):

- `ManagedConfigUrl`: the HTTPS URL of the document.
- `ManagedConfigPublicKey`: the JSON-encoded P-256 public JWK that verifies its signature.

Without both, no remote configuration is used. These two keys only work from managed storage; a fetched document cannot
change its own URL or key.

## How it behaves

- **Managed storage wins.** Remote values fill in only what managed storage leaves unset.
- **Refresh:** at startup, then every 60 minutes.
- **Limits:** 15-second timeout, 512 KB maximum size. The URL and any redirect must use HTTPS.
- **Failures keep the last good document.** It is stored on the endpoint and verified again against the current key
  before it is used after a restart. If the stored document cannot be read, the refresh is skipped rather than trusted.
- **Removing either key** turns remote configuration off and deletes the stored document. Changing the key invalidates
  documents signed with the old one.
- **CORS:** the extension only has host permission for `https://api.osprey.ac`, so your server must send
  `Access-Control-Allow-Origin` (the extension origin, or `*`). The same applies to a self-hosted proxy, the reporting
  endpoint, and custom provider endpoints; those also need to answer the `OPTIONS` preflight.

## Signing the document

The served file is an envelope:

```json
{
  "payload": "{\"version\":1,\"audience\":\"https://config.msp.example/acme.json\",\"sequence\":42,\"policies\":{}}",
  "signature": "<base64 signature>"
}
```

- Sign the UTF-8 bytes of the exact `payload` string with ECDSA P-256 and SHA-256.
- The signature is base64 of the 64-byte Web Crypto (IEEE P1363) form: `r` then `s`, 32 bytes each.
- Keep the private key on your signing server. Unsigned documents are rejected.

The payload must include:

- `audience`: the exact `ManagedConfigUrl` it is served from. A document signed for one URL is rejected at any other, so
  one key can serve many clients.
- `sequence`: a non-negative integer that never goes down. A lower sequence than the last accepted one is rejected, which
  stops an old document from being replayed. Serving the same sequence again is fine.

`issuedAt` (epoch milliseconds) is optional and ignored by the extension.

## Payload

```json
{
  "version": 1,
  "audience": "https://config.msp.example/acme.json",
  "sequence": 42,
  "issuedAt": 1700000000000,
  "policies": {
    "ManagedAllowlist": ["intranet.example.com", "*.corp.example.com"],
    "ManagedBlocklist": ["*.malware.example"],
    "ProxyBaseUrl": "https://osprey.msp.example",
    "BrandName": "Acme Secure Browsing",
    "SupportEmail": "help@msp.example",
    "DisableUserAllowlist": true,
    "DisableUninstallSurvey": true,
    "DisableWelcomePage": true,
    "ManagedProviderSettings": {
      "phishunt-io": {"enabled": true, "bypassBlockingThreshold": false},
      "alphamountain": {"enabled": true, "blockCategories": {"suspicious": true, "newly_registered": true}}
    }
  },
  "customProviders": []
}
```

### Policies

`policies` takes the same keys as managed storage. Every key, with its type and meaning, is listed in
[`src/main/policies.json`](../src/main/policies.json). Values with the wrong type are ignored without affecting the rest.

A few rules apply only to the remote document:

- `ManagedConfigUrl`, `ManagedConfigPublicKey`, and `__proto__`, `constructor`, or `prototype` are ignored.
- If managed storage sets `ReportingAuthToken` or `ProxyApiKey` without setting its destination (`ReportingEndpoint` or
  `ProxyBaseUrl`), the remote document cannot set that destination. A locally set secret is only ever sent where the
  local administrator pointed it.
- `CommercialDisabledProviders` (an array of provider ids) works only from the remote document. Those providers are
  turned off after every other policy and shown locked in settings. The hosted console adds it when a feed's license
  does not allow commercial use.
- Without a `policies` object, every top-level key except `version`, `audience`, `sequence`, `issuedAt`, and
  `customProviders` is read as a policy. The nested form is clearer.

Notes on some keys:

- `DisableUninstallSurvey` and `DisableWelcomePage` default to `false`. Managed deployments usually set both to `true`.
  The welcome page check runs when the extension is installed, so that key must already be in managed storage then.
- `ManagedNotificationProtection: "on"` blocks the notification permission for any site Osprey flags. Osprey only ever
  reverts the entries it set, when that site is allowlisted. Chrome and Edge only; on Firefox the device logs once that
  it is unavailable.
- `ManagedDomainIntelMode` (`"warn"` or `"block"`) turns on on-device lookalike detection for the domains in
  `ManagedProtectedDomains`. `warn` only logs locally; `block` shows a Lookalike Domain warning. Nothing extra leaves
  the device.
- `blockCategories` in `ManagedProviderSettings` sets a provider's category toggles. AlphaMountain's are `suspicious`,
  `newly_registered`, and `dynamic_dns`.
- `SupportUrl` is opened as configured; the warning page adds nothing about the user or the blocked URL.

## Custom providers

`customProviders` adds your own threat feeds. Each entry is checked by the same validator as the built-in providers;
an invalid entry is dropped and logged, and the others still apply.

- `id` must match `^[a-z0-9-]+$` and not reuse a built-in id or alias.
- `group` is one of `official_partners`, `security_filters`, `feeds`, or `direct_integrations`.
- `kind` is `proxy_builtin` or `direct_static`.
- `sharedRequestGroup` is not allowed.

### `proxy_builtin`

For a feed that speaks the Osprey proxy protocol, such as a self-hosted `OspreyProxy`. It keeps its own `proxyBaseUrl`
even when the `ProxyBaseUrl` policy reroutes the built-in providers.

```json
{
  "kind": "proxy_builtin",
  "id": "acme-feed",
  "displayName": "Acme Threat Feed",
  "group": "feeds",
  "icon": "https://cdn.msp.example/acme.png",
  "enabledByDefault": true,
  "lookupTarget": "url",
  "tags": ["proxy"],
  "aliases": [],
  "proxyBaseUrl": "https://osprey.msp.example",
  "endpoint": "acmefeed",
  "report": {"type": "none"}
}
```

### `direct_static`

For a plain HTTP endpoint. `request` describes the call and `responseRules` how to read the answer. A `regex` rule's
pattern can be at most 512 characters with at most one quantifier, and no groups, alternation, counted repetition, or
backreferences. Response values longer than 1024 characters never match a regex rule.

```json
{
  "kind": "direct_static",
  "id": "acme-lookup",
  "displayName": "Acme Lookup",
  "group": "security_filters",
  "icon": "https://cdn.msp.example/acme.png",
  "enabledByDefault": true,
  "lookupTarget": "hostname",
  "tags": [],
  "request": {
    "urlTemplate": "https://feed.msp.example/lookup?host={hostname}",
    "method": "GET",
    "headers": []
  },
  "responseRules": [
    {"path": "listed", "operator": "truthy", "result": "MALICIOUS"}
  ],
  "report": {"type": "none"}
}
```
