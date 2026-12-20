# Outbound events and heartbeats

> Managing a fleet? The [Osprey Management Console](https://console.osprey.ac) receives these messages and turns them
> into dashboards, alerts, and reports. This page is for administrators who run their own receiver.

Set the `ReportingEndpoint` managed policy to an HTTPS URL, and the extension POSTs two kinds of JSON message to it:
batches of detection and override **events**, and a periodic health **heartbeat**. The top-level `kind` field tells
them apart, so any webhook or SIEM can route them.

- An empty, malformed, or plain-`http` endpoint means nothing is sent. HTTPS is required even on private networks.
- `ReportingAuthToken`, if set, is sent as `Authorization: Bearer <token>`. Your receiver should reject a wrong token.
- The extension has no host permission for your receiver, so it must support CORS: answer the `OPTIONS` preflight for
  `POST` allowing `Content-Type` and `Authorization`, and return `Access-Control-Allow-Origin` (the extension origin,
  or `*`).

## Timing

| Message   | Sent                                                                                                          |
|-----------|---------------------------------------------------------------------------------------------------------------|
| Events    | Half a second after a detection or override, every 5 minutes, and when a browser session starts. Up to 200 per POST. |
| Heartbeat | Every 15 minutes, and when a browser session starts.                                                          |

Detections and overrides from the same half second share one POST.

A removed or disabled extension cannot report that it is gone, so alert on **missing heartbeats**: treat an endpoint
that has missed a few in a row as offline or tampered with.

## Delivery

- **At least once.** An event is marked sent only after a `2xx` response. If the browser stops the extension between
  the response and saving that mark, the event is sent again, so deduplicate on its `id`.
- **Retries:** up to 3 attempts per send, 1 then 2 seconds apart. A `4xx` other than `429` is not retried. Unsent
  events wait for the 5-minute flush.
- **Local limits:** the device keeps at most the newest 1000 events, for at most 30 days. Events pushed out by either
  limit before they are sent are lost, so keep the receiver reachable.
- The local log lives in the browser profile and is not tamper-proof. Missing heartbeats are the reliable signal.
- Lookalike-domain findings (`domain_intel`) and `notification_protection_unavailable` stay on the device and are never
  sent.

## Events message

```json
{
  "kind": "events",
  "schemaVersion": 1,
  "sentAt": 1700000000000,
  "deviceTag": "laptop-4821",
  "siteId": "acme-hq",
  "version": "2.0.6",
  "events": [
    {
      "id": "1c2f9d0e-5a3b-4c6d-9e7f-0a1b2c3d4e5f",
      "ts": 1699999999000,
      "type": "block",
      "action": null,
      "url": "https://phish.example/login",
      "providerId": "openphish",
      "verdict": "PHISHING",
      "deviceTag": "laptop-4821",
      "siteId": "acme-hq",
      "version": "2.0.6"
    }
  ]
}
```

| Field                              | Meaning                                                                                                                                                            |
|------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `sentAt`, `ts`                     | Epoch milliseconds: when the batch was sent, and when the event happened.                                                                                          |
| `deviceTag`, `siteId`              | From the policies of the same name; empty strings when unset. Each event repeats the values it was recorded with.                                                  |
| `version`                          | Extension version.                                                                                                                                                 |
| `events`                           | Oldest first.                                                                                                                                                      |
| `id`                               | Stable unique id, for deduplication.                                                                                                                               |
| `type`                             | `block` for a detection, `bypass` for a user override.                                                                                                             |
| `action`                           | For a `bypass`: `continueToWebsite` or `allowWebsite`. Otherwise `null`.                                                                                          |
| `url`                              | The flagged URL without its query string or fragment, except for a few parameters that identify a resource, such as a Google Drive file id. Queries often hold tokens and email addresses, so they never leave the device. |
| `providerId`, `verdict`            | The provider that flagged it and its verdict (such as `PHISHING` or `MALICIOUS`), or `null`.                                                                     |

## Heartbeat message

```json
{
  "kind": "heartbeat",
  "schemaVersion": 1,
  "sentAt": 1700000000000,
  "installed": true,
  "enabled": true,
  "version": "2.0.6",
  "deviceTag": "laptop-4821",
  "siteId": "acme-hq",
  "proxyOrigin": "https://api.osprey.ac",
  "proxyReachable": true
}
```

| Field            | Meaning                                                                                                     |
|------------------|-------------------------------------------------------------------------------------------------------------|
| `installed`      | Always `true`.                                                                                              |
| `enabled`        | `true` when protection is not turned off and at least one provider (managed ones included) is enabled.       |
| `proxyOrigin`    | The backend lookups go to: the `ProxyBaseUrl` policy, or the public backend by default.                     |
| `proxyReachable` | `true` if `proxyOrigin` answered at all within 5 seconds, `false` if the request failed or timed out.       |

## Testing a receiver

With the Management Console there is nothing to test: enrolled devices just appear. For your own receiver, set
`ReportingEndpoint` on one pilot device and confirm a heartbeat arrives within a minute of starting the browser, with
the `DeviceTag`, `SiteId`, and `Authorization` values you configured.
