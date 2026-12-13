# Update channels

This page covers the endpoint side: how to point a managed browser at your own update server. Building packages and
deciding which version each channel serves is done on the server, documented in `OspreyProxy` at `docs/updates.md`.

## How endpoints get updates

The published `manifest.json` has an `update_url` for the public web store, which keeps self-installed copies current.

A force-installed extension ignores that field. It uses the update URL from the browser's force-install policy instead,
so you can move a fleet to your own update server without changing the extension.

## Pointing endpoints at your server

On Chrome, Edge, Brave, and Vivaldi the policy is `ExtensionInstallForcelist`. Each entry is the extension id and the
channel manifest URL, separated by a semicolon:

```
aaaabbbbccccddddeeeeffffgggghhhh;https://updates.example.com/updates/stable.xml
```

The id stays the same as long as every build is signed with the same key. To put a group of endpoints on a channel,
give that group the channel's URL, for example `/updates/beta.xml` for a beta group and `/updates/stable.xml` for
everyone else.

## What endpoints see

- **Channel:** the endpoint installs whatever version the channel offers.
- **Pin:** the endpoint stays on one version until you move the pin.
- **Rollback:** the good build is republished under a higher version and arrives as a normal update.

## Preventing removal

The browser enforces this, not the extension: force-installing through the same policy stops users from removing or
disabling it. Deployment templates and the managed storage path for each browser are on the Osprey site's deployment
page.

## More

Packaging a CRX, the release catalog, channel configuration, beta staging, pinning, rollback, the release feed, and
Firefox's separate signing and update model are all in `OspreyProxy/docs/updates.md`.
