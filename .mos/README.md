# SiteWatcher MOS package

Installs SiteWatcher on [My Own Suite](https://myownsuite.org) as an external app. Paste `https://github.com/NikKurkov/sitewatcher` into the Apps search in Suite Manager.

## Service

One service, `sitewatcher`, built from the upstream image pinned by digest. Its entrypoint runs `sitewatcher worker` in the background, restarted if it exits, and `sitewatcher web` in the foreground. They run in one container because a MOS volume belongs to one service, and both processes use the same SQLite database.

## Environment

| Variable | Value |
| --- | --- |
| `DATABASE_PATH` | `/data/sitewatcher.db` |
| `SITEWATCHER_WEB_BIND` | `0.0.0.0`, so the MOS proxy can reach the web app |
| `SITEWATCHER_WEB_ALLOWED_HOSTS` | `127.0.0.1`, `localhost` (the MOS health probe) and the app's public host |
| `SITEWATCHER_WEB_TRUST_PROXY` | `1`: the MOS proxy sets `X-Forwarded-Proto` |
| `MOS_APP_SCHEME` | The entrypoint sets `SITEWATCHER_WEB_HTTPS=1` when this is `https`, so cookies are secure only where they can be |

## Volume

`data` at `/data`: the database, the web secret key, and the cache.

## Owner account

`mos-account` does what `sitewatcher setup` does, without a terminal. It reads `{username, email, password}` from stdin, creates the owner and their workspace (or updates the existing owner's name and password), checks the password against SiteWatcher's own rules, and clears any login lockout. The email becomes the workspace's notification address on first install.

## Health

`GET /healthz` on port 8080.
