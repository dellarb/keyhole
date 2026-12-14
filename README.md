# Keyhole

**Fine-grained API keys for Home Assistant.** Give an application, script or agent access to individual devices without giving it a Home Assistant token.

Keyhole is a small Home Assistant add-on (Go, SQLite, embedded UI). It exposes a deliberately limited subset of the native HA REST API and keeps its privileged upstream credential inside the add-on.

**Status: 0.1.1 beta.** The initial 0.1.0 release was exercised on a live HA 2026.11 test instance; the media-group fix in 0.1.1 requires a repeat live test. Not independently security audited. Use a non-critical test device first.

## Install

Requires Home Assistant OS or another installation with a functioning Supervisor and add-on store, on amd64 or aarch64.

1. Open **Settings → Apps (Add-ons) → App store**.
2. Open the store menu (three dots) → **Repositories**.
3. Add `https://github.com/dellarb/keyhole`.
4. Find **Keyhole** and click Install. Home Assistant builds the container on your host; the build runs unit tests.
5. Start the add-on and open its Web UI via Ingress. No separate login.
6. Create a key; select entities and permissions, then copy the secret.
7. Use the HA host address and the mapped API port (default 8765). The API listener is separate from the administrative UI.

[Open repository in Home Assistant](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fdellarb%2Fkeyhole)

### Install troubleshooting

On a live HA 2026.11 test instance, Supervisor's install request returned an empty `unknown_error` while the image was building, and add-on info reported `installed: false` until the add-on was started. This is an observed behavior, not a guaranteed indication of success: inspect Supervisor/build logs, refresh the store and verify that the add-on can start and its Ingress UI opens. Do not repeatedly reinstall while a build is active.

## Client examples

```sh
export KEYHOLE_URL=http://homeassistant.local:8765
export KEYHOLE_KEY='your-copied-key'
curl -H "Authorization: Bearer $KEYHOLE_KEY" "$KEYHOLE_URL/api/states"
curl -H "Authorization: Bearer $KEYHOLE_KEY" "$KEYHOLE_URL/api/states/switch.server"
curl -X POST -H "Authorization: Bearer $KEYHOLE_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"entity_id":"switch.server"}' "$KEYHOLE_URL/api/services/switch/turn_off"
```

## Permissions

Each key has a name, independent read permission, write mode (none, all supported actions or explicitly selected actions), optional expiry, IP/CIDR allowlist, request limit and write cooldown. A key has no access until explicit entities are selected. Keys can be suspended, edited, rotated or deleted. Only the secret hash is stored; the raw secret is shown once.

## Supported API

| Method | Path | Notes |
|---|---|---|
| GET | /api/ | Connectivity |
| GET | /api/states | Only granted readable entities |
| GET | /api/states/{entity_id} | One readable entity |
| GET | /api/services | Synthesized scoped service catalogue |
| POST | /api/services/{domain}/{service} | One explicit entity_id, validated parameters |

All other routes, query parameters, websocket requests, alternate target selectors and unknown service parameters are blocked. Service responses are deliberately empty arrays instead of forwarding potentially unrelated state changes. State attributes are reduced to an allowlisted subset; this is **not** a full drop-in HA API. Read the resulting state separately if you also have read permission.

Supported write domains include switch, light, fan, input_boolean, cover, climate, number, input_number, select, input_select, humidifier, media_player and lock. The exact catalogue and parameter constraints are in [policy.go](keyhole/policy.go). A service may still be unsupported by a particular device.

## Security boundaries

- The upstream credential is privileged. A compromised Keyhole process or Home Assistant instance is outside the guarantee.
- Home Assistant service calls can trigger automations and other indirect effects. Recognizable groups are blocked for writes. Media writes also require a fresh internal registry-backed check using a fixed HA template: known Google Cast group models, HA Group/Universal media integrations and Cast entities with missing or unknown device models are excluded. If the check fails, media writes fail closed; no caller-controlled template API is exposed. A custom integration, hidden group, dynamically grouped player or automation can still affect other devices. **Grant only entities and services you trust to have the intended effects.** Keyhole enforces direct API targets, not physical or automation isolation.
- Read grants expose the entity's state and selected scalar attributes. Do not grant sensitive entities to untrusted callers. Grants track HA entity IDs, not immutable device identities: revoke or review grants before renaming, deleting, replacing or reusing entity IDs. Service discovery reports granted catalogue entries, not a guarantee that every device supports them or passes runtime group checks.
- The admin listener is not mapped to a host port; only the Supervisor ingress source is accepted. The API listener never serves admin endpoints.
- HTTP only: use a trusted encrypted private network or HTTPS reverse proxy on untrusted networks. IP rules use the actual peer; if proxied they see the proxy, not its forwarded headers.
- Rate limits are fixed-window, and cooldowns are per key. Both are in-memory and reset on restart. A request already in flight can finish before revocation is acknowledged.
- SQLite contains hashed keys, configuration and audit records. Audit retention defaults to 30 days, capped at 100,000 recent records; credentials and full payloads are never logged. If an upstream call succeeds but the final audit update fails, the API may report failure even though the action took effect. Check device state before retrying.
- The gateway serializes API operations for straightforward authorization and audit ordering. Intended for modest local automation loads, not high-throughput multi-tenant use.

No standalone mode, MCP, websockets, scheduling, reverse proxy or native TLS.

## Development

Requires Go 1.23+ with CGO and SQLite development headers. On Debian/Ubuntu install build-essential and libsqlite3-dev.

```sh
cd keyhole
go test -race ./...
go vet ./...
go build .
```

The add-on Dockerfile runs tests before building. Live installation and negative-path testing against your HA deployment remain required before relying on Keyhole for sensitive equipment.
