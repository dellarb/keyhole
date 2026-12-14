# Keyhole

Install, start, then open the Web UI. Create a named API key, grant explicit entities and choose Read, Write or Custom service permissions.

Copy the secret when it appears; it cannot be retrieved later. The API uses port 8765 by default, configurable under the add-on's Network settings. Use Authorization: Bearer YOUR_KEY. Administration is available only through HA Ingress.

This beta constrains direct API targets, not indirect effects from Home Assistant automations or integrations. Known media groups are excluded using a fresh registry-backed check; media writes fail closed if that check fails. In HA 2026.11, Supervisor may report an empty unknown_error while the image builds and installed: false until startup. Check build logs and verify successful startup rather than relying on that status alone. Use a non-critical device first. Do not expose the HTTP API over untrusted networks without encryption.

See the [repository README](https://github.com/dellarb/keyhole) for supported endpoints, examples and limitations.
