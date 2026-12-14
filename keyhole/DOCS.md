# Keyhole

Install, start, then open the Web UI. Create a named API key, grant explicit entities and choose Read, Write or Custom service permissions.

Copy the secret when it appears; it cannot be retrieved later. The API uses port 8765 by default, configurable under the add-on's Network settings. Use Authorization: Bearer YOUR_KEY. Administration is available only through HA Ingress.

This initial beta constrains direct API targets, not indirect effects from Home Assistant automations or integrations. Use a non-critical device first. Do not expose the HTTP API over untrusted networks without encryption.

See the [repository README](https://github.com/dellarb/keyhole) for supported endpoints, examples and limitations.
