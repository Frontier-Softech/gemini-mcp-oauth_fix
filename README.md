# MCP OAuth Fix

Lets Gemini (and other MCP clients using dynamic client registration) connect to Frappe v16:

- `/token` accepts `client_secret_basic` (HTTP Basic) client auth, which v16 advertises but ignores.
- Redirect URIs match whether stored one-per-line (how registration saves them) or space-separated.

Remove once upstream Frappe v16 ships both fixes.
