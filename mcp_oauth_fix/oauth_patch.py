import base64
import hmac
from urllib.parse import unquote

import frappe
from frappe.oauth import OAuthWebRequestValidator as V

_orig_authenticate_client = V.authenticate_client


_OAUTH_PATHS = (
	"/api/method/frappe.integrations.oauth2.get_token",
	"/api/method/frappe.integrations.oauth2.revoke_token",
)


def _basic_creds(header):
	scheme, _, creds = (header or "").partition(" ")
	if scheme.lower() != "basic":
		return None
	try:
		cid, secret = base64.b64decode(creds).decode().split(":", 1)
	except Exception:
		return False
	return unquote(cid), unquote(secret)  # RFC 6749 2.3.1: form-urlencoded


def _authenticate_client(self, request, *args, **kwargs):
	# ponytail: v16 ignores HTTP Basic at /token; drop once upstream fix reaches v16
	if not request.client_id:
		creds = frappe.flags.mcp_basic_creds
		if creds is False:
			return False
		if creds:
			cid, secret = creds
			stored = frappe.db.get_value("OAuth Client", cid, "client_secret")
			if not stored or not hmac.compare_digest(secret, stored):
				return False
			request.client_id = cid
	return _orig_authenticate_client(self, request, *args, **kwargs)


def _uris(client_id):
	# registration saves one URI per line; v16 splits on spaces only. split() handles both.
	row = frappe.db.get_value("OAuth Client", client_id, ["redirect_uris", "default_redirect_uri"], as_dict=True)
	if not row:
		return []
	return (row.redirect_uris or "").split() or [row.default_redirect_uri]


def _validate_redirect_uri(self, client_id, redirect_uri, request, *args, **kwargs):
	return redirect_uri in _uris(client_id)


def _confirm_redirect_uri(self, client_id, code, redirect_uri, client, *args, **kwargs):
	return redirect_uri in _uris(client_id)


_orig_validate_scopes = V.validate_scopes


def _validate_scopes(self, client_id, scopes, client, request, *args, **kwargs):
	# v16 advertises scope "mcp" but dynamic registration without a scope stores "all",
	# so Gemini's scope=mcp request fails with invalid_scope. An mcp token is narrower
	# (MCP endpoint only), so any registered client may ask for it.
	if list(scopes) == ["mcp"]:
		return True
	return _orig_validate_scopes(self, client_id, scopes, client, request, *args, **kwargs)


V.authenticate_client = _authenticate_client
V.validate_scopes = _validate_scopes
V.validate_redirect_uri = _validate_redirect_uri
V.confirm_redirect_uri = _confirm_redirect_uri


def apply():
	"""before_request: runs before frappe.auth.validate_auth, which would treat the
	OAuth client's Basic credentials as an API key and reject the request with 401."""
	req = frappe.request
	if req.path not in _OAUTH_PATHS:
		return
	creds = _basic_creds(req.environ.get("HTTP_AUTHORIZATION"))
	if creds is None:
		return
	frappe.flags.mcp_basic_creds = creds
	req.environ.pop("HTTP_AUTHORIZATION")  # headers are a live view of environ
