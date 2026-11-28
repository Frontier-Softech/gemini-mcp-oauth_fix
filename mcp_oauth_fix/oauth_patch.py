import base64
import hmac
from urllib.parse import unquote

import frappe
from frappe.oauth import OAuthWebRequestValidator as V

_orig_authenticate_client = V.authenticate_client


def _basic_creds(request):
	scheme, _, creds = (request.headers.get("Authorization") or "").partition(" ")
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
		creds = _basic_creds(request)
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


V.authenticate_client = _authenticate_client
V.validate_redirect_uri = _validate_redirect_uri
V.confirm_redirect_uri = _confirm_redirect_uri


def apply():
	pass  # patch is applied on import
