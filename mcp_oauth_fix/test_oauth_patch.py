import base64
from types import SimpleNamespace
from unittest.mock import patch

from mcp_oauth_fix import oauth_patch as p


def _req():
	return SimpleNamespace(client_id=None, client=None, headers={})


def _apply(auth, path="/api/method/frappe.integrations.oauth2.get_token"):
	environ = {"HTTP_AUTHORIZATION": auth}
	p.frappe.flags.mcp_basic_creds = None
	with patch.object(p.frappe, "request", SimpleNamespace(path=path, environ=environ), create=True):
		p.apply()
	return environ


def test():
	basic = "Basic " + base64.b64encode(b"abc:s3cret").decode()
	with patch.object(p.frappe.db, "get_value", return_value="s3cret"), patch.object(p, "_orig_authenticate_client", return_value=True):
		assert _apply(basic) == {}  # header stripped so validate_auth won't 401
		r = _req()
		assert p._authenticate_client(None, r) is True and r.client_id == "abc"
		_apply("Basic " + base64.b64encode(b"abc:wrong").decode())
		assert p._authenticate_client(None, _req()) is False
		_apply("Basic !!notb64")
		assert p._authenticate_client(None, _req()) is False
		assert _apply(basic, path="/api/method/ping") == {"HTTP_AUTHORIZATION": basic}  # other routes untouched

	row = SimpleNamespace(redirect_uris="https://a/x\nhttps://b/y", default_redirect_uri="https://a/x")
	with patch.object(p.frappe.db, "get_value", return_value=row):
		assert p._validate_redirect_uri(None, "c", "https://b/y", None)
		assert not p._validate_redirect_uri(None, "c", "https://evil/y", None)
	with patch.object(p, "_orig_validate_scopes", return_value=False):
		assert p._validate_scopes(None, "c", ["mcp"], None, None)
		assert not p._validate_scopes(None, "c", ["mcp", "all"], None, None)
		assert not p._validate_scopes(None, "c", ["openid"], None, None)
	print("ok")


if __name__ == "__main__":
	test()
