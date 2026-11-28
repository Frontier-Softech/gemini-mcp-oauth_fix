import base64
from types import SimpleNamespace
from unittest.mock import patch

from mcp_oauth_fix import oauth_patch as p


def _req(auth=None):
	return SimpleNamespace(client_id=None, client=None, headers={"Authorization": auth} if auth else {})


def test():
	basic = "Basic " + base64.b64encode(b"abc:s3cret").decode()
	with patch.object(p.frappe.db, "get_value", return_value="s3cret"), patch.object(p, "_orig_authenticate_client", return_value=True):
		r = _req(basic)
		assert p._authenticate_client(None, r) is True and r.client_id == "abc"
		assert p._authenticate_client(None, _req("Basic " + base64.b64encode(b"abc:wrong").decode())) is False
		assert p._authenticate_client(None, _req("Basic !!notb64")) is False

	row = SimpleNamespace(redirect_uris="https://a/x\nhttps://b/y", default_redirect_uri="https://a/x")
	with patch.object(p.frappe.db, "get_value", return_value=row):
		assert p._validate_redirect_uri(None, "c", "https://b/y", None)
		assert not p._validate_redirect_uri(None, "c", "https://evil/y", None)
	print("ok")


if __name__ == "__main__":
	test()
