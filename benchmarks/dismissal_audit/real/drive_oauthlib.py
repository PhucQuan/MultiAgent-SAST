"""Driver: the attacker controls the ``callback`` query parameter of the token revocation endpoint (JSONP enabled)."""
from urllib.parse import quote

from oauthlib.oauth2 import RequestValidator
from oauthlib.oauth2.rfc6749.endpoints.revocation import RevocationEndpoint


class Validator(RequestValidator):
    def client_authentication_required(self, request, *a, **k):
        return False

    def authenticate_client_id(self, client_id, request, *a, **k):
        return True

    def revoke_token(self, token, hint, request, *a, **k):
        return None


def view(value):
    endpoint = RevocationEndpoint(Validator())
    endpoint.enable_jsonp = True
    body = "token=t&client_id=c&callback=" + quote(value)
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    return endpoint.create_revocation_response("https://as.example/revoke", "POST", body, headers)[1]
