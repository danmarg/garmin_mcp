"""
Simple personal OAuth 2.0 provider for the Garmin MCP server.

Implements authorization code + PKCE flow. Tokens are persisted to
/root/.garminconnect/oauth_state.json so they survive machine restarts.
"""

import json
import secrets
import time
from pathlib import Path

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

_STATE_FILE = Path("/root/.garminconnect/oauth_state.json")


class _AuthCode:
    def __init__(self, code, client_id, redirect_uri, redirect_uri_provided_explicitly, code_challenge, code_challenge_method, scopes):
        self.code = code
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.redirect_uri_provided_explicitly = redirect_uri_provided_explicitly
        self.code_challenge = code_challenge
        self.code_challenge_method = code_challenge_method
        self.scopes = scopes
        self.expires_at = time.time() + 300  # 5 min


class PersonalOAuthProvider(OAuthAuthorizationServerProvider):
    def __init__(self, server_url: str):
        self._server_url = server_url.rstrip("/")
        self._clients: dict[str, OAuthClientInformationFull] = {}
        self._auth_codes: dict[str, _AuthCode] = {}
        self._access_tokens: dict[str, AccessToken] = {}
        self._refresh_tokens: dict[str, RefreshToken] = {}
        self._load()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _load(self):
        if not _STATE_FILE.exists():
            return
        try:
            data = json.loads(_STATE_FILE.read_text())
            for t in data.get("access_tokens", []):
                self._access_tokens[t["token"]] = AccessToken(**t)
            for t in data.get("refresh_tokens", []):
                self._refresh_tokens[t["token"]] = RefreshToken(**t)
        except Exception:
            pass

    def _save(self):
        _STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "access_tokens": [t.model_dump() for t in self._access_tokens.values()],
            "refresh_tokens": [t.model_dump() for t in self._refresh_tokens.values()],
        }
        _STATE_FILE.write_text(json.dumps(data))

    # ------------------------------------------------------------------
    # Token verifier (used by BearerAuthBackend)
    # ------------------------------------------------------------------

    async def verify_token(self, token: str) -> AccessToken | None:
        return await self.load_access_token(token)

    # ------------------------------------------------------------------
    # OAuthAuthorizationServerProvider implementation
    # ------------------------------------------------------------------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self._clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        self._clients[client_info.client_id] = client_info

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        from urllib.parse import urlencode
        query = urlencode({
            "client_id": client.client_id,
            "redirect_uri": str(params.redirect_uri),
            "redirect_uri_provided_explicitly": str(params.redirect_uri_provided_explicitly),
            "state": params.state or "",
            "code_challenge": params.code_challenge or "",
            "code_challenge_method": "S256",
            "scopes": " ".join(params.scopes or []),
        })
        return f"{self._server_url}/approve?{query}"

    def create_auth_code(self, client_id, redirect_uri, redirect_uri_provided_explicitly, code_challenge, code_challenge_method, scopes) -> str:
        code = secrets.token_urlsafe(32)
        self._auth_codes[code] = _AuthCode(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            redirect_uri_provided_explicitly=redirect_uri_provided_explicitly == "True",
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            scopes=scopes,
        )
        return code

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str):
        ac = self._auth_codes.get(authorization_code)
        if ac and ac.expires_at > time.time() and ac.client_id == client.client_id:
            return ac
        return None

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code) -> OAuthToken:
        del self._auth_codes[authorization_code.code]

        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(32)
        expires_at = int(time.time()) + 3600 * 24 * 30  # 30 days

        self._access_tokens[access_token] = AccessToken(
            token=access_token,
            client_id=client.client_id,
            scopes=authorization_code.scopes or [],
            expires_at=expires_at,
        )
        self._refresh_tokens[refresh_token] = RefreshToken(
            token=refresh_token,
            client_id=client.client_id,
            scopes=authorization_code.scopes or [],
        )
        self._save()

        return OAuthToken(
            access_token=access_token,
            token_type="bearer",
            expires_in=3600 * 24 * 30,
            refresh_token=refresh_token,
        )

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str):
        rt = self._refresh_tokens.get(refresh_token)
        if rt and rt.client_id == client.client_id:
            return rt
        return None

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token, scopes) -> OAuthToken:
        del self._refresh_tokens[refresh_token.token]
        old_tokens = [k for k, v in self._access_tokens.items() if v.client_id == client.client_id]
        for k in old_tokens:
            del self._access_tokens[k]

        access_token = secrets.token_urlsafe(32)
        new_refresh = secrets.token_urlsafe(32)
        expires_at = int(time.time()) + 3600 * 24 * 30

        self._access_tokens[access_token] = AccessToken(
            token=access_token,
            client_id=client.client_id,
            scopes=refresh_token.scopes or [],
            expires_at=expires_at,
        )
        self._refresh_tokens[new_refresh] = RefreshToken(
            token=new_refresh,
            client_id=client.client_id,
            scopes=refresh_token.scopes or [],
        )
        self._save()

        return OAuthToken(
            access_token=access_token,
            token_type="bearer",
            expires_in=3600 * 24 * 30,
            refresh_token=new_refresh,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        at = self._access_tokens.get(token)
        if at and (at.expires_at is None or at.expires_at > int(time.time())):
            return at
        return None

    async def revoke_token(self, token) -> None:
        if isinstance(token, AccessToken):
            self._access_tokens.pop(token.token, None)
        elif isinstance(token, RefreshToken):
            self._refresh_tokens.pop(token.token, None)
        self._save()


_APPROVE_HTML = """\
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Garmin MCP — Authorize</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 480px; margin: 80px auto; padding: 0 20px; }}
    h1 {{ font-size: 1.4rem; margin-bottom: .5rem; }}
    p {{ color: #555; margin-bottom: 1.5rem; }}
    .client {{ background: #f4f4f4; padding: 8px 12px; border-radius: 6px; font-family: monospace; font-size: .9rem; margin-bottom: 1.5rem; word-break: break-all; }}
    label {{ display: block; margin-bottom: .4rem; font-size: .9rem; color: #333; }}
    input[type=password] {{ width: 100%; padding: 8px 10px; font-size: 1rem; border: 1px solid #ccc; border-radius: 6px; margin-bottom: 1.2rem; box-sizing: border-box; }}
    .error {{ color: #dc2626; font-size: .9rem; margin-bottom: 1rem; }}
    button {{ padding: 10px 28px; font-size: 1rem; border: none; border-radius: 6px; cursor: pointer; }}
    .approve {{ background: #2563eb; color: white; margin-right: 8px; }}
    .deny {{ background: #e5e7eb; color: #333; }}
  </style>
</head>
<body>
  <h1>Authorize access to Garmin data</h1>
  <p>The following client is requesting access:</p>
  <div class="client">{client_id}</div>
  {error}
  <form method="post">
    <input type="hidden" name="client_id" value="{client_id}">
    <input type="hidden" name="redirect_uri" value="{redirect_uri}">
    <input type="hidden" name="redirect_uri_provided_explicitly" value="{redirect_uri_provided_explicitly}">
    <input type="hidden" name="state" value="{state}">
    <input type="hidden" name="code_challenge" value="{code_challenge}">
    <input type="hidden" name="code_challenge_method" value="{code_challenge_method}">
    <input type="hidden" name="scopes" value="{scopes}">
    <label for="secret">Server password</label>
    <input type="password" id="secret" name="secret" placeholder="Enter your GARMIN_MCP_API_KEY" autofocus>
    <button class="approve" name="action" value="approve">Approve</button>
    <button class="deny" name="action" value="deny">Deny</button>
  </form>
</body>
</html>
"""
