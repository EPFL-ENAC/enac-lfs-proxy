import secrets
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from api.config import config
from api.services.auth import clear_user_permissions_cache, generate_token
from api.services.ip import ensure_ip_allowed

router = APIRouter()
security = HTTPBasic()
STATE_COOKIE = "lfs_oauth_state"


@router.get("/login")
async def login(request: Request):
    """Redirects the user to the GitHub OAuth2 authorization page."""
    await ensure_ip_allowed(request)

    params = {
        "client_id": config.GITHUB_CLIENT_ID,
        "redirect_uri": f"{config.APP_URL}/auth/callback",
        # "repo": GitHub shows the permissions on a private repository only with this scope.
        "scope": "read:user repo",
        # GitHub sends this value back to the callback. It must match the cookie, so that
        # only the browser that started the login can finish it (RFC 6749, section 10.12).
        "state": secrets.token_urlsafe(16),
    }
    github_authorize_url = f"https://github.com/login/oauth/authorize?{urlencode(params)}"
    response = RedirectResponse(url=github_authorize_url)
    response.set_cookie(
        STATE_COOKIE,
        params["state"],
        max_age=600,
        httponly=True,
        secure=config.APP_URL.startswith("https://"),
        samesite="lax",
        path="/auth",
    )
    return response


@router.get("/callback")
async def callback(request: Request, code: str, state: str = ""):
    """Display the user's GitHub token for use with Git LFS."""
    expected = request.cookies.get(STATE_COOKIE, "")
    if not state or not secrets.compare_digest(state.encode(), expected.encode()):
        raise HTTPException(status_code=400, detail="This login did not start in this browser. Open /auth/login again.")
    token = await generate_token(code)
    response = Response(
        content=f"Your GitHub token is:\n\n{token}\n\nUse this token as your password for Git LFS operations.",
        media_type="text/plain",
        # The page shows a token: no cache must keep it.
        headers={"Cache-Control": "no-store"},
    )
    response.delete_cookie(STATE_COOKIE, path="/auth")
    return response


@router.post("/clear_permissions_cache")
def clear_cache_endpoint(
    credentials: HTTPBasicCredentials = Depends(security),
):
    """Clear the user permissions cache. Requires HTTP Basic Auth with FULL_ACCESS_USERNAME and FULL_ACCESS_TOKEN."""
    if (
        config.FULL_ACCESS_USERNAME is None
        or config.FULL_ACCESS_TOKEN is None
        or not secrets.compare_digest(credentials.username.encode(), config.FULL_ACCESS_USERNAME.encode())
        or not secrets.compare_digest(credentials.password.encode(), config.FULL_ACCESS_TOKEN.encode())
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    clear_user_permissions_cache()
    return {"detail": "User permissions cache cleared."}
