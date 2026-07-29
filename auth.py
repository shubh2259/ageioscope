from __future__ import annotations

import os
from dataclasses import asdict, dataclass
from hmac import compare_digest
from typing import Iterable, Mapping

import streamlit as st


ALL_ROLES = {
    "admin",
    "analyst",
    "catalog_reviewer",
    "procurement_reviewer",
    "auditor",
    "read_only",
}


@dataclass(frozen=True)
class Identity:
    username: str
    roles: tuple[str, ...]
    auth_method: str


def parse_roles(value: str | Iterable[str]) -> tuple[str, ...]:
    raw = value.split(",") if isinstance(value, str) else list(value)
    roles = {str(item).strip().lower() for item in raw if str(item).strip().lower() in ALL_ROLES}
    return tuple(sorted(roles or {"read_only"}))


def configured_password() -> str:
    try:
        secret_value = st.secrets.get("APP_PASSWORD", "")
    except Exception:
        secret_value = ""
    return str(secret_value or os.environ.get("APP_PASSWORD", "")).strip()


def proxy_identity_from_headers(headers: Mapping[str, str]) -> Identity | None:
    if os.environ.get("TRUST_PROXY_AUTH", "").strip().lower() not in {"1", "true", "yes"}:
        return None
    expected_secret = os.environ.get("PROXY_AUTH_SECRET", "").strip()
    supplied_secret = str(headers.get("X-Aegis-Proxy-Secret", headers.get("x-aegis-proxy-secret", ""))).strip()
    if len(expected_secret) < 32 or not compare_digest(supplied_secret, expected_secret):
        return None
    username = str(headers.get("X-Authenticated-User", headers.get("x-authenticated-user", ""))).strip()
    if not username:
        return None
    raw_roles = str(headers.get("X-Authenticated-Roles", headers.get("x-authenticated-roles", "read_only")))
    return Identity(username=username[:200], roles=parse_roles(raw_roles), auth_method="trusted_reverse_proxy")


def _set_identity(identity: Identity) -> None:
    st.session_state["identity"] = asdict(identity)
    st.session_state["authenticated"] = True


def current_identity() -> Identity:
    raw = st.session_state.get("identity") or {}
    return Identity(
        username=str(raw.get("username") or "anonymous"),
        roles=parse_roles(raw.get("roles") or ("read_only",)),
        auth_method=str(raw.get("auth_method") or "none"),
    )


def has_role(*roles: str) -> bool:
    identity_roles = set(current_identity().roles)
    return "admin" in identity_roles or bool(identity_roles.intersection({role.lower() for role in roles}))


def production_deployment() -> bool:
    """Treat hosted Render instances as production even if APP_ENV was omitted."""
    configured_environment = os.environ.get("APP_ENV", "").strip().lower()
    hosted_on_render = bool(os.environ.get("RENDER_SERVICE_ID")) or os.environ.get("RENDER", "").strip().lower() in {"1", "true", "yes"}
    return configured_environment in {"prod", "production"} or hosted_on_render


def require_role(*roles: str) -> bool:
    if has_role(*roles):
        return True
    st.error(f"This action requires one of these roles: {', '.join(roles)}.")
    return False


def require_login() -> bool:
    try:
        headers = st.context.headers
    except Exception:
        headers = {}
    proxy_identity = proxy_identity_from_headers(headers)
    if proxy_identity:
        _set_identity(proxy_identity)
        with st.sidebar:
            st.caption(f"Signed in as {proxy_identity.username} via company identity gateway")
        return True

    password = configured_password()
    production = production_deployment()
    password_fallback_allowed = os.environ.get("ALLOW_PASSWORD_AUTH_IN_PRODUCTION", "").lower() in {"1", "true", "yes"}
    if production and not password_fallback_allowed:
        st.error("Production access requires the trusted company identity gateway. Direct shared-password login is blocked.")
        return False
    if not password:
        if production:
            st.error("Production mode is enabled, but company proxy SSO or APP_PASSWORD is not configured. Deployment is blocked.")
            return False
        _set_identity(Identity("local-developer", tuple(sorted(ALL_ROLES)), "development_bypass"))
        st.warning("Development authentication bypass is active. Configure company identity before deployment.")
        return True

    if st.session_state.get("authenticated"):
        if not st.session_state.get("identity"):
            _set_identity(Identity("local-admin", tuple(sorted(ALL_ROLES)), "shared_password"))
        identity = current_identity()
        with st.sidebar:
            st.caption(f"Signed in as {identity.username} ({identity.auth_method})")
            if st.button("Log out"):
                st.session_state.authenticated = False
                st.session_state.pop("identity", None)
                st.rerun()
        return True

    st.title("AegisScope")
    st.caption("Sign in to access customer requirements, product databases, and reports.")
    entered = st.text_input("App password", type="password")
    if st.button("Sign in"):
        if compare_digest(entered, password):
            _set_identity(Identity("local-admin", tuple(sorted(ALL_ROLES)), "shared_password"))
            st.rerun()
        st.error("Invalid password.")
    return False
