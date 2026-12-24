"""
database_app/auth_audit.py -- Record authentication lifecycle events in AuditLog.

Logs login success, login failure, lockout, and logout with username and client IP.
NEVER logs passwords or credentials.
"""
from __future__ import annotations

import logging

from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)

logger = logging.getLogger('forensics.auth')


def _client_ip(request) -> str:
    if request is None:
        return ''
    xff = request.META.get('HTTP_X_FORWARDED_FOR', '')
    if xff:
        return xff.split(',', 1)[0].strip()[:64]
    return str(request.META.get('REMOTE_ADDR', '') or '')[:64]


def _write_auth_audit(actor: str, action: str, ip: str, outcome: str, extra: dict | None = None) -> None:
    try:
        from database_app.models import AuditLog

        detail = {'username': actor, 'ip': ip}
        if extra:
            detail.update(extra)
        AuditLog.objects.create(
            actor=(actor or 'anonymous')[:150],
            action=action,
            target='dashboard',
            detail=detail,
            outcome=outcome,
        )
    except Exception as exc:
        logger.debug("auth_audit write skipped: %s", exc)


def on_user_logged_in(sender, request, user, **kwargs):
    username = getattr(user, 'get_username', lambda: '')() or str(user)
    _write_auth_audit(username, 'auth_login_success', _client_ip(request), 'ok')


def on_user_logged_out(sender, request, user, **kwargs):
    username = getattr(user, 'get_username', lambda: '')() if user is not None else 'anonymous'
    _write_auth_audit(username, 'auth_logout', _client_ip(request), 'ok')


def on_user_login_failed(sender, credentials, request, **kwargs):
    # Never record password or any secret value from credentials
    username = str((credentials or {}).get('username') or '')[:150]
    _write_auth_audit(username or 'unknown', 'auth_login_failed', _client_ip(request), 'failed')


def on_user_locked_out(sender, request, username=None, ip_address=None, **kwargs):
    ip = str(ip_address or _client_ip(request))[:64]
    actor = str(username or 'unknown')[:150]
    _write_auth_audit(actor, 'auth_lockout', ip, 'locked')


def connect_auth_audit_signals() -> None:
    user_logged_in.connect(on_user_logged_in, dispatch_uid='audit_user_logged_in')
    user_logged_out.connect(on_user_logged_out, dispatch_uid='audit_user_logged_out')
    user_login_failed.connect(on_user_login_failed, dispatch_uid='audit_user_login_failed')
    try:
        from axes.signals import user_locked_out
        user_locked_out.connect(on_user_locked_out, dispatch_uid='audit_user_locked_out')
    except ImportError:
        pass
