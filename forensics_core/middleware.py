"""
forensics_core/middleware.py -- Security response headers and per-request CSP nonce.
"""
from __future__ import annotations

import secrets


class SecurityHeadersMiddleware:
    """Attach X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and strict CSP."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        nonce = secrets.token_urlsafe(16)
        request.csp_nonce = nonce

        response = self.get_response(request)
        response.setdefault('X-Content-Type-Options', 'nosniff')
        response.setdefault('X-Frame-Options', 'DENY')
        response.setdefault('Referrer-Policy', 'same-origin')

        if 'Content-Security-Policy' not in response:
            # Keep /usb/ working untouched while enforcing nonce-only scripts everywhere else
            if request.path.startswith('/usb/'):
                script_src = "script-src 'self' 'unsafe-inline'"
            else:
                script_src = f"script-src 'self' 'nonce-{nonce}'"
            csp = (
                "default-src 'self'; "
                "img-src 'self' data:; "
                "font-src 'self'; "
                "style-src 'self' 'unsafe-inline'; "
                f"{script_src}; "
                "connect-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self'"
            )
            response['Content-Security-Policy'] = csp
        return response
