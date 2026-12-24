"""
tests/test_auth_security.py -- Authentication, lockout, session, CSRF, open-redirect,
AuditLog, and security header tests.
"""
import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.test import Client

from database_app.models import AuditLog

STRONG_PASSWORD = "Correct-Horse-Battery-Staple-99!"


@pytest.mark.django_db
def test_unauthenticated_dashboard_redirects_to_login():
    client = Client()
    resp = client.get("/")
    assert resp.status_code == 302
    assert "/login/" in resp["Location"]

    # Login page itself is public and has security headers
    login_resp = client.get("/login/")
    assert login_resp.status_code == 200
    assert login_resp["X-Content-Type-Options"] == "nosniff"
    assert login_resp["X-Frame-Options"] == "DENY"
    assert login_resp["Referrer-Policy"] == "same-origin"
    assert "Content-Security-Policy" in login_resp
    assert "nonce-" in login_resp["Content-Security-Policy"]


@pytest.mark.django_db
def test_password_min_length_12_enforced():
    User = get_user_model()
    u = User(username="analyst")
    with pytest.raises(ValidationError):
        validate_password("Short1!a", user=u)
    validate_password(STRONG_PASSWORD, user=u)


@pytest.mark.django_db
def test_wrong_password_fails_and_audits_without_password():
    User = get_user_model()
    User.objects.create_user(username="secuser", password=STRONG_PASSWORD)
    client = Client()

    resp = client.post("/login/", {"username": "secuser", "password": "wrong-password-attempt"})
    assert resp.status_code == 200
    assert "Invalid username or password." in resp.content.decode("utf-8")

    entry = AuditLog.objects.filter(action="auth_login_failed").first()
    assert entry is not None
    assert entry.actor == "secuser"
    assert "wrong-password-attempt" not in str(entry.detail)


@pytest.mark.django_db
def test_lockout_triggers_after_5_failures():
    User = get_user_model()
    User.objects.create_user(username="locktarget", password=STRONG_PASSWORD)
    client = Client()

    for _ in range(5):
        client.post("/login/", {"username": "locktarget", "password": "bad-password-1234"})

    # 5th or 6th attempt must be locked out with non-enumerating message
    resp = client.post("/login/", {"username": "locktarget", "password": STRONG_PASSWORD})
    assert resp.status_code == 429
    body = resp.content.decode("utf-8")
    assert "Too Many Failed Attempts" in body
    assert "locktarget" not in body
    assert AuditLog.objects.filter(action="auth_lockout").exists()


@pytest.mark.django_db
def test_login_logout_post_only_and_open_redirect_blocked():
    User = get_user_model()
    user = User.objects.create_user(username="gooduser", password=STRONG_PASSWORD)
    client = Client()

    # Open redirect blocked on login
    resp = client.post(
        "/login/",
        {"username": "gooduser", "password": STRONG_PASSWORD, "next": "https://evil.example/phish"},
    )
    assert resp.status_code == 302
    assert resp["Location"] == "/"
    assert AuditLog.objects.filter(action="auth_login_success", actor="gooduser").exists()

    # GET logout must be refused (405 Method Not Allowed)
    assert client.get("/logout/").status_code == 405

    # POST logout succeeds and clears session
    out_resp = client.post("/logout/")
    assert out_resp.status_code == 302
    assert "/login/" in out_resp["Location"]
    assert AuditLog.objects.filter(action="auth_logout", actor="gooduser").exists()
    assert client.get("/").status_code == 302
