"""Flask helpers shared by the two web front-ends (HTTPS, TLS 1.3 only)."""

from __future__ import annotations

import functools
import hmac
import ssl
from pathlib import Path
from typing import Dict

from flask import Flask, redirect, render_template, request, session, url_for
from jinja2 import ChoiceLoader, FileSystemLoader

from .. import net
from .common import Identity

TEMPLATES = Path(__file__).parent / "templates"


def https_context(identity: Identity) -> ssl.SSLContext:
    """Browser-facing: server-auth only, TLS 1.3 pinned like every other port."""
    return net.server_context(str(identity.cert_file), str(identity.key_file), require_client_cert=False)


def make_app(name: str, secret_key: str, passwords: Dict[str, str]) -> Flask:
    """Flask app with a password login; ``session['user']`` holds the username."""
    app = Flask(name)
    app.jinja_loader = ChoiceLoader([FileSystemLoader(str(TEMPLATES / name)), FileSystemLoader(str(TEMPLATES))])
    app.config.update(
        SECRET_KEY=secret_key,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
    )

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            expected = passwords.get(username)
            if expected is not None and hmac.compare_digest(expected.encode(), password.encode()):
                session.clear()
                session["user"] = username
                return redirect(url_for("home"))
            error = "Sai tên đăng nhập hoặc mật khẩu"
        return render_template("login.html", error=error)

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    return app


def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper
