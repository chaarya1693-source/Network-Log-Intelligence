"""
database_app/management/commands/create_initial_admin.py

Create the first dashboard admin account without hardcoded credentials.
Reads DJANGO_ADMIN_USERNAME / DJANGO_ADMIN_EMAIL / DJANGO_ADMIN_PASSWORD
from environment if provided, or prompts interactively. Validates against
all configured AUTH_PASSWORD_VALIDATORS (minimum length 12).
"""
from __future__ import annotations

import getpass
import os

from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Create the initial admin superuser interactively or from env vars (no default password).'

    def handle(self, *args, **options):
        User = get_user_model()
        username = (os.environ.get('DJANGO_ADMIN_USERNAME') or '').strip()
        email = (os.environ.get('DJANGO_ADMIN_EMAIL') or '').strip()
        password = os.environ.get('DJANGO_ADMIN_PASSWORD') or ''

        if not username:
            username = input('Admin username: ').strip()
        if not username:
            raise CommandError('Username cannot be empty.')
        if User.objects.filter(username=username).exists():
            raise CommandError(f'User {username!r} already exists.')

        if not email:
            email = input('Admin email (optional): ').strip()

        if not password:
            password = getpass.getpass('Admin password (min 12 chars): ')
            confirm = getpass.getpass('Confirm password: ')
            if password != confirm:
                raise CommandError('Passwords do not match.')

        try:
            candidate = User(username=username, email=email)
            validate_password(password, user=candidate)
        except ValidationError as exc:
            raise CommandError('Password rejected: ' + '; '.join(exc.messages))

        User.objects.create_superuser(username=username, email=email, password=password)
        self.stdout.write(self.style.SUCCESS(f'Created admin user {username!r}.'))
