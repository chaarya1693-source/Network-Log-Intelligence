from django.apps import AppConfig
from django.db.backends.signals import connection_created


def _configure_sqlite_pragma(sender, connection, **kwargs):
    """Enable WAL mode and 30s busy_timeout on SQLite to reduce concurrent write contention."""
    if connection.vendor == 'sqlite':
        with connection.cursor() as cursor:
            cursor.execute('PRAGMA journal_mode=WAL;')
            cursor.execute('PRAGMA synchronous=NORMAL;')
            cursor.execute('PRAGMA busy_timeout=30000;')


class DatabaseAppConfig(AppConfig):
    name = 'database_app'

    def ready(self):
        connection_created.connect(_configure_sqlite_pragma, dispatch_uid='sqlite_wal_pragma')
        from database_app.auth_audit import connect_auth_audit_signals
        connect_auth_audit_signals()
