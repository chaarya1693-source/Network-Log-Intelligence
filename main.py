"""
main.py -- Orchestrator for HPC-Accelerated AI-Enhanced Digital Forensics System Stage 1.
Starts collectors and Django dev server together.

Usage:
    .venv\\Scripts\\python.exe main.py [--collectors usb,file,network,android] [--port 8000]

NOTE: Binds to 127.0.0.1 (loopback only). Use --host 0.0.0.0 only on an explicitly
      isolated lab network.
"""
import argparse
import os
import sys
import signal
import time
import logging

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'forensics_core.settings')

import django
django.setup()

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
)
logger = logging.getLogger('main')


def load_config() -> dict:
    """Load configuration from config/settings.yaml."""
    import yaml
    config_path = os.path.join(os.path.dirname(__file__), 'config', 'settings.yaml')
    try:
        with open(config_path, 'r') as f:
            return yaml.safe_load(f) or {}
    except Exception as exc:
        logger.warning(f"Could not load config: {exc} -- using defaults")
        return {}


def start_collectors(names: list, config: dict) -> dict:
    """
    Initialize and start selected collectors via the shared collector_manager.
    Returns the registry dict.
    """
    from collectors.collector_manager import build_default_registry

    # Inject enabled list from CLI into config
    merged = {**config, 'enabled_collectors': names, 'project_root': os.path.dirname(__file__)}
    registry = build_default_registry(merged)

    for name, collector in registry.items():
        try:
            collector.start()
        except Exception as exc:
            logger.error(f"Failed to start {name}: {exc}")

    return registry


def stop_all(registry: dict):
    """Gracefully stop all running collectors."""
    logger.info("Stopping all collectors...")
    for name, collector in registry.items():
        try:
            if collector.is_running:
                collector.stop()
                logger.info(f"{name} stopped")
        except Exception as exc:
            logger.error(f"Error stopping {name}: {exc}")


def run_django_server(host: str = '127.0.0.1', port: int = 8000):
    """Start Django development server in this thread (blocking)."""
    from django.core.management import call_command
    logger.info(f"Starting Django server at http://{host}:{port}/")
    try:
        call_command('runserver', f'{host}:{port}', '--noreload')
    except KeyboardInterrupt:
        pass


def main():
    parser = argparse.ArgumentParser(description='ForensicsOS Stage 1 Orchestrator')
    parser.add_argument('--collectors', default='file',
                        help='Comma-separated: usb,file,network,android')
    parser.add_argument('--port', type=int, default=8000, help='Django server port (default: 8000)')
    parser.add_argument('--host', default='127.0.0.1',
                        help='Bind address (default: 127.0.0.1). '
                             'Use 0.0.0.0 only on an isolated lab network.')
    parser.add_argument('--no-server', action='store_true', help='Skip Django server')
    args = parser.parse_args()

    collector_names = [c.strip().lower() for c in args.collectors.split(',')]
    config = load_config()

    logger.info("=== ForensicsOS Stage 1 Starting ===")
    logger.info(f"Collectors: {collector_names}")
    logger.info(f"Dashboard: http://{args.host}:{args.port}/")
    logger.info(f"API:       http://{args.host}:{args.port}/api/")

    registry = start_collectors(collector_names, config)
    logger.info(f"Started {len(registry)} collector(s)")

    def shutdown(signum, frame):
        logger.info("Received shutdown signal")
        stop_all(registry)
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    if args.no_server:
        logger.info("Running collectors only (no Django server)")
        try:
            while True:
                time.sleep(10)
                for name, c in registry.items():
                    logger.info(
                        f"  {name}: events={c.total_events}, "
                        f"errors={c.total_errors}, running={c.is_running}"
                    )
        except KeyboardInterrupt:
            stop_all(registry)
    else:
        try:
            run_django_server(args.host, args.port)
        finally:
            stop_all(registry)


if __name__ == '__main__':
    main()
