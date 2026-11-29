"""Focused page-script/HTTP integration; does not claim graphical browser coverage."""
import os
from pathlib import Path
import shutil
import subprocess
import threading

import pytest

from webapp import Handler, LocalServer, get_catalog_metadata


def test_capabilities_follow_live_parser_registry():
    from show_parsers.registry import REGISTRY
    from schemas.operational_evidence_v1 import MAX_CAPTURES, MAX_CAPTURE_BYTES, MAX_TOTAL_BYTES

    metadata = get_catalog_metadata()
    assert metadata['audit_profile']['eligible_controls'] == 88
    assert metadata['audit_profile']['enriched_eligible_controls'] == 89
    assert metadata['audit_profile']['enriched_automatic_controls'] == 86
    assert metadata['operational_input'] == {
        'supported_commands': [name for name, adapter in REGISTRY.items() if adapter is not None],
        'max_captures': MAX_CAPTURES,
        'max_capture_bytes': MAX_CAPTURE_BYTES,
        'max_total_bytes': MAX_TOTAL_BYTES,
    }


def test_page_enriched_flow_through_http_worker():
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node.js required for the page-script harness')
    root = Path(__file__).resolve().parents[1]
    with LocalServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            completed = subprocess.run(
                [node, str(root / 'tests/ui_enriched_flow.cjs')], cwd=root,
                env={**os.environ, 'UI_TEST_URL': f'http://127.0.0.1:{server.server_port}'},
                capture_output=True, text=True, encoding='utf-8', timeout=150,
            )
            assert completed.returncode == 0, completed.stdout + completed.stderr
            assert 'UI flow OK' in completed.stdout
        finally:
            server.shutdown()
            thread.join(timeout=5)
