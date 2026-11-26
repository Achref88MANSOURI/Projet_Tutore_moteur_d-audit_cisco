import http.client
import json
import threading

import pytest

from webapp import Handler, LocalServer


def test_only_one_listener_serves_analysis_with_current_schema():
    with LocalServer(('127.0.0.1', 0), Handler) as server:
        with pytest.raises(OSError):
            with LocalServer(server.server_address, Handler):
                pass

        thread = threading.Thread(target=server.handle_request, daemon=True)
        thread.start()
        connection = http.client.HTTPConnection(*server.server_address, timeout=30)
        try:
            connection.request('POST', '/api/analyze', json.dumps({
                'configuration': 'interface Loopback1\n ip mtu 1400\nend\n',
                'os_family': 'ios',
                'input_completeness': 'complete',
            }), {'Content-Type': 'application/json'})
            response = connection.getresponse()
            assert response.status == 200
            payload = json.loads(response.read())
            assert len(payload['audit']['findings']) == 88
            assert any(issue.get('bgp_password_independent') is True
                       for issue in payload['normalized']['routing']['integrity_issues'])
        finally:
            connection.close()
            thread.join(timeout=5)
