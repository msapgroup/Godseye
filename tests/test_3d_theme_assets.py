from fastapi.testclient import TestClient
from app.main import app


def test_dimensional_theme_assets_are_served_with_correct_types():
    client = TestClient(app)
    for path, content_type in [
        ('/assets/visual/operations-3d.css', 'text/css'),
        ('/assets/visual/operations-icons.png', 'image/png'),
        ('/assets/visual/security-icons.png', 'image/png'),
        ('/assets/visual/admin-icons.png', 'image/png'),
    ]:
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers['content-type'].startswith(content_type)
        assert len(response.content) > 100
