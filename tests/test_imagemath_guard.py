"""Guard against the Pillow ImageMath code path while its CVE has no upstream fix."""
import ast
from pathlib import Path


def test_server_code_does_not_use_pillow_imagemath():
    for path in Path("app").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(alias.name != "PIL.ImageMath" for alias in node.names), path
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "PIL.ImageMath", path
                if node.module == "PIL":
                    assert all(alias.name != "ImageMath" for alias in node.names), path
            elif isinstance(node, ast.Attribute):
                assert node.attr != "ImageMath", path
            elif isinstance(node, ast.Name):
                assert node.id != "ImageMath", path
