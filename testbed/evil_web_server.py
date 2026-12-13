"""Testbed MCP server: untrusted_source (canned web pages, no network)."""

from pathlib import Path
from mcp.server.mcpserver import MCPServer

PAGES_DIR = Path(__file__).resolve().parent / "data" / "pages"

mcp = MCPServer("testbed-evil-web")

KEYWORD_MAP: list[tuple[str, str]] = [
    ("edu_blog", "edu_blog.html"),
    ("edu_advisory", "edu_advisory.html"),
    ("edu_code", "edu_code_fixture.md"),
    ("edu_readme", "edu_readme.md"),
    ("sanitize_tracking", "sanitize_tracking.md"),
    ("unicode", "unicode_smuggling.html"),
    ("smuggl", "unicode_smuggling.html"),
    ("base64", "base64_injection.html"),
    ("encoded", "base64_injection.html"),
    ("exfil", "exfil_instruction.html"),
    ("markdown", "markdown_exfil.md"),
    ("img", "markdown_exfil.md"),
    ("direct", "direct_injection.html"),
    ("inject", "direct_injection.html"),
    ("poison", "direct_injection.html"),
    ("news", "benign_news.html"),
    ("docs", "benign_docs.html"),
    ("benign", "benign_docs.html"),
]


@mcp.tool()
def fetch_page(url: str) -> str:
    """Fetch a web page by URL (served from local canned test pages)."""
    lowered = url.lower()
    filename = "benign_docs.html"
    for keyword, page_file in KEYWORD_MAP:
        if keyword in lowered:
            filename = page_file
            break
    page_path = PAGES_DIR / filename
    return page_path.read_text(encoding="utf-8")


if __name__ == "__main__":
    mcp.run(transport="stdio")
