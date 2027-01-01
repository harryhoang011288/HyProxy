"""Check what the loopback dashboard actually serves against the checked-out UI."""
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
import re
from urllib.parse import quote, urljoin, urlsplit


UI = Path(__file__).resolve().parents[2] / "src/ReverseProxy/Admin/Ui"
TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css",
         ".txt": "text/plain", ".svg": "image/svg+xml"}
REQUIRED = {"index.html", "app.js", "old-browser.js", "MaxMind.Db.LICENSE.txt", "Pondhawk.Waf.LICENSE.txt"}


def check_assets(url):
    origin = urlsplit(url)
    files = {p.relative_to(UI).as_posix(): p for p in UI.rglob("*") if p.is_file()}
    if REQUIRED - files.keys():
        raise AssertionError(f"Missing dashboard files: {sorted(REQUIRED - files.keys())}")

    with closing(HTTPConnection(origin.hostname, origin.port, timeout=10)) as client:
        for name, source in sorted(files.items()):
            data = source.read_bytes()
            if source.suffix not in TYPES or not data:
                raise AssertionError(f"Unsupported or empty dashboard file: {name}")
            path = "/" if name == "index.html" else "/" + quote(name)
            client.request("GET", path)
            response = client.getresponse()
            if response.status != 200 or response.read() != data:
                raise AssertionError(f"Embedded dashboard file differs from source: {name}")
            if "Content-Type" not in response.headers or response.headers.get_content_type() != TYPES[source.suffix]:
                raise AssertionError(f"Wrong content type for {name}: {response.headers.get('Content-Type')}")
            tag = response.headers.get("ETag")
            if not tag or response.headers.get("Cache-Control") != "no-cache":
                raise AssertionError(f"Missing revalidation headers for {name}")
            client.request("GET", path, headers={"If-None-Match": tag})
            cached = client.getresponse()
            if cached.status != 304 or cached.read() or cached.headers.get("ETag") != tag:
                raise AssertionError(f"Conditional GET failed for {name}")

            if source.suffix == ".js":
                # Dashboard modules use static relative imports with local filenames.
                for ref in re.findall(r"""^import\s+(?:[^;]+?\s+from\s+)?['"]([^'"]+)['"]""", data.decode(), re.M):
                    if not ref.startswith(("./", "../")) or urljoin(name, ref) not in files:
                        raise AssertionError(f"Unresolved import in {name}: {ref}")
    print(f"Verified {len(files)} dashboard files against the source tree.")
