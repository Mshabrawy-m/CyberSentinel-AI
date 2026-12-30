"""DEV-ONLY: capture full-page screenshots of every registered Streamlit page.

Run locally after installing ``requirements-dev.txt`` and Chromium::

    python -m playwright install chromium
    python tools/capture_screenshots.py

The script starts a throwaway Streamlit server on 127.0.0.1 with the passcode
gate disabled via an empty temporary secrets path (it never reads secrets or
.env), loads the demo dataset, captures every page from the navigation registry
in ``app.py`` at desktop and mobile viewports, and always stops the server.
"""

from __future__ import annotations

import argparse
import ast
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP_PATH = ROOT / "app.py"
SCREENSHOTS_DIR = ROOT / "docs" / "screenshots"
VIEWPORTS = {"desktop": (1440, 900), "mobile": (390, 844)}

_EXCEPTION_SELECTOR = '[data-testid="stException"], .stException'
_RUNNING_SELECTOR = '[data-testid="stStatusWidget"], .stStatusWidget'


@dataclass(frozen=True)
class PageSpec:
    title: str
    url_path: str


@dataclass(frozen=True)
class CaptureResult:
    page: str
    status: int | None
    exception: str = ""
    blank: bool = False


def registered_pages(app_path: Path = APP_PATH) -> list[PageSpec]:
    """Read the page registry from app.py without importing or running Streamlit."""
    tree = ast.parse(Path(app_path).read_text(encoding="utf-8"))
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "Page"
    ]
    pages: list[PageSpec] = []
    for call in sorted(calls, key=lambda item: item.lineno):
        values: dict[str, str] = {}
        for keyword in call.keywords:
            if keyword.arg in {"title", "url_path"}:
                try:
                    value = ast.literal_eval(keyword.value)
                except (ValueError, SyntaxError):
                    continue
                if isinstance(value, str):
                    values[keyword.arg] = value
        if values.get("title") and values.get("url_path"):
            pages.append(PageSpec(title=values["title"], url_path=values["url_path"]))
    return pages


def build_page_url(base_url: str, url_path: str) -> str:
    """Build the URL of a registered page from the server root URL."""
    return f"{base_url.rstrip('/')}/{url_path.strip('/')}"


def page_target_url(base_url: str, url_path: str, default_url_path: str) -> str:
    """Return the URL Streamlit uses for a page; its first registered page lives at root."""
    if url_path == default_url_path:
        return f"{base_url.rstrip('/')}/"
    return build_page_url(base_url, url_path)


def screenshot_filename(url_path: str, viewport: str) -> str:
    """Return the deterministic screenshot filename for a page and viewport."""
    slug = url_path.strip("/").replace("/", "-")
    return f"{slug}-{viewport}.png"


def screenshot_path(output_dir: Path, url_path: str, viewport: str) -> Path:
    return Path(output_dir) / screenshot_filename(url_path, viewport)


def is_blank_body(text: str) -> bool:
    """Detect an empty or still-loading Streamlit body."""
    cleaned = text.strip()
    return not cleaned or cleaned in {"Please wait...", "Loading..."} or len(cleaned) < 10


def exit_code(results: Sequence[CaptureResult]) -> int:
    """Return a non-zero exit code if any capture failed."""
    failed = any(
        result.exception or result.blank or result.status is None or result.status >= 400
        for result in results
    )
    return 1 if failed else 0


def format_report(results: Sequence[CaptureResult]) -> str:
    """Render a plain-text table of capture outcomes."""
    lines = ["| page | status | exception |", "| --- | --- | --- |"]
    for result in results:
        exception = result.exception or ("blank body" if result.blank else "")
        exception = exception.replace("|", "\\|").replace("\n", " ").strip()
        status = str(result.status or "-")
        lines.append(f"| {result.page} | {status} | {exception} |")
    return "\n".join(lines)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def start_streamlit(port: int, secrets_file: Path) -> subprocess.Popen[bytes]:
    """Start Streamlit with an empty secrets path so APP_PASSCODE is never loaded."""
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    command = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(APP_PATH),
        "--secrets.files",
        str(secrets_file),
        "--server.address",
        "127.0.0.1",
        "--server.port",
        str(port),
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
    ]
    return subprocess.Popen(
        command,
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def wait_for_health(base_url: str, timeout: float = 90.0) -> None:
    deadline = time.monotonic() + timeout
    url = build_page_url(base_url, "_stcore/health")
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:  # noqa: S310
                if response.read().strip() == b"ok":
                    return
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.5)
    raise TimeoutError(f"Streamlit did not become healthy at {url}")


def _trigger_primary_actions(page: object, url_path: str) -> None:
    actions = {
        "detections": "Run detection",
        "red-to-blue": "Run correlation",
    }
    label = actions.get(url_path)
    if label:
        button = page.get_by_role("button", name=label).first  # type: ignore[attr-defined]
        if button.count():  # type: ignore[attr-defined]
            button.click()  # type: ignore[attr-defined]


def capture_all(
    *,
    base_url: str,
    pages: Sequence[PageSpec],
    output_dir: Path = SCREENSHOTS_DIR,
    viewports: dict[str, tuple[int, int]] | None = None,
) -> list[CaptureResult]:
    """Load the demo dataset and capture every registered page at each viewport."""
    from playwright.sync_api import sync_playwright

    sizes = viewports or VIEWPORTS
    output_dir.mkdir(parents=True, exist_ok=True)
    results: list[CaptureResult] = []

    default_url_path = pages[0].url_path
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            context = browser.new_context(
                viewport={"width": sizes["desktop"][0], "height": sizes["desktop"][1]}
            )
            try:
                setup_page = context.new_page()
                setup_page.goto(
                    page_target_url(base_url, default_url_path, default_url_path),
                    wait_until="domcontentloaded",
                )
                _wait_until_idle(setup_page)
                setup_page.get_by_role("button", name="Load demo dataset").first.click()
                _wait_until_idle(setup_page)
                setup_page.close()

                for viewport_name, (width, height) in sizes.items():
                    page = context.new_page()
                    try:
                        page.set_viewport_size({"width": width, "height": height})
                        page.set_default_timeout(15_000)
                        for spec in pages:
                            label = f"{spec.url_path}-{viewport_name}"
                            status: int | None = None
                            exception_text = ""
                            blank = False
                            try:
                                target_url = page_target_url(
                                    base_url, spec.url_path, default_url_path
                                )
                                response = None
                                for _ in range(2):
                                    try:
                                        response = page.goto(
                                            target_url,
                                            wait_until="domcontentloaded",
                                            timeout=45_000,
                                        )
                                        break
                                    except Exception:
                                        if _ == 1:
                                            raise
                                status = response.status if response else None
                                _wait_until_idle(page)
                                _trigger_primary_actions(page, spec.url_path)
                                _wait_until_idle(page)
                                exception_text = _exception_text(page)
                                body_text = page.locator("body").inner_text()
                                blank = is_blank_body(body_text)
                                target = screenshot_path(output_dir, spec.url_path, viewport_name)
                                page.screenshot(path=str(target), full_page=True, timeout=20_000)
                            except Exception as exc:  # report the page and continue
                                exception_text = exception_text or " ".join(str(exc).split())[:300]
                            results.append(
                                CaptureResult(
                                    page=label,
                                    status=status,
                                    exception=exception_text,
                                    blank=blank,
                                )
                            )
                            print(f"captured {label}", flush=True)
                    finally:
                        page.close()
            finally:
                context.close()
        finally:
            browser.close()
    return results


def _wait_until_idle(page: object, timeout: float = 45.0) -> None:
    ready = """selector => {
        const text = document.body?.innerText || "";
        return !document.querySelector(selector)
            && !text.includes("Please wait...")
            && (text.includes("Passcode gate is off")
                || text.includes("Passcode required")
                || text.includes("Data is not saved on the server"));
    }"""
    for _ in range(2):
        try:
            page.wait_for_function(  # type: ignore[attr-defined]
                ready, arg=_RUNNING_SELECTOR, timeout=timeout * 1000
            )
            break
        except Exception:  # one retry when the local Streamlit server is slow
            if _ == 1:
                raise
    page.wait_for_timeout(300)  # type: ignore[attr-defined]


def _exception_text(page: object) -> str:
    locator = page.locator(_EXCEPTION_SELECTOR)  # type: ignore[attr-defined]
    if locator.count() == 0:
        return ""
    return " ".join(locator.first.inner_text().split())


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=SCREENSHOTS_DIR)
    args = parser.parse_args(argv)

    pages = registered_pages()
    if not pages:
        print("No registered pages found in app.py")
        return 1
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"

    with tempfile.TemporaryDirectory(prefix="cybersentinel-shots-") as temp_dir:
        secrets_file = Path(temp_dir) / "empty-secrets.toml"
        secrets_file.write_text("", encoding="utf-8")
        process = start_streamlit(port, secrets_file)
        try:
            wait_for_health(base_url)
            results = capture_all(base_url=base_url, pages=pages, output_dir=args.output)
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    print(format_report(results))
    return exit_code(results)


if __name__ == "__main__":
    raise SystemExit(main())
