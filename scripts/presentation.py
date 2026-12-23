"""Build six classroom slides from the recorded measurements and screenshots."""

import json
import os
import shutil
from html import escape
from pathlib import Path
from string import Template
from tempfile import NamedTemporaryFile

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def measurements(data: dict) -> dict:
    kernel = data.get("kernel", {}).get("application")
    if not kernel or not kernel["synthetic_override_verified"]:
        raise ValueError(
            "Run make lab-check and make evaluate before making these slides."
        )
    runs = data["runs"]
    episodes = data["episodes"]
    rows = []
    for rule, scores in episodes.items():
        cells = [str(scores[key]) for key in ("TP", "FP", "TN", "FN")]
        for metric in ("precision", "recall", "false_positive_rate"):
            value = scores[metric]
            cells.append("N/A" if value is None else f"{value:.1%}")
        rows.append(
            "<tr><th>"
            + escape(rule)
            + "</th>"
            + "".join("<td>" + escape(cell) + "</td>" for cell in cells)
            + "</tr>"
        )
    timings = []
    for number, run in enumerate(runs, start=1):
        pairs = []
        for key in (
            "receipt_to_commit_ms",
            "commit_to_render_ms",
            "receipt_to_render_ms",
        ):
            value = run[key]
            pairs.append(f"<td>{value['median']:.1f} / {value['p95']:.1f}</td>")
        timings.append(
            f"<tr><th>Run {number}</th>{''.join(pairs)}<td>{run['queue_losses']}</td></tr>"
        )
    missed = min(episodes, key=lambda key: episodes[key]["recall"])
    false = max(episodes, key=lambda key: episodes[key]["false_positive_rate"])
    return dict(
        drops=int(kernel["kernel_drops"]),
        transitions=len(kernel["commit_to_readback_ms"]),
        kernel_median=f"{kernel['median_ms']:.1f}",
        kernel_p95=f"{kernel['p95_ms']:.1f}",
        quality="".join(rows),
        intervals="".join(timings),
        episodes=sum(
            sum(row[key] for key in ("TP", "FP", "TN", "FN"))
            for row in episodes.values()
        ),
        missed=escape(missed),
        misses=int(episodes[missed]["FN"]),
        false=escape(false),
        false_alarms=int(episodes[false]["FP"]),
        packets=f"{sum(r['packets'] for r in runs):,}",
        alerts=sum(r["alerts"] for r in runs),
        losses=sum(r["queue_losses"] for r in runs),
        slowest=f"{max(r['receipt_to_render_ms']['p95'] for r in runs):.1f}",
        revision=escape(data["revision"][:7]),
        config_hash=escape(data["config_hash"][:12]),
    )


def main():
    data = json.loads((DOCS / "results.json").read_text())
    if data.get("kernel") != json.loads((DOCS / "lab-results.json").read_text()):
        raise ValueError(
            "Kernel results changed. Run make evaluate before rebuilding the slides."
        )
    source = Path(__file__).with_name("slides.html")
    html = Template(source.read_text()).substitute(measurements(data))
    with (
        NamedTemporaryFile("w", dir=source.parent, suffix=".html") as page_file,
        sync_playwright() as pw,
    ):
        page_file.write(html)
        page_file.flush()
        chromium = (
            None
            if os.getenv("SENTINEL_BUNDLED_CHROMIUM") == "1"
            else shutil.which("chromium")
        )
        browser = pw.chromium.launch(executable_path=chromium)
        try:
            page = browser.new_page(
                viewport={"width": 1280, "height": 720}, offline=True
            )
            page.goto(Path(page_file.name).as_uri())
            page.evaluate("document.fonts.ready")
            images = page.evaluate(
                "Array.from(document.images, img => img.naturalWidth)"
            )
            overflow = page.locator("section").evaluate_all(
                """(slides) => slides.map(el => {
                    const footer = el.querySelector('footer');
                    const last = footer.previousElementSibling;
                    return el.scrollHeight > el.clientHeight ||
                           el.scrollWidth > el.clientWidth ||
                           last.offsetTop + last.offsetHeight + 12 > footer.offsetTop;
                })"""
            )
            if (
                len(images) != 2
                or not all(images)
                or len(overflow) != 6
                or any(overflow)
            ):
                raise RuntimeError(f"Slide layout check failed: {images=} {overflow=}")
            page.pdf(
                path=DOCS / "presentation.pdf",
                print_background=True,
                prefer_css_page_size=True,
                tagged=True,
            )
            print("Built docs/presentation.pdf from the measured report")
        finally:
            browser.close()


if __name__ == "__main__":
    main()
