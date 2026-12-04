"""Record a walkthrough of the DFIR Agent (terminal + console prototype) with Playwright + installed Edge."""
import sys
import time
_real_sleep = time.sleep
from pathlib import Path

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
REPO = Path(sys.argv[1])  # F:\dfir agent
OUT = HERE / "raw"
W, H = 1440, 900

CURSOR_JS = """
() => { if (document.getElementById('__cur')) return;
  const c = document.createElement('div'); c.id='__cur';
  c.style.cssText='position:fixed;left:720px;top:450px;width:22px;height:22px;border-radius:50%;'+
    'background:rgba(58,160,255,.35);border:2px solid #3aa0ff;z-index:99999;pointer-events:none;'+
    'transform:translate(-50%,-50%);transition:left .55s ease, top .55s ease, transform .15s';
  document.body.appendChild(c);
  const cap = document.createElement('div'); cap.id='__cap';
  cap.style.cssText='position:fixed;left:50%;bottom:26px;transform:translateX(-50%);max-width:1100px;'+
    'background:rgba(8,12,17,.92);color:#fff;border:1px solid #3aa0ff;border-radius:10px;padding:12px 22px;'+
    'font:600 20px Segoe UI,system-ui,sans-serif;z-index:99998;pointer-events:none;opacity:0;transition:opacity .3s';
  document.body.appendChild(cap); }
"""


def SLEEP(s):
    time_sleep(s)


time_sleep = _real_sleep


def caption(page, text):
    page.evaluate(CURSOR_JS)
    page.evaluate("t => { const c=document.getElementById('__cap'); c.textContent=t; c.style.opacity = t ? 1 : 0; }",
                  text)


def click(page, locator):
    page.evaluate(CURSOR_JS)
    box = locator.bounding_box()
    x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
    page.evaluate("([x,y]) => { const c=document.getElementById('__cur'); c.style.left=x+'px'; c.style.top=y+'px'; }",
                  [x, y])
    page.mouse.move(x, y, steps=12)
    SLEEP(0.6)
    page.evaluate("() => { const c=document.getElementById('__cur'); c.style.transform='translate(-50%,-50%) scale(.6)'; }")
    page.mouse.click(x, y)
    SLEEP(0.15)
    page.evaluate("() => { const c=document.getElementById('__cur'); c.style.transform='translate(-50%,-50%) scale(1)'; }")


def main():
    card = (HERE / "card.html").as_uri()
    term = (HERE / "terminal.html").as_uri()
    console = (REPO / "docs" / "design" / "console-prototype.html").as_uri()
    OUT.mkdir(exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        ctx = browser.new_context(viewport={"width": W, "height": H})
        page = ctx.new_page()
        frames: list[tuple[float, str]] = []
        cdp = ctx.new_cdp_session(page)

        def on_frame(ev):
            n = len(frames)
            f = OUT / f"f{n:05d}.jpg"
            import base64
            f.write_bytes(base64.b64decode(ev["data"]))
            frames.append((ev["metadata"]["timestamp"], f.name))
            try:
                cdp.send("Page.screencastFrameAck", {"sessionId": ev["sessionId"]})
            except Exception:
                pass

        cdp.on("Page.screencastFrame", on_frame)
        cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 88,
                                          "maxWidth": W, "maxHeight": H, "everyNthFrame": 1})

        def pump(seconds):
            end = time.time() + seconds
            while time.time() < end:
                page.wait_for_timeout(40)

        global time_sleep
        time_sleep = pump

        page.goto(card + "#title"); SLEEP(4)
        page.goto(card + "#cli"); SLEEP(2.6)
        page.goto(term)
        page.wait_for_function("document.title === 'done'", timeout=60000); SLEEP(2.2)
        page.goto(card + "#console"); SLEEP(2.6)

        page.goto(console); SLEEP(0.8)
        caption(page, "Live overview — current phase, worker slots, agent feed and findings, updating live")
        SLEEP(5)
        steps = [
            ("#ph-p1", "① Identification — what evidence arrived, its type, and where it was routed", 3.2),
            ("#ph-p2", "② Preservation — SHA-256 of every item and the live chain-of-custody log", 3.2),
            ("#ph-p3", "③ Examination — every tool run across all evidence, live", 3.2),
        ]
        for sel, text, wait in steps:
            caption(page, text); click(page, page.locator(sel)); SLEEP(wait)
        caption(page, "Click any tool run → its exact command line, version and log")
        click(page, page.locator("main tr.click").nth(2))
        SLEEP(3.4)
        click(page, page.locator(".drawer .close"))
        caption(page, "④ Analysis — every agent: model, what it's doing right now, step budget")
        click(page, page.locator("#ph-p4"))
        SLEEP(3.8)
        caption(page, "Click an agent → its full reasoning trail and every tool call")
        click(page, page.locator("main .agent").nth(1))
        SLEEP(3.4)
        click(page, page.locator(".drawer .close"))
        caption(page, "⑤ Reporting — verified findings, MITRE ATT&CK coverage, output files")
        click(page, page.locator("#ph-p5"))
        SLEEP(3.2)
        caption(page, "Findings — every one is verified against the evidence it cites")
        click(page, page.locator(".nav button", has_text="Findings"))
        SLEEP(2.2)
        caption(page, "The exact evidence rows behind a finding")
        click(page, page.locator("main tr.click").nth(1))
        SLEEP(3.2)
        click(page, page.locator(".drawer .close"))
        caption(page, "Merged timeline across every source (UTC), linked to findings")
        click(page, page.locator(".nav button", has_text="Timeline"))
        SLEEP(3.4)
        caption(page, "")

        page.goto(card + "#end"); SLEEP(5.5)
        cdp.send("Page.stopScreencast")
        ctx.close()
        browser.close()
        # concat list with real frame durations (screencast only sends frames on change)
        lines = []
        for i, (ts, name) in enumerate(frames):
            nxt = frames[i + 1][0] if i + 1 < len(frames) else ts + 1.0
            lines.append(f"file '{name}'\nduration {max(nxt - ts, 0.001):.4f}")
        lines.append(f"file '{frames[-1][1]}'")
        (OUT / "frames.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"{len(frames)} frames, {frames[-1][0] - frames[0][0]:.1f}s")


if __name__ == "__main__":
    main()
