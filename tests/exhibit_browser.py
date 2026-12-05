#!/usr/bin/env python3
"""Optional local browser QA. Playwright/Chromium are test-only tools, not exhibit dependencies."""
import argparse
import base64
import hashlib
import json
import os
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = {'abc': b'abc', 'abb': b'abb', 'ABC': b'ABC', 'empty': b'', 'unicode': 'é'.encode(), 'newline': b'abc\n'}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--screenshots', type=Path)
    parser.add_argument('--in-memory', action='store_true', help='Render the same local assets with hash-allowlisted inline resources when navigation is unavailable')
    args = parser.parse_args()
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    checks = []
    if args.in_memory:
        html = (ROOT / 'lab/index.html').read_text()
        assets = {name: (ROOT / 'lab' / name).read_text() for name in ('styles.css', 'examples.js', 'lab.js')}
        def csp_hash(name):
            return "'sha256-" + base64.b64encode(hashlib.sha256(assets[name].encode()).digest()).decode() + "'"
        html = html.replace("script-src 'self'; style-src 'self'", "script-src " + ' '.join(csp_hash(n) for n in ('examples.js', 'lab.js')) + '; style-src ' + csp_hash('styles.css'))
        html = html.replace('<link rel="stylesheet" href="styles.css">', '<style>' + assets['styles.css'] + '</style>')
        for name in ('examples.js', 'lab.js'):
            html = html.replace(f'<script src="{name}" defer></script>', '')
        html = html.replace('</body>', ''.join('<script>' + assets[n] + '</script>' for n in ('examples.js', 'lab.js')) + '</body>')
    # Loopback HTTP is offline and also works where browser policy blocks file URLs.
    class QuietHandler(SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(('127.0.0.1', 0), partial(QuietHandler, directory=str(ROOT / 'lab')))
    origin = f'http://127.0.0.1:{server.server_port}'
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.environ.get('CHROMIUM', '/usr/bin/chromium'), args=['--no-sandbox'])
        for width, height in [(1440, 1100), (1024, 768), (768, 1024), (390, 844), (320, 720)]:
            page = browser.new_page(viewport={'width': width, 'height': height}, device_scale_factor=1)
            errors, external = [], []
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.on('console', lambda msg: errors.append(msg.text) if msg.type == 'error' else None)
            page.on('request', lambda req: external.append(req.url) if not req.url.startswith(origin + '/') else None)
            if args.in_memory:
                page.set_content(html)
            else:
                page.goto(origin + '/index.html')
            for key, message in FIXTURES.items():
                page.select_option('#message', key)
                expected = hashlib.sha256(message).hexdigest()
                expected_diff = (int(expected, 16) ^ int(hashlib.sha256(b'abc').hexdigest(), 16)).bit_count()
                assert ''.join(page.locator('#digest span').all_text_contents()) == expected
                assert page.locator('#bytes .byte').all_text_contents() == [f'{byte:02X}' for byte in message]
                assert page.locator('#difference').inner_text() == str(expected_diff)
                assert page.locator('#matrix span').count() == 256
                actual = page.locator('#matrix span').evaluate_all('(cells) => cells.map(c => c.classList.contains("changed"))')
                expected_matrix = [bool((int(expected,16) ^ int(hashlib.sha256(b'abc').hexdigest(),16)) & (1 << bit)) for bit in range(255,-1,-1)]
                assert actual == expected_matrix
                assert page.locator('#percent').inner_text() == f'{expected_diff / 256 * 100:.1f}%'
                assert page.locator('#progress').get_attribute('aria-valuenow') == str(expected_diff)
                assert page.locator('#bar').evaluate('(e) => e.style.width') == f'{expected_diff/256*100:g}%' or abs(float(page.locator('#bar').evaluate('(e) => e.style.width')[:-1]) - expected_diff/256*100) < .001
                assert page.evaluate('document.documentElement.scrollWidth === innerWidth')
                assert page.locator('#announcement').inner_text().startswith({'abc':'ASCII','abb':'One-bit','ABC':'Case','empty':'Empty','unicode':'UTF-8','newline':'Trailing'}[key])
                checks.append({'width':width,'message':key,'digest':expected,'bits_different':expected_diff,'horizontal_overflow':False})
            page.select_option('#message', 'abb')
            if args.screenshots and width in (1440,390):
                name = 'desktop' if width == 1440 else 'mobile'
                page.screenshot(path=str(args.screenshots / f'{name}.png'), full_page=True, animations='disabled')
                if width == 1440:
                    page.locator('#explorer').screenshot(path=str(args.screenshots / 'digest-explorer.png'), animations='disabled')
            # Keyboard focus and standard native select interaction.
            page.locator('#message').focus()
            page.keyboard.press('Home')
            assert page.locator('#message').input_value() == 'abc'
            assert not errors, errors
            assert not external, external
            page.close()
        version = browser.version
        browser.close()
    server.shutdown()
    server.server_close()
    print(json.dumps({'browser':version,'mode':'in-memory hash-allowlisted assets' if args.in_memory else 'loopback HTTP','fixture_viewport_checks':len(checks),'checks':checks,'errors':0,'external_requests':0},indent=2))


if __name__ == '__main__':
    main()
