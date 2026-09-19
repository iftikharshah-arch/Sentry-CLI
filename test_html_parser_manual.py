"""
Compact synthetic test for app/engine/crawl/html_parser.py.

Pure-stdlib module (html.parser, urllib.parse only), so this imports
cleanly with no stubbing needed. Run directly:
`python3 test_html_parser_manual.py`.
"""

from app.engine.crawl.html_parser import (
    is_same_origin,
    looks_destructive,
    normalize_url,
    parse_html,
)


def check(label: str, condition: bool) -> None:
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {label}")
    assert condition, label


PAGE_URL = "https://example.com/account/profile"

HTML = """
<html><body>
  <a href="/account/settings">Settings</a>
  <a href="/account/settings">Settings (duplicate)</a>
  <a href="https://example.com/account/settings">Settings (absolute duplicate)</a>
  <a href="HTTPS://EXAMPLE.COM:443/account/orders">Orders (mixed case + default port)</a>
  <a href="/account/logout">Log out</a>
  <a href="/account/delete">Delete account</a>
  <a href="https://evil.example.org/steal">Off-origin link</a>
  <a href="mailto:someone@example.com">Email us</a>
  <a href="javascript:doThing()">JS link</a>
  <a href="/blog/removeable-widget-review">Not actually destructive</a>
  <a href="/help#section-2">Fragment-only difference</a>
  <a href="/help">Same as above without fragment</a>

  <form method="POST" action="/account/update">
    <input type="text" name="display_name">
    <input type="hidden" name="csrf_token" value="abc123">
    <input type="email" name="email" />
    <select name="country"><option>US</option></select>
    <button type="submit">Save</button>
  </form>

  <form method="get" action="/account/logout">
    <input type="submit" name="confirm" value="Log out">
  </form>

  <form action="https://evil.example.org/collect">
    <input type="text" name="whatever">
  </form>
</body></html>
"""

page = parse_html(HTML, PAGE_URL)

check("dedup: /account/settings via 3 different spellings -> 1 link", page.links.count("https://example.com/account/settings") == 1)
check("normalization: mixed-case host + default :443 port folded into canonical form", "https://example.com/account/orders" in page.links)
check("fragment stripped: /help and /help#section-2 dedup to one", page.links.count("https://example.com/help") == 1)
check("logout link excluded", not any("logout" in link for link in page.links))
check("delete-account link excluded", not any("delete" in link for link in page.links))
check("off-origin link excluded", not any("evil.example.org" in link for link in page.links))
check("non-http(s) scheme (mailto:) excluded", not any(link.startswith("mailto:") for link in page.links))
check("non-http(s) scheme (javascript:) excluded", not any("doThing" in link for link in page.links))
check("false-positive guard: 'removeable-widget' is NOT flagged as destructive", any("removeable-widget-review" in link for link in page.links))

check("exactly one form survives (update); logout form and off-origin form excluded", len(page.forms) == 1)
form = page.forms[0]
check("surviving form method is post", form.method == "post")
check("surviving form action resolved to absolute same-origin URL", form.action == "https://example.com/account/update")
input_names = {i.name for i in form.inputs}
check("form inputs captured: text/hidden/email/select/button all present", {"display_name", "csrf_token", "email", "country"}.issubset(input_names))
input_types = {i.name: i.type for i in form.inputs}
check("input types captured correctly", input_types["display_name"] == "text" and input_types["csrf_token"] == "hidden" and input_types["email"] == "email")

# --- unit-level checks on the helpers directly ------------------------------
check("looks_destructive: /account/logout -> True", looks_destructive("https://example.com/account/logout"))
check("looks_destructive: /account/settings -> False", not looks_destructive("https://example.com/account/settings"))
check("looks_destructive: query-string based (?action=delete) -> True", looks_destructive("https://example.com/item?action=delete&id=1"))

check("is_same_origin: same host, default vs explicit port -> True", is_same_origin("https://example.com:443/x", "https://example.com/y"))
check("is_same_origin: different host -> False", not is_same_origin("https://sub.example.com/x", "https://example.com/y"))
check("is_same_origin: different scheme -> False", not is_same_origin("http://example.com/x", "https://example.com/y"))

check("normalize_url: relative path resolves against base", normalize_url("settings", PAGE_URL) == "https://example.com/account/settings")
check("normalize_url: non-http(s) scheme returns None", normalize_url("tel:+15551234567", PAGE_URL) is None)
check("normalize_url: fragment is stripped", normalize_url("/help#top", PAGE_URL) == "https://example.com/help")

print("\nAll assertions passed.")
