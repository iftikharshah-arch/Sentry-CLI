"""
Compact synthetic test script for js_route_parser.py.
Not wired into tests/ -- a handful of sharp assertions against
synthetic JS text, no real files, no execution of any JS.
"""

import sys

sys.path.insert(0, "/home/claude/work/extracted/backend")

from app.engine.scanners.js_route_parser import extract_route_candidates, DEFAULT_MAX_RESULTS  # noqa: E402

failures = []


def check(name, cond):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}")
    if not cond:
        failures.append(name)


def routes_of(result):
    return {c.route for c in result.candidates}


def sources_for(result, route):
    for c in result.candidates:
        if c.route == route:
            return set(c.sources)
    return set()


# 1. Relative URL string literal.
js1 = """
const endpoint = "/api/v2/users";
const asset = "/static/logo.png";
const nsRef = "http://www.w3.org/2000/svg";
"""
r1 = extract_route_candidates(js1)
check("relative URL /api/v2/users found", "/api/v2/users" in routes_of(r1))
check("static asset .png filtered as noise", "/static/logo.png" not in routes_of(r1))
check("w3.org namespace filtered as noise", not any("w3.org" in c.route for c in r1.candidates))
check("relative_url source tagged", "relative_url" in sources_for(r1, "/api/v2/users"))

# 2. fetch(...) call.
js2 = """
async function load() {
  const res = await fetch('/api/orders/123');
  const res2 = await fetch(`/api/orders/${orderId}/items`);
}
"""
r2 = extract_route_candidates(js2)
check("fetch() literal found", "/api/orders/123" in routes_of(r2))
check("fetch() source tagged", "fetch_call" in sources_for(r2, "/api/orders/123"))
check(
    "template literal interpolation collapsed to {param}",
    "/api/orders/{param}/items" in routes_of(r2),
)

# 3. Axios calls: method call + bare config-object call.
js3 = """
axios.get("/api/products").then(handle);
axios.post('/v1/cart/add', payload);
axios({ method: "get", url: "/internal/health" });
"""
r3 = extract_route_candidates(js3)
check("axios.get() literal found", "/api/products" in routes_of(r3))
check("axios.post() literal found", "/v1/cart/add" in routes_of(r3))
check("axios source tagged for method call", "axios_call" in sources_for(r3, "/api/products"))
check("bare axios({url:...}) config literal found", "/internal/health" in routes_of(r3))

# 4. Common API prefix -> higher confidence than a generic relative path.
js4 = """
const a = "/api/settings";
const b = "/some/random/page";
"""
r4 = extract_route_candidates(js4)
conf = {c.route: c.confidence for c in r4.candidates}
check("api-prefixed route marked is_api_prefixed", any(c.route == "/api/settings" and c.is_api_prefixed for c in r4.candidates))
check(
    "api-prefixed route ranked at least as confident as generic path",
    {"high": 0, "medium": 1, "low": 2}[conf["/api/settings"]] <= {"high": 0, "medium": 1, "low": 2}[conf["/some/random/page"]],
)

# 5. Noise filtering: mailto/tel/js pseudo-protocols and protocol-relative URLs never appear.
js5 = """
const m = "mailto:test@example.com";
const t = "tel:+15555550100";
const j = "javascript:void(0)";
const pr = "//cdn.example.com/app.js";
const withSpace = "/api/ not a real route because of the space";
"""
r5 = extract_route_candidates(js5)
check("no routes extracted from pure noise sample", len(routes_of(r5)) == 0)

# 6. Multiple ways of referencing the same route raise confidence and are deduped once.
js6 = """
fetch("/api/user/profile");
const p = "/api/user/profile";
axios.get("/api/user/profile");
"""
r6 = extract_route_candidates(js6)
check("same route deduped to a single candidate", sum(1 for c in r6.candidates if c.route == "/api/user/profile") == 1)
match = [c for c in r6.candidates if c.route == "/api/user/profile"][0]
check("deduped candidate records all 3 source kinds", match.sources == ("axios_call", "fetch_call", "relative_url"))
check("deduped candidate is high confidence", match.confidence == "high")

# 7. Result cap is respected.
many_routes_js = "\n".join(f'const r{i} = "/api/route{i}";' for i in range(DEFAULT_MAX_RESULTS + 50))
r7 = extract_route_candidates(many_routes_js, max_results=DEFAULT_MAX_RESULTS)
check(f"result count capped at {DEFAULT_MAX_RESULTS}", len(r7.candidates) == DEFAULT_MAX_RESULTS)
check("truncated_results flag set when capped", r7.truncated_results is True)

# 8. No JS execution: a string that LOOKS like an eval/Function call is never invoked,
#    just treated as inert text (this parser must not import/exec anything from js_text).
js8 = """
const dangerous = "'; require('child_process').execSync('touch /tmp/pwned'); //";
const route = "/api/safe";
"""
r8 = extract_route_candidates(js8)
check("dangerous-looking string only ever treated as inert text (no crash, no exec)", "/api/safe" in routes_of(r8))

print()
if failures:
    print(f"{len(failures)} FAILURE(S): {failures}")
    sys.exit(1)
else:
    print("All assertions passed.")
