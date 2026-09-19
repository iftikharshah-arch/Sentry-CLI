"""Pure, network-free HTML parsing helpers for the crawler.

See `html_parser.py` for the actual link/form extraction logic. This
package intentionally contains no I/O -- no httpx, no sockets, no
scanner/CLI wiring -- so it can be exercised with plain string inputs
and reused by whatever bounded, asynchronous crawler is built around
it.
"""
