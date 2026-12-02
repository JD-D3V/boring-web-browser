#!/usr/bin/env python3
"""Make the browser's list of registry servers from IANA's public file.

"Check registration date" on the Passport asks the registry that runs a
site's ending (.com, .shop) when the site was registered. Which server that
is comes from IANA's RDAP bootstrap file for domains (RFC 9224):

    https://data.iana.org/rdap/dns.json

This downloads that file once, keeps the first https address of each
ending, and writes components/boring/passport/rdap_bootstrap.inc, which
registry_rules.cc compiles in. The browser itself never downloads it. Run it
again before each browser release and commit what changed.

Anything odd stops it rather than shipping: a file over MAX_BYTES, fewer
than MIN_ENDINGS endings, an address that is not a plain https address on
port 443, an ending listed twice. An ending with no https server is left
out, and the button is then not shown for it. The same input always writes
the same file.

Usage:
  python get_rdap_bootstrap.py               download and write
  python get_rdap_bootstrap.py --from FILE   write from a saved copy
  python get_rdap_bootstrap.py --check       check the written file, print
                                             its age
"""

import argparse
import datetime
import json
import re
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

URL = "https://data.iana.org/rdap/dns.json"
OUT = (
    Path(__file__).resolve().parents[1]
    / "components/boring/passport/rdap_bootstrap.inc"
)

# The file was about 60 KB in December 2026.
MAX_BYTES = 1024 * 1024
# There were about 1,200 endings with a server. Far fewer means a cut off or
# wrong file.
MIN_ENDINGS = 800
MAX_ADDRESS = 200

ENDING = re.compile(r"(?=.*[a-z])[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ADDRESS_PATH = re.compile(r"/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
ROW = re.compile(r'\{"([^"\\]*)", "([^"\\]*)"\},')

HEADER = """\
// Copyright 2026 boring. BSD style license.

// {{ending, registry's RDAP server}}, sorted by ending. Made by
// tools/get_rdap_bootstrap.py from IANA's bootstrap file
// ({url}). Do not edit by hand.
// Included by registry_rules.cc only. Every address is https; an ending
// that lists no https server is not here ({dropped} of them).
//
// IANA published: {published}
// Endings: {count}

"""


def check_address(address):
    """The address, or ValueError: a plain https address, default port."""
    parts = urlsplit(address)
    labels = (parts.hostname or "").split(".")
    if (
        parts.scheme != "https"
        or parts.netloc != parts.hostname  # no login, port or capitals
        or len(labels) < 2
        or not all(LABEL.fullmatch(label) for label in labels)
        or not re.search(r"[a-z]", labels[-1])  # an IP address
        or not ADDRESS_PATH.fullmatch(parts.path)
        or parts.query
        or parts.fragment
        or address != f"https://{parts.netloc}{parts.path}"
        or len(address) > MAX_ADDRESS
    ):
        raise ValueError(f"not a plain https address: {address!r}")
    return address


def trim(raw):
    """IANA's file -> (published, {ending: address}, [endings left out])."""
    if len(raw) > MAX_BYTES:
        raise ValueError(f"the file is {len(raw)} bytes, over {MAX_BYTES}")
    data = json.loads(raw.decode("utf-8"))
    if data.get("version") != "1.0":
        raise ValueError(f"unknown version {data.get('version')!r}")
    published = data.get("publication", "")
    if not DATE.fullmatch(published):
        raise ValueError(f"unknown publication date {published!r}")
    servers, left_out = {}, []
    seen = set()
    for endings, addresses in data["services"]:
        https = [a for a in addresses if a.startswith("https://")]
        base = ""
        if https:
            # RFC 9224: a base address ends in a slash. One file once did not.
            base = check_address(https[0].rstrip("/") + "/")
        for ending in endings:
            ending = ending.lower()
            if not ENDING.fullmatch(ending):
                raise ValueError(f"not an ending: {ending!r}")
            if ending in seen:
                raise ValueError(f"{ending} is listed twice")
            seen.add(ending)
            if base:
                servers[ending] = base
            else:
                left_out.append(ending)
    if len(servers) < MIN_ENDINGS:
        raise ValueError(f"only {len(servers)} endings with an https server")
    return published, servers, sorted(left_out)


def render(published, servers, left_out):
    return HEADER.format(
        url=URL, dropped=len(left_out), published=published, count=len(servers)
    ) + "".join(f'{{"{e}", "{servers[e]}"}},\n' for e in sorted(servers))


def read_back(text):
    """The written file -> (published, {ending: address}), or ValueError if
    it is not exactly what render() writes."""
    published = re.search(r"^// IANA published: (\S+)$", text, re.M)
    count = re.search(r"^// Endings: (\d+)$", text, re.M)
    if not published or not DATE.fullmatch(published.group(1)) or not count:
        raise ValueError("the file says neither its date nor its count")
    servers, order = {}, []
    for line in text.splitlines():
        if not line or line.startswith("//"):
            continue
        row = ROW.fullmatch(line)
        if not row or not ENDING.fullmatch(row.group(1)):
            raise ValueError(f"not a row: {line!r}")
        servers[row.group(1)] = check_address(row.group(2))
        order.append(row.group(1))
    if order != sorted(set(order)):
        raise ValueError("the rows are not sorted, or one is there twice")
    if len(order) != int(count.group(1)) or len(order) < MIN_ENDINGS:
        raise ValueError(f"{len(order)} rows, the file says {count.group(1)}")
    return published.group(1), servers


def age_in_days(published):
    then = datetime.datetime.fromisoformat(published.replace("Z", "+00:00"))
    return (datetime.datetime.now(datetime.UTC) - then).days


def fetch():
    print("downloading", URL)
    with urllib.request.urlopen(URL, timeout=60) as response:
        if response.url != URL:
            raise ValueError(f"sent on to {response.url}, refusing it")
        return response.read(MAX_BYTES + 1)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--from", dest="source", help="a saved copy of IANA's file")
    ap.add_argument("--check", action="store_true", help="check the written file")
    args = ap.parse_args()
    try:
        if not args.check:
            raw = Path(args.source).read_bytes() if args.source else fetch()
            text = render(*trim(raw))
            read_back(text)
            OUT.write_text(text, encoding="utf-8", newline="\n")
            print("wrote", OUT)
        published, servers = read_back(OUT.read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("FAIL:", e)
        return 1
    print(
        f"{len(servers)} endings, published {published}, "
        f"{age_in_days(published)} days ago"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
