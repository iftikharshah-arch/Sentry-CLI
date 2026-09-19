# Port Scanning — Port Catalogue

This document describes `app/engine/port_catalog.py`, a static, dependency-free
catalogue of named TCP port groups. It is a reusable data source for building
port lists (e.g. for CLI flags, scan profiles, or future scan-mode changes).
**It does not perform any scanning itself and does not alter current scan
behaviour.**

## Important caveat

> Membership in a port-catalogue group is a **scan-selection convenience
> only**. It is never evidence that a service is actually running on that
> port. Only a scanner module's own live probe (e.g. `port_scanner`'s
> two-connect confirmed-open TCP state) may be used to claim a port is open
> or that a service is present on it.

## API

```python
from app.engine.port_catalog import PORT_GROUPS, get_group, normalize_group_name, available_groups

PORT_GROUPS["web"]            # -> tuple[int, ...], ordered, immutable
get_group("Standard-Extra")   # normalizes name, raises KeyError if unknown
normalize_group_name(" Fast ")# -> "fast"
available_groups()            # -> sorted tuple of all known group names
```

- All groups are `tuple[int, ...]` — ordered and immutable. Iteration order
  is stable and deliberate; the module never uses unordered set iteration to
  produce output.
- Every port in every group is validated at import time to be an `int` in
  `[1, 65535]`, with no duplicates within a group. An invalid catalogue entry
  raises at import time rather than failing silently later.
- `get_group(name)` trims whitespace and lower-cases `name` before lookup and
  raises `KeyError` (listing the known group names) for anything unrecognized.

## Groups

### `fast`

Exactly the existing legacy 20-port list used by the current `fast` TCP scan
mode in `app/engine/scanners/port_scanner.py`. Preserved verbatim, in the
same order, so this catalogue can describe today's fast mode without
changing it:

`21, 22, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995, 1433, 3306, 3389,
5432, 6379, 8080, 8443, 27017`

### `standard-extra`

Ports **outside** the 1–1000 well-known range that the current `standard`
scan mode already adds (see `SCANNER_PORT_SCAN_EXTRA_PORTS` in settings /
`port_scanner.py`). This group documents that extra list as reusable data;
it does not itself change what `standard` mode scans.

| Port | Ordinary service / admin rationale |
|---|---|
| 1521 | Oracle Database TNS listener |
| 2049 | NFS (Network File System) |
| 2375 | Docker Engine API, unencrypted (no TLS) |
| 2376 | Docker Engine API, TLS-secured |
| 3000 | Common Node/Rails/dev-server default (e.g. Grafana, many app frameworks) |
| 5000 | Common Flask/dev-server and some management-UI default |
| 5001 | Common alternate dev-server / Synology DSM HTTPS |
| 5601 | Kibana web UI |
| 5985 | WinRM (Windows Remote Management) over HTTP |
| 5986 | WinRM over HTTPS |
| 6443 | Kubernetes API server |
| 8000 | Common alternate HTTP / dev-server port |
| 8008 | Alternate HTTP (e.g. Chromecast, some proxies) |
| 8081 | Alternate HTTP / proxy port |
| 8088 | Alternate HTTP admin port |
| 8181 | Alternate HTTP admin port |
| 8443 | Alternate HTTPS (also present in `fast`) |
| 8888 | Alternate HTTP / notebook servers (e.g. Jupyter) |
| 9000 | Common app/admin port (e.g. SonarQube, MinIO console, PHP-FPM) |
| 9001 | Supervisor / alternate admin HTTP |
| 9090 | Prometheus / alternate admin HTTP |
| 9200 | Elasticsearch HTTP API |
| 9300 | Elasticsearch transport (node-to-node) |
| 11211 | Memcached |
| 15672 | RabbitMQ management UI |
| 50000 | SAP / common alternate high admin port |

### `web`

Common web and application-server ports:

`80, 443, 3000, 5000, 5001, 8000, 8008, 8080, 8081, 8088, 8181, 8443, 8888,
9000, 9090`

Rationale: HTTP/HTTPS (80/443) plus the common dev-server and
alternate-HTTP ports also documented under `standard-extra` above, and
8080/8443 which are ordinary HTTP/HTTPS proxy alternates already present in
`fast`.

### `database`

Database and datastore ports:

`1433, 1521, 3306, 5432, 6379, 9200, 9300, 11211, 27017`

| Port | Service |
|---|---|
| 1433 | Microsoft SQL Server |
| 1521 | Oracle Database TNS listener |
| 3306 | MySQL / MariaDB |
| 5432 | PostgreSQL |
| 6379 | Redis |
| 9200 | Elasticsearch HTTP API |
| 9300 | Elasticsearch transport |
| 11211 | Memcached |
| 27017 | MongoDB |

### `cloud-admin`

Container/orchestration and remote-administration ports:

`2375, 2376, 5601, 5985, 5986, 6443`

| Port | Service |
|---|---|
| 2375 | Docker Engine API (unencrypted) |
| 2376 | Docker Engine API (TLS) |
| 5601 | Kibana admin UI |
| 5985 | WinRM (HTTP) |
| 5986 | WinRM (HTTPS) |
| 6443 | Kubernetes API server |

### `high-value`

Ports whose exposure is disproportionately associated with high-impact
findings — unauthenticated container/orchestration APIs, datastores with a
history of weak default configuration or default credentials, and
lateral-movement services:

`445, 1433, 1521, 2375, 2376, 3306, 3389, 5432, 6379, 6443, 9200, 11211,
15672, 27017, 50000`

| Port | Why it's high-value |
|---|---|
| 445 | SMB — historically a common lateral-movement / worm vector (e.g. EternalBlue-class issues) |
| 1433 | MSSQL — frequent target for credential-stuffing / default-account abuse |
| 1521 | Oracle TNS — historically has had unauthenticated listener issues |
| 2375 | Unauthenticated Docker API — direct container/host compromise if exposed |
| 2376 | Docker API (TLS) — still a high-impact target if misconfigured |
| 3306 | MySQL — common default-credential / exposed-DB target |
| 3389 | RDP — frequent brute-force / credential-stuffing target |
| 5432 | PostgreSQL — common default-credential / exposed-DB target |
| 6379 | Redis — historically often deployed with no auth |
| 6443 | Kubernetes API — cluster-wide compromise if exposed without auth |
| 9200 | Elasticsearch — long history of unauthenticated, internet-exposed instances |
| 11211 | Memcached — has been used for data exposure and DDoS amplification |
| 15672 | RabbitMQ management UI — frequently left on default credentials |
| 27017 | MongoDB — long history of unauthenticated, internet-exposed instances |
| 50000 | Common high-admin port for enterprise apps (e.g. SAP) with a history of exposure |

## Rationale sources

Port-to-service mappings above reflect IANA-registered/well-known service
assignments and long-standing, widely documented default ports for the named
software (Docker, Kubernetes, Elasticsearch, MongoDB, Redis, RabbitMQ,
Kibana, WinRM, etc.). Where a port also appears in
`app/engine/scanners/port_scanner.py`'s `_COMMON_PORT_SERVICES` label map,
the label there is consistent with the rationale given here.

## Integration notes

This catalogue is **not currently wired into** `port_scanner.py`,
`scan_profiles.py`, or the CLI. Consuming it (e.g. having `standard` mode
build its extra-port list from `PORT_GROUPS["standard-extra"]`, or exposing
`--port-group web` on the CLI) is a separate, follow-on change owned outside
this task's file boundary. See `HANDOFF_round6_port_catalogue.md` for
specifics.
<!--
This section is an additive document for Task 06 (round 6). It does not
modify or supersede any existing port/service scanning documentation;
it documents a new, standalone evidence model only.
-->

## Service-Fingerprint Evidence Model (Task 06)

`app/engine/scanners/service_fingerprint.py` defines a small, reusable
representation for a single piece of service-identification evidence
(a "fingerprint"). It is a data model, not a scanner: it performs no
network I/O and does not replace or alter `service_scanner.py`'s
existing detection logic or its `raw_data["detected_technologies"]`
shape.

### Why this exists

`service_scanner.py` already identifies services from open ports and
feeds `detected_technologies` to CVE correlation. This model gives any
caller (present or future) a single, well-tested place to construct
and serialize *evidence* for a service/version claim, with quality
rules enforced centrally rather than re-implemented ad hoc:

- A fingerprint can never be based on the port number alone -- it must
  carry a non-empty, sanitized evidence snippet.
- An unknown product or version stays unknown; a CPE candidate is
  never fabricated to fill the gap.
- Anything that looks like a credential or session token is redacted
  before the evidence is ever stored.

### Shape

```python
from app.engine.scanners.service_fingerprint import (
    ServiceFingerprint, EvidenceType, Confidence,
)

fp = ServiceFingerprint(
    transport="tcp",
    port=22,
    service="openssh",
    version="9.6",                       # optional -- None if genuinely unknown
    evidence_type=EvidenceType.BANNER,    # banner | protocol_response | tls_certificate | http_header
    evidence_snippet="SSH-2.0-OpenSSH_9.6",
    confidence=Confidence.HIGH,           # high | medium | low
    cpe="cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*",  # optional, see CPE policy below
)
```

`transport`, `evidence_type`, and `confidence` accept either the enum
member or the matching lowercase string (e.g. `"tcp"`, `"banner"`,
`"high"`); any other value raises `FingerprintValidationError`.

### Serialized (`raw_data`) shape

`fp.to_raw_data()` returns a plain, JSON-serializable mapping:

```python
{
    "transport": "tcp",
    "port": 22,
    "service": "openssh",
    "version": "9.6",
    "evidence_type": "banner",
    "evidence_snippet": "SSH-2.0-OpenSSH_9.6",
    "confidence": "high",
    "cpe": "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*",
}
```

For a batch of fingerprints, `fingerprints_to_raw_data(fps)` returns a
list of these mappings. A caller can attach that list as a new,
additive key on an existing module's `raw_data`:

```python
raw_data["service_fingerprints"] = fingerprints_to_raw_data(fps)
```

This does not read or overwrite `raw_data["detected_technologies"]` or
any other existing key -- existing consumers of `detected_technologies`
are unaffected.

### Redaction rules

Every `evidence_snippet` is sanitized before it is stored on the
instance (and therefore before it can reach `raw_data`):

- `Authorization`, `Cookie`, and `Set-Cookie` header lines have their
  value replaced with `[REDACTED]` (the header name is kept).
- Inline `key=value` / `key: value` pairs whose key looks like a
  credential or token (`api_key`, `access_token`, `refresh_token`,
  `auth_token`, `bearer`, `secret`, `password`, `passwd`, `pwd`,
  `session_id`) have the value redacted, wherever they appear -- not
  only inside a recognized header line.
- Bare `Bearer <token>` values and JWT-shaped strings (`eyJ...eyJ...`)
  are redacted even without a labeling key.
- The result is then truncated to `MAX_EVIDENCE_LENGTH` (256
  characters) with a trailing `...[truncated]` marker when cut.
- If sanitization would leave nothing behind (e.g. the raw input was
  whitespace-only), construction is rejected -- a fingerprint must be
  backed by real, storable evidence.

### CPE policy

A `cpe` value is only accepted when both `service` and `version` are
real, non-generic evidence (not `None`, empty, or a placeholder like
`"unknown"`/`"n/a"`). Supplying a `cpe` alongside a missing version or
a generic/unknown service raises `FingerprintValidationError` --
this is the "never fabricate a CPE" rule enforced in code, not just by
convention.

`ServiceFingerprint.build_cpe_candidate(vendor, product, version)` is a
conservative helper for building a CPE 2.3 string from separate parts;
it returns `None` (rather than a partial/placeholder string) whenever
`product` or `version` is missing or generic.

### Integration notes

This task's ownership boundary is limited to the model itself
(`service_fingerprint.py`), its tests, this document, and the handoff
note. Wiring it into `service_scanner.py` (constructing
`ServiceFingerprint` instances from the banners/headers/certificates
it already reads, and attaching `service_fingerprints` to its
`raw_data`) is explicitly left to a separate change, since
`service_scanner.py` is out of scope here.
