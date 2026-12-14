#!/usr/bin/env python3
"""
cowrie-sentinel.py - ship new Cowrie JSON events to Microsoft Sentinel
using the Azure Monitor Logs Ingestion API (see docs/adrs/adr-06).

Runs from root's crontab every minute:
  * * * * * /usr/bin/python3 /opt/cowrie-sentinel.py >> /var/log/cowrie-sentinel.log 2>&1

Secrets and IDs live in /etc/cowrie-sentinel.env (root:root, mode 600),
never in this file. Required keys:
  AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET,
  DCR_ENDPOINT, DCR_IMMUTABLE_ID, DCR_STREAM
"""
import json
import os
import sys
from datetime import datetime, timezone

import requests

ENV_FILE = "/etc/cowrie-sentinel.env"
COWRIE_LOG = "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"
POSITION_FILE = "/opt/cowrie-sentinel.pos"
API_VERSION = "2023-01-01"
MAX_BATCH_BYTES = 900_000  # Logs Ingestion API limit is 1 MB per call


def log(msg):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"{ts} {msg}", flush=True)


def load_env(path):
    cfg = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    missing = [k for k in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET",
                           "DCR_ENDPOINT", "DCR_IMMUTABLE_ID", "DCR_STREAM") if not cfg.get(k)]
    if missing:
        raise SystemExit(f"missing keys in {path}: {', '.join(missing)}")
    return cfg


def read_position():
    try:
        with open(POSITION_FILE) as f:
            return int(f.read().strip() or 0)
    except (FileNotFoundError, ValueError):
        return 0


def write_position(pos):
    tmp = POSITION_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write(str(pos))
    os.replace(tmp, POSITION_FILE)  # atomic, so a crash never leaves a half-written offset


def read_new_events(pos):
    """Return (events, new_pos). Only consumes complete lines."""
    size = os.path.getsize(COWRIE_LOG)
    if size < pos:  # file was rotated, start the new file from the top
        log(f"log rotated (size {size} < position {pos}), restarting at 0")
        pos = 0
    with open(COWRIE_LOG, "rb") as f:
        f.seek(pos)
        chunk = f.read()
    end = chunk.rfind(b"\n")
    if end == -1:
        return [], pos  # nothing, or only a partial line still being written
    events = []
    for raw in chunk[: end + 1].splitlines():
        if not raw.strip():
            continue
        try:
            events.append(json.loads(raw))
        except json.JSONDecodeError:
            log(f"skipping malformed line: {raw[:120]!r}")
    return events, pos + end + 1


def get_token(cfg):
    r = requests.post(
        f"https://login.microsoftonline.com/{cfg['AZURE_TENANT_ID']}/oauth2/v2.0/token",
        data={
            "grant_type": "client_credentials",
            "client_id": cfg["AZURE_CLIENT_ID"],
            "client_secret": cfg["AZURE_CLIENT_SECRET"],
            "scope": "https://monitor.azure.com/.default",
        },
        timeout=30,
    )
    if r.status_code != 200:
        # Print the Entra error code (e.g. AADSTS7000215 = bad secret), never the request
        raise SystemExit(f"token request failed: HTTP {r.status_code} {r.text[:300]}")
    return r.json()["access_token"]


def batches(events):
    batch, size = [], 2
    for e in events:
        n = len(json.dumps(e)) + 1
        if batch and size + n > MAX_BATCH_BYTES:
            yield batch
            batch, size = [], 2
        batch.append(e)
        size += n
    if batch:
        yield batch


def upload(cfg, token, batch):
    url = (f"{cfg['DCR_ENDPOINT'].rstrip('/')}/dataCollectionRules/{cfg['DCR_IMMUTABLE_ID']}"
           f"/streams/{cfg['DCR_STREAM']}?api-version={API_VERSION}")
    r = requests.post(url, data=json.dumps(batch),
                      headers={"Authorization": f"Bearer {token}",
                               "Content-Type": "application/json"},
                      timeout=60)
    return r


def main():
    cfg = load_env(ENV_FILE)
    pos = read_position()
    events, new_pos = read_new_events(pos)
    if not events:
        if new_pos != pos:
            write_position(new_pos)
        return 0

    token = get_token(cfg)
    sent = 0
    for batch in batches(events):
        r = upload(cfg, token, batch)
        if r.status_code != 204:  # the Logs Ingestion API returns 204 No Content on success
            log(f"upload FAILED after {sent} events: HTTP {r.status_code} {r.text[:300]}")
            return 1  # position not advanced, so the whole set is retried next minute
        sent += len(batch)
    write_position(new_pos)
    log(f"posted {sent} events - HTTP 204")
    return 0


if __name__ == "__main__":
    sys.exit(main())
