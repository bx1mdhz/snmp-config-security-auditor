# SNMP Config Security Auditor

Offline security audit of a net-snmp `snmpd.conf` **you own**. It never
contacts an SNMP agent or any network, never runs `snmpd`/`snmpwalk`, and
needs no credentials — it only reads the text you paste, upload, or point
the CLI at. Community strings and passphrases are redacted in every
finding and report, and the raw config is never stored (only a summary +
findings in SQLite history).

> ⚠️ Only audit SNMP config you own or have written permission to test.
> This is a defensive, offline tool: it does not scan, probe, or guess
> credentials against any device.

## What it checks

- **Communities (SNMPv1/v2c):** any community access at all (clear text),
  well-known defaults (`public`/`private`) and other guessable/vendor
  strings, `rwcommunity`/`authcommunity` write access, missing or overly
  broad source restrictions (`default`, `0.0.0.0/0`, wide networks,
  wildcard hostnames), short/weak strings, missing or whole-tree OID
  restrictions, the same string reused for read and write, weak
  `trapcommunity` and client-side `defCommunity`.
- **SNMPv3 users:** `rouser`/`rwuser`/`authuser` levels (`noAuthNoPriv`
  vs `authNoPriv` vs `authPriv`), write users, predictable user names,
  whole-tree user OIDs; `createUser` plain-text passphrases in the config
  (flagged and redacted), weak auth (MD5, SHA-1 vs SHA-256+), weak privacy
  (DES vs AES), short/guessable or reused auth+priv passphrases, cloned
  users, fixed engineIDs, and `usmUser` hashed keys in the file.
- **Exposure:** `agentaddress` on all interfaces / public IPs / TCP /
  non-standard ports (or missing, which defaults to all interfaces),
  `view` definitions exposing the whole tree, MIB-II, host resources or
  the vendor subtree, and VACM `access`/`group`/`com2sec` lines granting
  write views, `noAuthNoPriv`, any-model or legacy v1/v2c access.
- **Information disclosure:** detailed `sysContact`/`sysLocation` (emails,
  phone numbers, room/floor/street detail), `sysName`, `sysObjectID`.
- **Traps:** `trap2sink`/`trapsink`/`informsink` to public or hostname
  destinations, clear-text trap communities, sinks with no community or
  SNMPv3 user, `authtrapenable 2`, link up/down notifications.
- **Agent surface:** `exec`/`extend`/`sh`/`pass`/`pass_persist` command
  execution (especially shells and `/tmp` scripts), `dlmod` library
  loading, legacy `smuxpeer`, `proxy` forwarding, `includeFile`/
  `includeDir`, AgentX master socket path and `agentxperms`, running as
  root or without an `agentuser` privilege drop, `dontLogTCPWrappersConnects`,
  `ignoreAuthFailure`, debug/packet-dump logging, hard-coded `engineID`,
  `persistentDir`/`pidfile` in writable directories, weak client defaults
  (`defVersion`, `defSecurityLevel`, `defAuthType`, `defPrivType`),
  DISMAN monitors, unknown/typo directives, and malformed lines.

Score is 0–100 with a grade (A–F); every finding has a severity, why it
matters, redacted evidence, and a concrete fix.

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:3131
```

Try the built-in **good / mixed / bad** demos, or paste/upload your own
`snmpd.conf`. History is kept in `snmp_audits.db`; each audit can be
downloaded as a Markdown report. Treat the config file itself as secret:
it can contain community strings and `createUser` passphrases, so keep it
`chmod 600` and out of public repos.

## CLI

```bash
python cli.py --list-demos
python cli.py --demo good
python cli.py --file /path/to/snmpd.conf --out report.md
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## License

MIT — Copyright (c) 2026 KADIM Mohamed

![KADIM Mohamed signature](static/signature.svg)

BY: KADIM Mohamed
