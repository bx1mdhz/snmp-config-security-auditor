"""Offline SNMP (net-snmp ``snmpd.conf``) configuration security auditor.

Audits ``snmpd.conf``-style config text that you own. It NEVER connects to
an SNMP agent or any network, never runs ``snmpd``/``snmpwalk`` and needs no
credentials: analysis is purely local, on the text you provide, using only
the Python standard library.

Community strings and passphrases are secrets: they are never echoed in
full in findings, summaries or reports (only a redacted form such as
``x*** (len 14)``), and the raw config is never stored by this tool -- only
a summary and the findings.
"""
import ipaddress
import re
import shlex

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Well-known default / vendor community strings (compared lower-cased).
# Findings never name the matched value; they only say it is well known.
DEFAULT_COMMUNITIES = {"public", "private"}
WELL_KNOWN_COMMUNITIES = {
    "community", "snmp", "snmpd", "manager", "admin", "administrator",
    "default", "test", "monitor", "secret", "password", "cisco", "router",
    "switch", "network", "internal", "read", "write", "readonly", "ro",
    "rw", "guest", "user", "system", "support", "nms", "mrtg", "cacti",
    "zabbix", "nagios", "solarwinds", "hp", "dell", "netgear", "dlink",
    "linksys", "ubnt", "ubiquiti", "mikrotik", "huawei", "juniper",
    "fortinet", "apc", "ups", "printer", "voip", "1234", "12345", "123456",
    "changeme", "letmein", "welcome",
}
WEAK_USERNAMES = {"admin", "administrator", "root", "snmp", "snmpd",
                  "public", "private", "default", "test", "demo", "user",
                  "monitor", "manager", "system", "initial", "template"}
WEAK_PASSWORDS = {"password", "changeme", "letmein", "secret", "admin",
                  "snmp", "12345678", "123456789", "qwerty123", "welcome1"}
AUTH_PROTOCOLS = {"MD5", "SHA", "SHA-1", "SHA1", "SHA-224", "SHA224",
                  "SHA-256", "SHA256", "SHA-384", "SHA384", "SHA-512",
                  "SHA512"}
PRIV_PROTOCOLS = {"DES", "AES", "AES128", "AES-128", "AES192", "AES-192",
                  "AES256", "AES-256", "3DES", "3DES-EDE"}
LEVELS = {"noauth": "noAuthNoPriv", "noauthnopriv": "noAuthNoPriv",
          "auth": "authNoPriv", "authnopriv": "authNoPriv",
          "priv": "authPriv", "authpriv": "authPriv"}

KNOWN_DIRECTIVES = {
    "access", "agentaddress", "agentgroup", "agentmaxworkers",
    "agentsecname", "agentuser", "agentxperms", "agentxpinginterval",
    "agentxretries", "agentxsocket", "agentxtimeout", "authaccess",
    "authcommunity", "authgroup", "authuser", "authtrapenable",
    "clientaddr", "column", "com2sec", "com2sec6", "com2secunix",
    "createuser", "defauthtype", "defcommunity", "defcontext",
    "defprivtype", "defsecuritylevel", "defsecurityname", "defversion",
    "defaultmonitors", "disk", "disks", "dlmod", "dodebugging",
    "dontlogtcpwrappersconnects", "dosyslog", "dumppacket", "engineid",
    "engineidnic", "engineidtype", "exec", "execfix", "extend",
    "extendfix", "file", "group", "ignoreauthfailure", "ignoredisk",
    "includealldisks", "includedir", "includefile", "informsink",
    "iquerysecname", "leave_pidfile", "linkupdownnotifications", "load",
    "logoption", "logtimestamp", "master", "maxgetbulkrepeats",
    "maxgetbulkresponses", "maxpacketlength", "mibdirs", "mibs", "monitor",
    "notificationevent", "override", "pass", "pass_persist", "perl",
    "persistentdir", "pidfile", "proc", "procfix", "proxy", "python",
    "realstorageunits", "rocommunity", "rocommunity6", "rouser", "row",
    "rwcommunity", "rwcommunity6", "rwuser", "serialno", "serveraddr",
    "setevent", "setserialno", "sh", "skipnfsinhostresources",
    "smuxpeer", "snmpdaddr", "snmpdpersistentfile", "snmptrapdaddr",
    "sourceaddr", "storageusenfs", "swap", "syscontact", "sysdescr",
    "syslocation", "sysname", "sysobjectid", "sysservices", "syslogfacility",
    "table", "trap2sink", "trapcommunity", "trapinterface", "trapsink",
    "usmuser", "v1trapaddress", "view",
}


def redact_secret(value):
    """Redacted form of a community/passphrase: never the full value."""
    v = str(value or "")
    if not v:
        return "[REDACTED]"
    return f"{v[0]}*** (len {len(v)})"


def redact(text, secrets=()):
    """Scrub secret-looking values out of free text (defence in depth)."""
    out = str(text or "")
    for secret in secrets:
        if secret and len(str(secret)) >= 3:
            out = out.replace(str(secret), "[REDACTED]")
    out = re.sub(r"(?i)\b(rocommunity6?|rwcommunity6?|trapcommunity|"
                 r"defcommunity)\s+(?!\S?\*\*\*|\[REDACTED\])\S+",
                 r"\1 [REDACTED]", out)
    out = re.sub(r"(?i)\b(createuser\s+\S+\s+(?:md5|sha[\w-]*)\s+)\S+",
                 r"\1[REDACTED]", out)
    out = re.sub(r"(?i)\b(pwd|password|passwd|secret|community)\b"
                 r"\s*[:=]\s*\S+", r"\1=[REDACTED]", out)
    out = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "[email redacted]", out)
    return " ".join(out.split())[:220]


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _is_oid(token):
    t = str(token or "").strip()
    if t.lower() in ("iso", ".iso"):
        return True
    return bool(re.fullmatch(r"\.\d+(\.\d+)*|\d+(\.\d+)+", t))


def _oid_norm(token):
    t = str(token or "").strip().lower()
    if t in ("iso", ".iso"):
        return ".1"
    if t and not t.startswith("."):
        t = "." + t
    return t.rstrip(".")


def _strip_comment(line):
    in_single = in_double = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1] in " \t":
                return line[:i]
    return line


def _tokens(line):
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()


def _yes(value):
    return str(value or "").strip().lower() in ("yes", "true", "on", "1",
                                                 "enabled")


def _no(value):
    return str(value or "").strip().lower() in ("no", "false", "off", "0",
                                                 "disabled")


def parse_config(text):
    """Parse snmpd.conf-style text. Returns (config dict, errors list).

    Directive names are lower-cased. Secrets are kept in the parsed dict
    only so checks can judge their strength; audit output redacts them.
    Never raises on odd input; problems go to ``errors``.
    """
    cfg = {
        "directives": [], "communities": [], "users": [], "create_users": [],
        "usm_users": [], "agent_addresses": [], "views": [], "access": [],
        "groups": [], "traps": [], "execs": [], "dlmods": [],
        "smux_peers": [], "proxies": [], "includes": [], "scalars": {},
        "unknown": [], "secrets": [],
    }
    errors = []
    for lineno, raw in enumerate((text or "").splitlines(), 1):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        toks = _tokens(line)
        if not toks:
            continue
        name = toks[0].lower()
        args = toks[1:]
        cfg["directives"].append({"name": name, "args": args,
                                  "lineno": lineno})
        if name not in KNOWN_DIRECTIVES:
            cfg["unknown"].append({"name": toks[0], "lineno": lineno})
            continue

        def need(count, what):
            if len(args) < count:
                errors.append(f"line {lineno}: {name} needs {what}")
                return False
            return True

        if name in ("rocommunity", "rwcommunity", "rocommunity6",
                    "rwcommunity6"):
            if need(1, "a community string"):
                source = oid = None
                rest = args[1:]
                if rest and _is_oid(rest[0]) and len(rest) == 1:
                    oid = rest[0]
                elif rest:
                    source = rest[0]
                    oid = rest[1] if len(rest) > 1 else None
                cfg["communities"].append({
                    "kind": name, "write": name.startswith("rw"),
                    "ipv6": name.endswith("6"), "community": args[0],
                    "source": source, "oid": oid, "lineno": lineno,
                    "via": name})
                cfg["secrets"].append(args[0])
        elif name == "authcommunity":
            if need(2, "TYPES and a community string"):
                types = args[0].lower()
                cfg["communities"].append({
                    "kind": name, "write": "write" in types,
                    "ipv6": False, "community": args[1],
                    "source": args[2] if len(args) > 2 else None,
                    "oid": args[3] if len(args) > 3 else None,
                    "lineno": lineno, "via": name, "types": types})
                cfg["secrets"].append(args[1])
        elif name in ("com2sec", "com2sec6", "com2secunix"):
            if need(3, "NAME SOURCE COMMUNITY"):
                cfg["communities"].append({
                    "kind": name, "write": False,
                    "ipv6": name == "com2sec6", "community": args[2],
                    "source": args[1], "oid": None, "lineno": lineno,
                    "via": name, "sec_name": args[0]})
                cfg["secrets"].append(args[2])
        elif name in ("rouser", "rwuser"):
            if need(1, "a user name"):
                level = view = oid = None
                i = 1
                while i < len(args):
                    tok = args[i]
                    if tok.lower() in LEVELS:
                        level = LEVELS[tok.lower()]
                    elif tok == "-V" and i + 1 < len(args):
                        view = args[i + 1]
                        i += 1
                    elif _is_oid(tok):
                        oid = tok
                    i += 1
                cfg["users"].append({
                    "user": args[0], "write": name == "rwuser",
                    "level": level, "view": view, "oid": oid,
                    "lineno": lineno, "via": name})
        elif name == "authuser":
            if need(2, "TYPES and a user name"):
                types = args[0].lower()
                level = oid = None
                for tok in args[2:]:
                    if tok.lower() in LEVELS:
                        level = LEVELS[tok.lower()]
                    elif _is_oid(tok):
                        oid = tok
                cfg["users"].append({
                    "user": args[1], "write": "write" in types,
                    "level": level, "view": None, "oid": oid,
                    "lineno": lineno, "via": name, "types": types})
        elif name == "createuser":
            rest = list(args)
            engine_id = None
            if len(rest) >= 2 and rest[0] == "-e":
                engine_id, rest = rest[1], rest[2:]
            if not rest:
                errors.append(f"line {lineno}: createUser needs a user name")
                continue
            entry = {"user": rest[0], "engine_id": engine_id,
                     "auth_proto": None, "auth_pass": None,
                     "priv_proto": None, "priv_pass": None,
                     "clone_from": None, "lineno": lineno}
            tail = rest[1:]
            if tail and tail[0].lower() == "clonefrom" and len(tail) > 1:
                entry["clone_from"] = tail[1]
            else:
                if len(tail) >= 2 and tail[0].upper() in AUTH_PROTOCOLS:
                    entry["auth_proto"] = tail[0].upper()
                    entry["auth_pass"] = tail[1]
                    cfg["secrets"].append(tail[1])
                    tail = tail[2:]
                if len(tail) >= 2 and tail[0].upper() in PRIV_PROTOCOLS:
                    entry["priv_proto"] = tail[0].upper()
                    entry["priv_pass"] = tail[1]
                    cfg["secrets"].append(tail[1])
            cfg["create_users"].append(entry)
        elif name == "usmuser":
            # Persistent-file line with hashed keys: user name is quoted.
            quoted = [a for a in args if a and not a.startswith("0x")]
            cfg["usm_users"].append({"args": len(args), "lineno": lineno,
                                     "user": quoted[2] if len(quoted) > 2
                                     else ""})
        elif name == "agentaddress":
            if need(1, "a listen address"):
                joined = "".join(args)
                cfg["agent_addresses"].extend(
                    [p for p in joined.split(",") if p])
        elif name == "view":
            if need(3, "NAME included|excluded OID"):
                cfg["views"].append({
                    "name": args[0], "type": args[1].lower(),
                    "oid": args[2],
                    "mask": args[3] if len(args) > 3 else None,
                    "lineno": lineno})
        elif name == "access":
            if need(8, "GROUP CONTEXT MODEL LEVEL MATCH READ WRITE NOTIFY"):
                cfg["access"].append({
                    "group": args[0], "context": args[1],
                    "model": args[2].lower(), "level": args[3],
                    "match": args[4].lower(), "read": args[5],
                    "write": args[6], "notify": args[7],
                    "lineno": lineno})
        elif name == "group":
            if need(3, "NAME MODEL SECURITYNAME"):
                cfg["groups"].append({"name": args[0],
                                       "model": args[1].lower(),
                                       "sec_name": args[2],
                                       "lineno": lineno})
        elif name in ("trap2sink", "trapsink", "informsink"):
            if need(1, "a trap destination host"):
                community = args[1] if len(args) > 1 else None
                if community:
                    cfg["secrets"].append(community)
                cfg["traps"].append({"kind": name, "host": args[0],
                                      "community": community,
                                      "lineno": lineno})
        elif name in ("exec", "extend", "sh", "pass", "pass_persist",
                      "execfix", "extendfix"):
            prog = next((a for a in args if a.startswith("/")), None)
            cfg["execs"].append({"kind": name, "program": prog,
                                  "args": args, "lineno": lineno})
        elif name == "dlmod":
            if need(2, "NAME PATH"):
                cfg["dlmods"].append({"name": args[0], "path": args[1],
                                       "lineno": lineno})
        elif name == "smuxpeer":
            if need(1, "an OID"):
                if len(args) > 1:
                    cfg["secrets"].append(args[1])
                cfg["smux_peers"].append({
                    "oid": args[0], "has_password": len(args) > 1,
                    "lineno": lineno})
        elif name == "proxy":
            community = None
            for i, tok in enumerate(args):
                if tok == "-c" and i + 1 < len(args):
                    community = args[i + 1]
                    cfg["secrets"].append(community)
            cfg["proxies"].append({"community": community,
                                    "lineno": lineno})
        elif name in ("includefile", "includedir"):
            if need(1, "a path"):
                cfg["includes"].append({"kind": name, "path": args[0],
                                         "lineno": lineno})
        else:
            cfg["scalars"].setdefault(name, []).append(
                {"value": " ".join(args), "args": args, "lineno": lineno})
            if name in ("trapcommunity", "defcommunity") and args:
                cfg["secrets"].append(args[0])
    return cfg, errors


def _scalar(cfg, name):
    entries = cfg["scalars"].get(name) or []
    return entries[-1]["value"] if entries else None


def _host_kind(host):
    """Classify a host/IP token: loopback, private, public, wildcard..."""
    h = str(host or "").strip().strip("[]")
    if h in ("", "0.0.0.0", "::", "*", "default"):
        return "wildcard"
    if h.lower() in ("localhost",):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip in ipaddress.ip_network("192.0.2.0/24") or ip in \
            ipaddress.ip_network("198.51.100.0/24") or ip in \
            ipaddress.ip_network("203.0.113.0/24") or ip in \
            ipaddress.ip_network("2001:db8::/32"):
        return "public"  # documentation ranges stand in for public IPs
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified:
        return "wildcard"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"


def _source_breadth(source):
    """Return (kind, prefixlen-or-None) for a community source ACL."""
    if source is None:
        return "none", None
    s = str(source).strip()
    if s.lower() in ("default", "0.0.0.0/0", "::/0", "0.0.0.0", "::", "*"):
        return "any", 0
    if s.startswith("*.") or s.endswith(".*"):
        return "wildcard-host", None
    if "/" in s:
        addr, _, mask = s.partition("/")
        try:
            net = ipaddress.ip_network(s, strict=False)
            return "network", net.prefixlen
        except ValueError:
            pass
        try:
            bits = bin(int(ipaddress.ip_address(mask))).count("1")
            return "network", bits
        except ValueError:
            return "network", None
    kind = _host_kind(s)
    if kind == "hostname":
        return "hostname", None
    return "host", 32 if ":" not in s else 128


def _oid_breadth(oid):
    """How much of the MIB tree an OID exposes (None = unrestricted)."""
    if oid is None:
        return "unrestricted"
    o = _oid_norm(oid)
    if o in (".1", ".1.3", ".1.3.6"):
        return "whole-tree"
    if o == ".1.3.6.1":
        return "internet"
    if o == ".1.3.6.1.2":
        return "mgmt"
    if o == ".1.3.6.1.2.1":
        return "mib-2"
    if o.startswith(".1.3.6.1.4"):
        return "private"
    if o.startswith(".1.3.6.1.2.1.25"):
        return "host-resources"
    return "restricted"


def _password_weakness(password, username=""):
    reasons = []
    pw = str(password or "")
    if len(pw) < 12:
        reasons.append(f"only {len(pw)} characters (use 16+)")
    if username and pw.lower() == username.lower():
        reasons.append("same as the user name")
    if pw.lower() in WEAK_PASSWORDS:
        reasons.append("a commonly guessed password")
    if pw.isdigit():
        reasons.append("digits only")
    if len(set(pw)) <= 2 and pw:
        reasons.append("almost no character variety")
    return reasons


def audit_text(text, name="My SNMP config"):
    """Audit snmpd.conf text. Returns score/grade/findings/config summary."""
    cfg, errors = parse_config(text)
    findings = []
    secrets = cfg["secrets"]

    def add(fid, severity, title, why, evidence, fix):
        findings.append({
            "id": fid, "severity": severity, "title": title, "why": why,
            "evidence": redact(evidence, secrets), "fix": fix})

    if not cfg["directives"]:
        add("empty-config", "high", "Empty or unrecognised config",
            "No snmpd directives were found, so nothing here restricts "
            "access; the agent may be running on built-in defaults from "
            "another file.",
            "no directives parsed",
            "Paste your real snmpd.conf (check /etc/snmp/snmpd.conf and "
            "any includeFile targets).")
    for err in errors:
        add("parse-error", "medium", "Malformed directive line",
            "net-snmp may ignore or reject a malformed line, so the "
            "restriction you think you set may not be in effect.",
            err, "Fix the line to match the snmpd.conf manual syntax.")
    for unk in cfg["unknown"]:
        add("unknown-directive", "low",
            f"Unknown directive '{unk['name']}'",
            "An unknown directive is usually a typo; net-snmp logs it and "
            "carries on without applying what you intended.",
            f"line {unk['lineno']}: {unk['name']}",
            "Check the spelling against the snmpd.conf manual, or remove "
            "the line.")

    # --- communities (SNMPv1/v2c) -------------------------------------
    communities = cfg["communities"]
    trap_community = _scalar(cfg, "trapcommunity")
    def_community = _scalar(cfg, "defcommunity")
    all_community_values = [c["community"] for c in communities]
    if trap_community:
        all_community_values.append(trap_community.split()[0])
    if communities or trap_community or def_community:
        add("v1v2c-community-present", "high",
            "SNMPv1/v2c community access is enabled",
            "v1/v2c sends the community string in clear text on every "
            "request and has no encryption or per-user identity, so "
            "anyone who can sniff or guess it can query the agent.",
            f"{len(communities)} community directive(s)"
            + (" plus trapcommunity" if trap_community else "")
            + (" plus defCommunity" if def_community else ""),
            "Move management to SNMPv3 authPriv users and remove all "
            "rocommunity/rwcommunity/com2sec lines.")
    seen_communities = {}
    for c in communities:
        value = c["community"]
        low = value.lower()
        ev = (f"line {c['lineno']}: {c['via']} {redact_secret(value)}"
              + (f" source={c['source']}" if c["source"] else "")
              + (f" oid={c['oid']}" if c["oid"] else ""))
        if low in DEFAULT_COMMUNITIES:
            add("default-community", "critical",
                "Well-known default community string in use",
                "Default community strings are the first thing every "
                "scanner tries; with one set, anyone who can reach UDP "
                "161 can read (or write) the whole agent.",
                ev, "Remove the line; use an SNMPv3 authPriv user instead.")
        elif low in WELL_KNOWN_COMMUNITIES:
            add("well-known-community", "high",
                "Easily guessed community string",
                "This community is a common vendor/dictionary value that "
                "scanners try automatically.",
                ev, "Replace it with a long random string, or better an "
                    "SNMPv3 authPriv user.")
        if c["write"]:
            add("rw-community", "high",
                "Write access via SNMPv1/v2c community",
                "A read-write community lets anyone holding it change "
                "agent state (SET requests) with only a clear-text "
                "string as protection.",
                ev, "Remove rwcommunity/authcommunity write; if writes "
                    "are truly needed, allow one SNMPv3 authPriv user.")
        kind, prefix = _source_breadth(c["source"])
        if kind in ("none", "any"):
            add("community-no-source-restriction", "high",
                "Community accepted from any source address",
                "Without a source restriction, any host that can route "
                "to UDP 161 may try this community.",
                ev, "Restrict the source to your management network, "
                    "e.g. rocommunity <string> 10.20.0.0/24, and firewall "
                    "UDP 161.")
        elif kind == "wildcard-host":
            add("community-source-wildcard", "medium",
                "Community source is a wildcard hostname",
                "Wildcard hostnames trust DNS and match far more hosts "
                "than a fixed management address range.",
                ev, "Use an explicit management IP range instead.")
        elif kind == "network" and prefix is not None and prefix < 16:
            add("community-source-too-broad", "medium",
                "Community source network is very broad",
                f"A /{prefix} source range trusts a huge number of "
                "hosts with this community.",
                ev, "Narrow the source to your management subnet (/24 "
                    "or smaller).")
        elif kind == "hostname":
            add("community-source-hostname", "low",
                "Community source is a hostname",
                "Hostname sources depend on DNS answers at request time "
                "and are weaker than fixed address ranges.",
                ev, "Prefer a fixed management IP range.")
        if low not in DEFAULT_COMMUNITIES and low not in WELL_KNOWN_COMMUNITIES:
            if len(value) < 12:
                add("community-too-short", "medium",
                    "Community string is short",
                    f"A {len(value)}-character community is practical to "
                    "brute-force or guess, and it travels in clear text.",
                    ev, "Use 20+ random characters, or move to SNMPv3.")
            elif value.isdigit() or len(set(value)) <= 2:
                add("community-weak-pattern", "medium",
                    "Community string has a weak pattern",
                    "Digits-only or near-repeated characters make the "
                    "community easy to guess.",
                    ev, "Use a long random mixed-character string.")
        breadth = _oid_breadth(c["oid"])
        if breadth == "unrestricted":
            add("community-no-oid-restriction", "medium",
                "Community has no OID view restriction",
                "Without an OID, the community can walk the entire MIB "
                "tree, including host, interface and vendor data.",
                ev, "Append a restricted OID, e.g. .1.3.6.1.2.1.1 "
                    "(system) only, or define a narrow view.")
        elif breadth in ("whole-tree", "internet"):
            add("community-whole-tree-oid", "medium",
                "Community OID exposes (almost) the whole MIB tree",
                "This OID covers system, network, host and vendor "
                "subtrees, far more than monitoring usually needs.",
                ev, "Restrict to the specific subtrees your NMS reads.")
        elif breadth in ("mgmt", "mib-2"):
            add("community-broad-oid", "low",
                "Community OID exposes all of MIB-II",
                "MIB-II includes interfaces, IP/TCP/UDP tables and host "
                "resources, which aid reconnaissance.",
                ev, "Narrow the OID to the groups you actually poll.")
        elif breadth == "private":
            add("community-private-oid", "low",
                "Community OID exposes the vendor/private subtree",
                "Vendor subtrees often expose model, firmware and "
                "configuration detail.",
                ev, "Confirm the NMS needs this subtree; otherwise "
                    "restrict it.")
        if value in seen_communities:
            prev = seen_communities[value]
            if prev["write"] != c["write"]:
                add("community-ro-and-rw", "medium",
                    "Same community used for read and write",
                    "Reusing one string means every read-only holder "
                    "also holds write access.",
                    ev, "Use separate strings, and remove write access "
                        "if it is not required.")
            else:
                add("community-duplicated", "low",
                    "Community string defined more than once",
                    "Duplicate definitions make it unclear which source "
                    "restriction actually applies.",
                    ev, "Keep one definition per community.")
        else:
            seen_communities[value] = c
    if trap_community:
        value = trap_community.split()[0]
        if value.lower() in DEFAULT_COMMUNITIES | WELL_KNOWN_COMMUNITIES:
            add("trap-community-weak", "high",
                "Trap community is a default/guessable value",
                "Trap receivers that trust this string can be fed forged "
                "traps by anyone.",
                f"trapcommunity {redact_secret(value)}",
                "Use SNMPv3 informs, or at least a long random trap "
                "community.")
        elif len(value) < 12:
            add("trap-community-short", "medium",
                "Trap community is short",
                "A short trap community is easy to guess and forge "
                "traps with.",
                f"trapcommunity {redact_secret(value)}",
                "Use 20+ random characters or SNMPv3 informs.")
    if def_community:
        value = def_community.split()[0]
        sev = "high" if value.lower() in (
            DEFAULT_COMMUNITIES | WELL_KNOWN_COMMUNITIES) else "medium"
        add("def-community", sev, "Client default community configured",
            "defCommunity in a client config is a standing clear-text "
            "credential that tools will use automatically.",
            f"defCommunity {redact_secret(value)}",
            "Remove it; pass credentials per command or use SNMPv3.")

    # --- SNMPv3 users ---------------------------------------------------
    for u in cfg["users"]:
        ev = (f"line {u['lineno']}: {u['via']} {u['user']}"
              + (f" level={u['level']}" if u["level"] else "")
              + (f" view={u['view']}" if u["view"] else "")
              + (f" oid={u['oid']}" if u["oid"] else ""))
        if u["user"].lower() in WEAK_USERNAMES:
            add("default-v3-username", "medium",
                "Predictable SNMPv3 user name",
                "Guessable user names remove one unknown an attacker "
                "would otherwise have to find before attacking the "
                "passphrase.",
                ev, "Use a non-obvious per-system user name.")
        if u["level"] == "noAuthNoPriv":
            add("v3-noauth", "critical" if u["write"] else "high",
                "SNMPv3 user with no authentication (noAuthNoPriv)",
                "noAuthNoPriv has neither authentication nor encryption: "
                "anyone who knows the user name can use it"
                + (", including writes." if u["write"] else "."),
                ev, "Require priv (authPriv) for this user.")
        elif u["level"] == "authNoPriv":
            add("v3-auth-no-priv", "medium",
                "SNMPv3 user without encryption (authNoPriv)",
                "Requests are authenticated but readable on the wire, "
                "exposing the data being polled.",
                ev, "Require priv (authPriv) so traffic is encrypted.")
        elif u["level"] is None:
            add("v3-level-not-explicit", "low",
                "SNMPv3 security level not stated explicitly",
                "Relying on the built-in default level makes the real "
                "protection unclear to reviewers and may change between "
                "versions.",
                ev, "State the level explicitly, e.g. rouser <user> priv.")
        if u["write"] and u["level"] != "noAuthNoPriv":
            add("v3-write-user", "medium",
                "SNMPv3 user has write access",
                "Write access lets this user change agent state; most "
                "monitoring only needs reads.",
                ev, "Make the user read-only unless SET is required.")
        breadth = _oid_breadth(u["oid"]) if u["oid"] else None
        if breadth in ("whole-tree", "internet", "unrestricted"):
            add("v3-user-whole-tree", "medium",
                "SNMPv3 user OID exposes the whole MIB tree",
                "Even an authenticated user should only see the "
                "subtrees it needs.",
                ev, "Restrict the OID or assign a narrow -V view.")
    for cu in cfg["create_users"]:
        ev = (f"line {cu['lineno']}: createUser {cu['user']}"
              + (f" {cu['auth_proto']} [REDACTED]" if cu["auth_proto"]
                 else "")
              + (f" {cu['priv_proto']} [REDACTED]" if cu["priv_proto"]
                 else ""))
        if cu["user"].lower() in WEAK_USERNAMES:
            add("default-v3-username", "medium",
                "Predictable SNMPv3 user name",
                "Guessable user names help an attacker focus on the "
                "passphrase.",
                ev, "Use a non-obvious per-system user name.")
        if cu["clone_from"]:
            add("createuser-clone", "low",
                "SNMPv3 user cloned from another user",
                "Cloned users share key material with the source user; "
                "compromise of one affects both.",
                ev, "Create the user with its own passphrases.")
            continue
        if cu["auth_pass"] or cu["priv_pass"]:
            add("createuser-password-in-config", "high",
                "Plain-text SNMPv3 passphrase(s) in config file",
                "createUser lines hold usable passphrases in clear text; "
                "anyone who can read this file (backups, config "
                "management, leaks) owns the SNMPv3 user.",
                ev, "Create the user in the persistent file with "
                    "net-snmp-create-v3-user, remove the createUser line "
                    "from snmpd.conf, and chmod 600 the files.")
        if not cu["auth_proto"]:
            add("createuser-no-auth", "critical",
                "SNMPv3 user created without authentication",
                "A user with no auth protocol is usable by anyone who "
                "knows the name (noAuthNoPriv).",
                ev, "Recreate with SHA-256 (or stronger) auth and AES "
                    "privacy.")
        elif cu["auth_proto"] == "MD5":
            add("weak-auth-protocol-md5", "high",
                "SNMPv3 authentication uses MD5",
                "MD5 is collision-broken and fast to brute-force "
                "offline from captured traffic.",
                ev, "Recreate the user with SHA-256 or stronger.")
        elif cu["auth_proto"] in ("SHA", "SHA-1", "SHA1"):
            add("weak-auth-protocol-sha1", "medium",
                "SNMPv3 authentication uses SHA-1",
                "SHA-1 is deprecated; captured traffic allows offline "
                "passphrase guessing with a fast hash.",
                ev, "Recreate the user with SHA-256 or stronger.")
        elif cu["auth_proto"] in ("SHA-224", "SHA224"):
            add("auth-protocol-sha224", "low",
                "SNMPv3 authentication uses SHA-224",
                "SHA-224 works but SHA-256+ is the current baseline.",
                ev, "Prefer SHA-256 or stronger for new users.")
        if cu["auth_proto"] and not cu["priv_proto"]:
            add("createuser-no-priv", "medium",
                "SNMPv3 user has authentication but no privacy",
                "Without a priv protocol, polled data crosses the "
                "network in clear text (authNoPriv).",
                ev, "Add AES privacy (AES256 where supported).")
        if cu["priv_proto"] in ("DES", "3DES", "3DES-EDE"):
            add("weak-priv-protocol-des", "high",
                "SNMPv3 privacy uses DES/3DES",
                "DES has a 56-bit key and is brute-forceable; it no "
                "longer protects the traffic.",
                ev, "Recreate the user with AES (AES256 preferred).")
        elif cu["priv_proto"] in ("AES", "AES128", "AES-128"):
            add("priv-protocol-aes128", "info",
                "SNMPv3 privacy uses AES-128",
                "AES-128 is acceptable; AES-256 is preferred where the "
                "manager supports it.",
                ev, "Consider AES256 for new users.")
        for label, pw in (("auth", cu["auth_pass"]),
                          ("priv", cu["priv_pass"])):
            if pw:
                reasons = _password_weakness(pw, cu["user"])
                if reasons:
                    add(f"createuser-weak-{label}-password", "high",
                        f"Weak SNMPv3 {label} passphrase",
                        "Weak passphrase: " + "; ".join(reasons) + ". "
                        "Captured SNMPv3 traffic can be attacked offline.",
                        ev, "Use a unique 16+ character passphrase.")
        if (cu["auth_pass"] and cu["priv_pass"]
                and cu["auth_pass"] == cu["priv_pass"]):
            add("createuser-same-passwords", "medium",
                "Same passphrase for auth and priv",
                "Reusing one passphrase means a single guess breaks "
                "both authentication and encryption.",
                ev, "Use different auth and priv passphrases.")
        if cu["engine_id"]:
            add("createuser-engine-id", "low",
                "createUser pinned to a fixed engineID",
                "Fixed engineIDs cloned across devices weaken SNMPv3 "
                "replay protection.",
                ev, "Let each agent generate its own engineID.")
    for uu in cfg["usm_users"]:
        add("usmuser-keys-in-config", "medium",
            "Hashed SNMPv3 keys present (usmUser line)",
            "usmUser lines contain localised key material; this file "
            "must be readable only by the agent account.",
            f"line {uu['lineno']}: usmUser ... ({uu['args']} fields)",
            "chmod 600 the persistent file and keep it out of backups "
            "and config repos, or accept and document the risk.")
    if cfg["users"] and not cfg["create_users"] and not cfg["usm_users"]:
        add("v3-user-defined-elsewhere", "info",
            "SNMPv3 user(s) referenced but not created in this file",
            "The user must exist in the persistent file "
            "(/var/lib/snmp/snmpd.conf); this audit cannot see its auth/"
            "priv protocols.",
            ", ".join(sorted({u["user"] for u in cfg["users"]})),
            "Audit the persistent file too, and confirm authPriv with "
            "SHA-256+/AES.")
    if not communities and not cfg["users"] and cfg["directives"]:
        add("no-access-configured", "medium",
            "No community or SNMPv3 user configured here",
            "With no access defined in this file, access may come from "
            "another included/default file you have not reviewed.",
            "no rocommunity/rwcommunity/rouser/rwuser lines",
            "Define explicit SNMPv3 authPriv access, or confirm the "
            "agent is intentionally unreachable.")

    # --- listening address ---------------------------------------------
    if not cfg["agent_addresses"]:
        if cfg["directives"]:
            add("agentaddress-default-all-interfaces", "medium",
                "No agentaddress: agent listens on all interfaces",
                "By default snmpd listens on UDP 161 on every interface, "
                "including any untrusted network the host touches.",
                "no agentaddress directive",
                "Bind explicitly, e.g. agentaddress udp:10.20.0.15:161 "
                "(management interface only).")
    for spec in cfg["agent_addresses"]:
        low = spec.lower()
        host = None
        port = None
        if low.startswith("unix:"):
            body = low[len("unix:"):]
            add("agentaddress-unix-socket", "info",
                "Agent also listens on a Unix socket",
                "Local socket access bypasses network controls; check "
                "the socket file permissions.",
                f"agentaddress {spec}",
                "Restrict socket permissions to the agent account.")
            continue
        body = re.sub(r"^(udp6?|tcp6?|dtlsudp|tls|ssh):", "", low)
        m = re.match(r"^\[(.+)\](?::(\d+))?$", body)
        if m:
            host, port = m.group(1), m.group(2)
        elif body.count(":") == 1:
            host, port = body.split(":")
        elif body.isdigit():
            port = body
        elif "/" in body or body.startswith("."):
            host = body  # unix socket path
        else:
            host = body
        kind = _host_kind(host) if host and not host.startswith("/") \
            else "unix"
        ev = f"agentaddress {spec}"
        if kind == "wildcard" or host is None:
            add("agentaddress-all-interfaces", "high",
                "Agent listens on all interfaces",
                "Listening on every interface exposes SNMP to any "
                "network the host is attached to, not just management.",
                ev, "Bind to the management interface address only.")
        elif kind == "public":
            add("agentaddress-public", "high",
                "Agent bound to a public IP address",
                "SNMP on a public address will be found and probed "
                "from the internet.",
                ev, "Bind to a private management address and firewall "
                    "UDP 161.")
        elif kind == "private":
            add("agentaddress-private", "info",
                "Agent bound to a private address",
                "Good, provided the firewall also limits UDP 161 to "
                "your management hosts.",
                ev, "Confirm firewall rules match this binding.")
        elif kind == "hostname":
            add("agentaddress-hostname", "low",
                "Agent bound by hostname",
                "Hostname bindings depend on DNS/hosts resolution at "
                "startup and may bind more than intended.",
                ev, "Bind to an explicit management IP.")
        elif kind == "unix":
            add("agentaddress-unix-socket", "info",
                "Agent also listens on a Unix socket",
                "Local socket access bypasses network controls; check "
                "the socket file permissions.",
                ev, "Restrict socket permissions to the agent account.")
        if port and port != "161":
            add("agentaddress-nonstandard-port", "info",
                "Agent on a non-standard port",
                "A different port is not a security control, but make "
                "sure firewall rules and monitoring agree on it.",
                ev, "Document the port; do not rely on obscurity.")
        if low.startswith("tcp"):
            add("agentaddress-tcp", "low",
                "Agent listens on TCP as well as/instead of UDP",
                "TCP SNMP widens the reachable surface and is rarely "
                "needed for polling.",
                ev, "Remove the TCP listener unless a manager needs it.")

    # --- views / VACM ----------------------------------------------------
    for v in cfg["views"]:
        if v["type"] != "included":
            continue
        breadth = _oid_breadth(v["oid"])
        ev = f"line {v['lineno']}: view {v['name']} included {v['oid']}"
        if breadth in ("whole-tree", "internet"):
            add("view-whole-tree", "medium",
                f"View '{v['name']}' includes (almost) the whole tree",
                "A whole-tree view exposes system, network, host and "
                "vendor data to whoever is granted it.",
                ev, "Include only the subtrees the manager polls, and "
                    "exclude sensitive ones explicitly.")
        elif breadth in ("mgmt", "mib-2"):
            add("view-mib2", "low",
                f"View '{v['name']}' includes all of MIB-II",
                "MIB-II includes host resources and IP/TCP/UDP tables "
                "useful for reconnaissance.",
                ev, "Narrow the view to needed groups.")
        elif breadth == "host-resources":
            add("view-host-resources", "low",
                f"View '{v['name']}' includes host resources",
                "Host-resources data reveals processes, storage and "
                "installed software detail.",
                ev, "Include it only if the manager needs it.")
        elif breadth == "private":
            add("view-private-subtree", "low",
                f"View '{v['name']}' includes the vendor subtree",
                "Vendor subtrees can expose model/firmware/config "
                "detail.",
                ev, "Confirm this subtree is required.")
    for a in cfg["access"]:
        ev = (f"line {a['lineno']}: access {a['group']} {a['context']} "
              f"{a['model']} {a['level']} {a['match']} {a['read']} "
              f"{a['write']} {a['notify']}")
        level = LEVELS.get(a["level"].lower(), a["level"])
        if a["write"].lower() not in ("none", '""', "''"):
            add("vacm-write-view", "high",
                "VACM access grants a write view",
                f"Group {a['group']} can SET values in view "
                f"'{a['write']}'.",
                ev, "Set the write view to none unless writes are "
                    "essential.")
        if level == "noAuthNoPriv":
            add("vacm-noauth-access", "high",
                "VACM access at noAuthNoPriv level",
                "This access line grants rights with no authentication "
                "or encryption.",
                ev, "Require authPriv in the access line.")
        elif level == "authNoPriv":
            add("vacm-authnopriv-access", "medium",
                "VACM access at authNoPriv level",
                "Traffic for this group is authenticated but not "
                "encrypted.",
                ev, "Require authPriv.")
        if a["model"] == "any":
            add("vacm-any-model", "medium",
                "VACM access allows any security model",
                "'any' lets v1/v2c community access use this group's "
                "rights, not just SNMPv3.",
                ev, "Restrict the model to usm.")
        elif a["model"] in ("v1", "v2c"):
            add("vacm-legacy-model", "medium",
                f"VACM access for legacy model {a['model']}",
                "v1/v2c access relies on clear-text communities.",
                ev, "Move the group to usm (SNMPv3).")
    for g in cfg["groups"]:
        if g["model"] in ("v1", "v2c"):
            add("group-legacy-model", "medium",
                f"Group '{g['name']}' uses {g['model']}",
                "Legacy-model groups are reached with clear-text "
                "community strings.",
                f"line {g['lineno']}: group {g['name']} {g['model']} "
                f"{g['sec_name']}",
                "Use a usm group with an authPriv user.")

    # --- system info disclosure -----------------------------------------
    for directive, label in (("syscontact", "sysContact"),
                             ("syslocation", "sysLocation"),
                             ("sysname", "sysName")):
        value = _scalar(cfg, directive)
        if not value:
            continue
        detailed = bool(
            re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", value)
            or re.search(r"\+?\d[\d .-]{6,}\d", value)
            or re.search(r"(?i)\b(room|floor|building|rack|street|road|"
                         r"avenue|office|desk|apt|suite|gps|lat|long)\b",
                         value))
        if detailed:
            add(f"{directive}-disclosure", "low",
                f"{label} reveals detailed contact/location info",
                f"{label} is readable by anyone with SNMP read access "
                "and here contains personal or precise location detail.",
                f"{label} present (detailed, len {len(value)})",
                f"Keep {label} generic (e.g. a team name) or remove it.")
        else:
            add(f"{directive}-present", "info",
                f"{label} is set",
                f"{label} is readable by anyone with SNMP read access; "
                "keep it generic.",
                f"{label} present (len {len(value)})",
                "No action if the value is generic.")
    if _scalar(cfg, "sysobjectid"):
        add("sysobjectid-set", "info", "sysObjectID is overridden",
            "A custom sysObjectID can mislead inventory tools about "
            "the device type.",
            "sysObjectID present",
            "Only override it if you know why.")

    # --- traps / informs --------------------------------------------------
    iquery = _scalar(cfg, "iquerysecname")
    for t in cfg["traps"]:
        host = t["host"].split(":")[0]
        kind = _host_kind(host)
        ev = f"line {t['lineno']}: {t['kind']} {t['host']}" + (
            f" {redact_secret(t['community'])}" if t["community"] else "")
        if kind == "public":
            add("trap-sink-public", "medium",
                "Traps/informs sent to a public address",
                "Trap traffic (device state, interfaces, sometimes "
                "usernames) leaves your network to a public host.",
                ev, "Send traps only to your internal NMS.")
        elif kind == "hostname":
            add("trap-sink-hostname", "low",
                "Trap destination is a hostname",
                "Hostname destinations depend on DNS; a hijacked or "
                "changed answer redirects trap traffic.",
                ev, "Use the NMS IP address.")
        elif kind in ("private", "loopback"):
            add("trap-sink-private", "info",
                "Trap destination is internal",
                "Good; keep the receiver restricted to known agents.",
                ev, "No action.")
        if t["community"]:
            value = t["community"]
            if value.lower() in DEFAULT_COMMUNITIES | WELL_KNOWN_COMMUNITIES:
                add("trap-sink-weak-community", "high",
                    "Trap sink uses a default/guessable community",
                    "Anyone can forge traps to the receiver with this "
                    "well-known string.",
                    ev, "Use SNMPv3 informs or a long random community.")
            else:
                add("trap-sink-v2c", "low",
                    "Traps sent as SNMPv1/v2c (clear text)",
                    "Trap contents and the community cross the network "
                    "unencrypted and unauthenticated.",
                    ev, "Prefer SNMPv3 informs with authPriv.")
        elif not iquery:
            add("trap-sink-no-community", "medium",
                "Trap sink without community or SNMPv3 user",
                "With no community and no iquerySecName, traps fall "
                "back to a default community the receiver may trust.",
                ev, "Set an SNMPv3 inform user (iquerySecName) or an "
                    "explicit random trap community.")
    auth_trap = _scalar(cfg, "authtrapenable")
    if auth_trap is not None and auth_trap.strip() == "2":
        add("authtrap-disabled", "low",
            "Authentication-failure traps disabled",
            "authtrapenable 2 means failed community/user attempts are "
            "not reported to the NMS, hiding probing.",
            "authtrapenable 2",
            "Set authtrapenable 1 and alert on auth failures.")
    elif auth_trap is None and cfg["traps"]:
        add("authtrap-not-set", "info",
            "authtrapenable not set",
            "Auth-failure traps are off unless enabled; enabling them "
            "helps spot community guessing.",
            "no authtrapenable directive",
            "Consider authtrapenable 1.")
    if _scalar(cfg, "linkupdownnotifications") and _yes(
            _scalar(cfg, "linkupdownnotifications")):
        add("linkupdown-notifications", "info",
            "Link up/down notifications enabled",
            "Useful for monitoring; ensure the trap receiver is "
            "restricted to known agents.",
            "linkUpDownNotifications yes", "No action.")

    # --- command execution / module loading ------------------------------
    for e in cfg["execs"]:
        prog = e["program"] or "(no absolute program path)"
        ev = f"line {e['lineno']}: {e['kind']} {prog} [args redacted]"
        if prog.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            add("exec-writable-path", "high",
                f"{e['kind']} runs a program from a writable directory",
                "A script in /tmp or similar can be replaced by local "
                "users and then runs with the agent's privileges when "
                "polled.",
                ev, "Move the program to a root-owned directory.")
        elif re.search(r"/(sh|bash|dash|zsh|perl|python\d*|php|ruby)$",
                       prog):
            add("exec-shell-interpreter", "high",
                f"{e['kind']} runs a shell/interpreter",
                "Exposing an interpreter through SNMP is a large "
                "command-execution surface if arguments or the script "
                "can be influenced.",
                ev, "Use a fixed, root-owned helper program instead.")
        else:
            add("exec-directive", "medium",
                f"{e['kind']} executes an external program",
                "exec/extend/pass run local programs when polled; a "
                "bug or writable script becomes code execution as the "
                "agent user.",
                ev, "Keep only required entries, root-owned and not "
                    "writable by the agent account.")
    for d in cfg["dlmods"]:
        sev = "high"
        add("dlmod-loading", sev, "dlmod loads a shared library into snmpd",
            "A loaded module runs inside the agent with its privileges; "
            "a writable or untrusted library is full compromise.",
            f"line {d['lineno']}: dlmod {d['name']} {d['path']}",
            "Remove dlmod entries you do not need; keep libraries "
            "root-owned.")
    for s in cfg["smux_peers"]:
        add("smuxpeer-legacy", "medium",
            "SMUX peer configured (legacy protocol)",
            "SMUX is an old, weakly authenticated way for subagents to "
            "attach; modern setups use AgentX.",
            f"line {s['lineno']}: smuxpeer {s['oid']}"
            + (" [password redacted]" if s["has_password"] else ""),
            "Migrate the subagent to AgentX and remove smuxpeer.")
    for p in cfg["proxies"]:
        add("proxy-directive", "medium",
            "SNMP proxy forwarding configured",
            "A proxy can be abused to reach agents that are otherwise "
            "not exposed, and may carry a clear-text community.",
            f"line {p['lineno']}: proxy"
            + (f" -c {redact_secret(p['community'])}"
               if p["community"] else ""),
            "Remove the proxy or restrict it to the exact hosts/OIDs "
            "required.")
    for inc in cfg["includes"]:
        if inc["path"].startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            add("include-writable-path", "high",
                f"{inc['kind']} reads config from a writable directory",
                "Anyone who can write there controls agent access "
                "settings.",
                f"line {inc['lineno']}: {inc['kind']} {inc['path']}",
                "Include only root-owned config files.")
        else:
            add("include-directive", "low",
                f"{inc['kind']} pulls in more config",
                "Included files can add communities/users this audit "
                "cannot see.",
                f"line {inc['lineno']}: {inc['kind']} {inc['path']}",
                "Audit the included file(s) as well.")

    # --- AgentX ------------------------------------------------------------
    master = (_scalar(cfg, "master") or "").lower()
    if "agentx" in master:
        perms = _scalar(cfg, "agentxperms")
        socket = _scalar(cfg, "agentxsocket")
        if socket and socket.startswith(("/tmp/", "/var/tmp/")):
            add("agentx-socket-tmp", "medium",
                "AgentX socket in a world-writable directory",
                "Local users may race or replace the socket and pose "
                "as a subagent.",
                f"agentxsocket {socket}",
                "Use /var/agentx/master with tight permissions.")
        if not perms:
            add("agentx-perms-not-set", "low",
                "AgentX master without explicit socket permissions",
                "Default AgentX socket permissions may let local users "
                "connect as subagents and register MIB subtrees.",
                "master agentx (no agentxperms)",
                "Set agentxperms 0700 0700 <agent-user> <agent-group>.")
        else:
            modes = [t for t in perms.split()
                     if re.fullmatch(r"0?[0-7]{3}", t)]
            loose = [m for m in modes if int(m, 8) & 0o077]
            if loose:
                add("agentx-perms-loose", "high" if any(
                    int(m, 8) & 0o007 for m in loose) else "medium",
                    "AgentX socket permissions are loose",
                    "Group/world access to the AgentX socket lets local "
                    "users register as subagents and feed or read MIB "
                    "data.",
                    f"agentxperms {perms}",
                    "Use agentxperms 0700 0700 <agent-user> "
                    "<agent-group>.")

    # --- privilege drop, logging, misc scalars -----------------------------
    agent_user = _scalar(cfg, "agentuser")
    if agent_user and agent_user.split()[0].lower() in ("root", "0"):
        add("agentuser-root", "high", "Agent runs as root",
            "agentuser root keeps full privileges; any agent bug or "
            "exec helper becomes root code execution.",
            f"agentuser {agent_user}",
            "Run as a dedicated unprivileged user (e.g. snmp).")
    elif not agent_user and cfg["directives"]:
        add("no-agentuser", "low",
            "No agentuser privilege drop configured",
            "Without agentuser/agentgroup the agent may keep running "
            "as root after startup.",
            "no agentuser directive",
            "Add agentuser snmp and agentgroup snmp (or your distro's "
            "equivalent).")
    if _yes(_scalar(cfg, "dontlogtcpwrappersconnects")):
        add("dontlog-tcpwrappers", "low",
            "TCP-wrapper connection logging disabled",
            "dontLogTCPWrappersConnects yes hides who is connecting, "
            "weakening detection of community guessing. (This audit "
            "cannot see hosts.allow/hosts.deny.)",
            "dontLogTCPWrappersConnects yes",
            "Set it to no and restrict snmpd in hosts.allow.")
    if _yes(_scalar(cfg, "ignoreauthfailure")):
        add("ignore-auth-failure", "medium",
            "Authentication failures are ignored",
            "ignoreAuthFailure suppresses reporting of bad community/"
            "user attempts, hiding probing.",
            "ignoreAuthFailure yes",
            "Remove it so failures are logged/trapped.")
    if _yes(_scalar(cfg, "dodebugging")) or _yes(_scalar(cfg, "dumppacket")):
        add("debug-logging", "medium",
            "Debug/packet-dump logging enabled",
            "Debug output can log community strings and passphrases "
            "and fills disks; it belongs in a lab, not production.",
            "doDebugging/dumpPacket yes",
            "Disable debugging in production.")
    engine_id = _scalar(cfg, "engineid")
    if engine_id:
        add("hardcoded-engineid", "low",
            "Hard-coded engineID",
            "A fixed engineID copied to other devices weakens SNMPv3 "
            "replay protection and key localisation.",
            "engineID present (value not shown)",
            "Let each agent generate a unique engineID.")
    persistent = _scalar(cfg, "persistentdir")
    if persistent and persistent.startswith(("/tmp/", "/var/tmp/")):
        add("persistentdir-tmp", "medium",
            "Persistent directory in a writable location",
            "The persistent file holds SNMPv3 key material; a writable "
            "directory lets local users tamper with it.",
            f"persistentDir {persistent}",
            "Use /var/lib/snmp with 0700 permissions.")
    pidfile = _scalar(cfg, "pidfile")
    if pidfile and pidfile.startswith(("/tmp/", "/var/tmp/")):
        add("pidfile-tmp", "low", "PID file in a writable directory",
            "A predictable PID file in /tmp can be abused by local "
            "users (symlink tricks).",
            f"pidfile {pidfile}", "Use /run/snmpd.pid or similar.")
    def_version = (_scalar(cfg, "defversion") or "").strip().lower()
    if def_version in ("1", "2c", "2"):
        add("def-version-legacy", "medium",
            f"Client default SNMP version is {def_version}",
            "Tools defaulting to v1/v2c will send clear-text "
            "communities.",
            f"defVersion {def_version}", "Set defVersion 3.")
    def_level = (_scalar(cfg, "defsecuritylevel") or "").strip()
    if def_level and LEVELS.get(def_level.lower()) in (
            "noAuthNoPriv", "authNoPriv"):
        add("def-security-level-weak", "medium",
            f"Client default security level is {def_level}",
            "Defaulting below authPriv leaves traffic unauthenticated "
            "or unencrypted.",
            f"defSecurityLevel {def_level}",
            "Set defSecurityLevel authPriv.")
    def_auth = (_scalar(cfg, "defauthtype") or "").strip().upper()
    if def_auth in ("MD5", "SHA", "SHA-1", "SHA1"):
        add("def-auth-type-weak", "medium",
            f"Client default auth type is {def_auth}",
            "Weak default auth encourages weak users.",
            f"defAuthType {def_auth}", "Set defAuthType SHA-256.")
    def_priv = (_scalar(cfg, "defprivtype") or "").strip().upper()
    if def_priv in ("DES", "3DES"):
        add("def-priv-type-weak", "medium",
            f"Client default priv type is {def_priv}",
            "DES privacy is brute-forceable.",
            f"defPrivType {def_priv}", "Set defPrivType AES.")
    if _scalar(cfg, "monitor") or _yes(_scalar(cfg, "defaultmonitors")):
        add("disman-monitors", "info",
            "DISMAN event monitors configured",
            "Monitors poll the agent internally; confirm the internal "
            "user (iquerySecName) is an authPriv user.",
            "monitor/defaultMonitors present",
            "Review the internal user and thresholds.")

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]]
                             for f in findings))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = {
        "directives": len(cfg["directives"]),
        "agent_addresses": cfg["agent_addresses"] or
        ["(default: all interfaces, udp:161)"],
        "communities": len(communities),
        "community_write": sum(1 for c in communities if c["write"]),
        "v3_users": sorted({u["user"] for u in cfg["users"]}),
        "v3_levels": sorted({u["level"] or "unspecified"
                             for u in cfg["users"]}),
        "create_users": [cu["user"] for cu in cfg["create_users"]],
        "views": sorted({v["name"] for v in cfg["views"]}),
        "trap_destinations": [t["host"] for t in cfg["traps"]],
        "exec_directives": len(cfg["execs"]),
        "dlmod": len(cfg["dlmods"]),
        "agentx_master": "agentx" in master,
        "agent_user": agent_user or "(not set)",
        "finding_counts": counts,
    }
    return {"name": name, "score": score, "grade": grade_for(score),
            "findings": findings, "config": summary, "counts": counts}
