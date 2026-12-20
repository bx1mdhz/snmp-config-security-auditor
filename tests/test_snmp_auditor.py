import io
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import cli
import db as dbmod
from app import create_app
from checker import audit_text, grade_for, parse_config, redact, redact_secret
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown

BASE = ("agentaddress udp:127.0.0.1:161\n"
        "agentuser snmp\n"
        "view restrictedView included .1.3.6.1.2.1.1\n"
        "rouser ops_monitor priv -V restrictedView\n")
STRONG = "Tr7kQ9mZ2xLp8wNv4s"


def ids(result):
    return [f["id"] for f in result["findings"]]


def audit(snippet):
    return audit_text(snippet, "test")


def based(snippet):
    return audit_text(BASE + snippet, "test")


# --- parser ---------------------------------------------------------------
def test_parse_rocommunity_source_and_oid():
    cfg, err = parse_config(
        f"rocommunity {STRONG} 10.0.0.0/24 .1.3.6.1.2.1.1\n")
    c = cfg["communities"][0]
    assert err == [] and c["source"] == "10.0.0.0/24"
    assert c["oid"] == ".1.3.6.1.2.1.1" and c["write"] is False


def test_parse_rwcommunity6():
    cfg, _ = parse_config(f"rwcommunity6 {STRONG} 2001:db8::/32\n")
    c = cfg["communities"][0]
    assert c["write"] is True and c["ipv6"] is True


def test_parse_community_oid_without_source():
    cfg, _ = parse_config(f"rocommunity {STRONG} .1.3.6.1.2.1.1\n")
    assert cfg["communities"][0]["oid"] == ".1.3.6.1.2.1.1"
    assert cfg["communities"][0]["source"] is None


def test_parse_authcommunity_write():
    cfg, _ = parse_config(f"authcommunity read,write {STRONG} 10.0.0.0/24\n")
    assert cfg["communities"][0]["write"] is True


def test_parse_com2sec():
    cfg, _ = parse_config(f"com2sec secname 10.0.0.0/24 {STRONG}\n")
    c = cfg["communities"][0]
    assert c["sec_name"] == "secname" and c["community"] == STRONG


def test_parse_rouser_priv_view():
    cfg, _ = parse_config("rouser ops priv -V myView\n")
    u = cfg["users"][0]
    assert u["level"] == "authPriv" and u["view"] == "myView"


@pytest.mark.parametrize("word,level", [("noauth", "noAuthNoPriv"),
                                        ("auth", "authNoPriv"),
                                        ("priv", "authPriv")])
def test_parse_user_levels(word, level):
    cfg, _ = parse_config(f"rwuser ops {word}\n")
    assert cfg["users"][0]["level"] == level
    assert cfg["users"][0]["write"] is True


def test_parse_authuser():
    cfg, _ = parse_config("authuser read,log ops auth\n")
    u = cfg["users"][0]
    assert u["write"] is False and u["level"] == "authNoPriv"


def test_parse_createuser_full():
    cfg, _ = parse_config(
        "createUser ops SHA-256 authpassphrase1 AES256 privpassphrase2\n")
    cu = cfg["create_users"][0]
    assert cu["auth_proto"] == "SHA-256" and cu["priv_proto"] == "AES256"


def test_parse_createuser_engine_id_and_clone():
    cfg, _ = parse_config("createUser -e 0x1234 ops SHA-256 passphrase123\n"
                          "createUser ops2 cloneFrom ops\n")
    assert cfg["create_users"][0]["engine_id"] == "0x1234"
    assert cfg["create_users"][1]["clone_from"] == "ops"


def test_parse_view_access_group():
    cfg, _ = parse_config(
        "view v1 included .1.3.6.1.2.1.1\n"
        "group g1 usm ops\n"
        'access g1 "" usm authPriv exact v1 none none\n')
    assert cfg["views"][0]["name"] == "v1"
    assert cfg["groups"][0]["model"] == "usm"
    assert cfg["access"][0]["read"] == "v1"
    assert cfg["access"][0]["write"] == "none"


def test_parse_traps_and_exec():
    cfg, _ = parse_config("trap2sink 10.0.0.20 somecommunityvalue\n"
                          "extend disk /usr/local/bin/check_disk -w 10\n")
    assert cfg["traps"][0]["host"] == "10.0.0.20"
    assert cfg["execs"][0]["program"] == "/usr/local/bin/check_disk"


def test_parse_agentaddress_list():
    cfg, _ = parse_config("agentaddress udp:127.0.0.1:161, udp:10.0.0.5:161\n")
    assert cfg["agent_addresses"] == ["udp:127.0.0.1:161", "udp:10.0.0.5:161"]


def test_parse_comments_and_quotes():
    cfg, err = parse_config(
        '# a comment\nsysLocation "Room 101 # west" # trailing\n'
        "sysContact Network Operations\n")
    assert err == []
    assert cfg["scalars"]["syslocation"][0]["value"] == "Room 101 # west"


def test_parse_case_insensitive_directives():
    cfg, _ = parse_config("ROCOMMUNITY abcdefghijklmnop 10.0.0.0/24\n"
                          "SysLocation Data centre\n")
    assert len(cfg["communities"]) == 1
    assert "syslocation" in cfg["scalars"]


def test_parse_unknown_and_malformed():
    cfg, err = parse_config("frobnicate yes\nrocommunity\n")
    assert cfg["unknown"][0]["name"] == "frobnicate"
    assert err and "rocommunity" in err[0]


def test_parse_empty():
    cfg, err = parse_config("")
    assert cfg["directives"] == [] and err == []


def test_parse_proxy_community_captured_as_secret():
    cfg, _ = parse_config(f"proxy -v 2c -c {STRONG} 10.0.0.50 .1.3.6.1\n")
    assert cfg["proxies"][0]["community"] == STRONG
    assert STRONG in cfg["secrets"]


@pytest.mark.parametrize("score,grade", [(100, "A"), (90, "A"), (89, "B"),
                                         (75, "B"), (74, "C"), (60, "C"),
                                         (59, "D"), (40, "D"), (39, "F"),
                                         (0, "F")])
def test_grades(score, grade):
    assert grade_for(score) == grade


def test_redact_secret_form():
    out = redact_secret("supersecretvalue")
    assert "supersecretvalue" not in out and "len 16" in out


def test_redact_community_line():
    assert STRONG not in redact(f"rocommunity {STRONG} 10.0.0.0/24")


def test_redact_createuser_line():
    out = redact("createUser ops SHA-256 myauthpassphrase AES256 x")
    assert "myauthpassphrase" not in out


def test_redact_email_and_password():
    out = redact("contact admin@example.invalid password=hunter2value")
    assert "admin@example.invalid" not in out
    assert "hunter2value" not in out


def test_base_config_is_clean():
    result = based("")
    assert result["score"] == 100
    assert all(f["severity"] == "info" for f in result["findings"])


def test_empty_config_flagged():
    result = audit("")
    assert "empty-config" in ids(result) and result["score"] < 100


def test_unknown_directive_flagged():
    assert "unknown-directive" in ids(based("frobnicate yes\n"))


def test_malformed_line_flagged():
    assert "parse-error" in ids(based("view onlyname\n"))


# --- communities ------------------------------------------------------------
@pytest.mark.parametrize("line", ["rocommunity public\n",
                                  "rwcommunity private\n",
                                  "rocommunity PUBLIC 10.0.0.0/24\n"])
def test_default_community_critical(line):
    result = based(line)
    finding = next(f for f in result["findings"]
                   if f["id"] == "default-community")
    assert finding["severity"] == "critical"


@pytest.mark.parametrize("value", ["cisco", "manager", "snmp", "monitor"])
def test_well_known_community(value):
    assert "well-known-community" in ids(
        based(f"rocommunity {value} 10.0.0.0/24 .1.3.6.1.2.1.1\n"))


def test_any_community_means_v1v2c_finding():
    assert "v1v2c-community-present" in ids(
        based(f"rocommunity {STRONG} 10.0.0.0/24 .1.3.6.1.2.1.1\n"))


def test_rw_community_flagged():
    assert "rw-community" in ids(
        based(f"rwcommunity {STRONG} 10.0.0.0/24 .1.3.6.1.2.1.1\n"))


@pytest.mark.parametrize("suffix", ["", " default", " 0.0.0.0/0", " ::/0"])
def test_community_no_source_restriction(suffix):
    assert "community-no-source-restriction" in ids(
        based(f"rocommunity {STRONG}{suffix}\n"))


def test_community_broad_source():
    assert "community-source-too-broad" in ids(
        based(f"rocommunity {STRONG} 10.0.0.0/8 .1.3.6.1.2.1.1\n"))


def test_community_wildcard_hostname_source():
    assert "community-source-wildcard" in ids(
        based(f"rocommunity {STRONG} *.example.invalid .1.3.6.1.2.1.1\n"))


def test_community_hostname_source_low():
    assert "community-source-hostname" in ids(
        based(f"rocommunity {STRONG} nms.example.invalid .1.3.6.1.2.1.1\n"))


def test_community_short():
    assert "community-too-short" in ids(
        based("rocommunity Ab3xY9 10.0.0.0/24 .1.3.6.1.2.1.1\n"))


def test_community_digits_only_pattern():
    assert "community-weak-pattern" in ids(
        based("rocommunity 12345678901234 10.0.0.0/24 .1.3.6.1.2.1.1\n"))


def test_community_no_oid_restriction():
    assert "community-no-oid-restriction" in ids(
        based(f"rocommunity {STRONG} 10.0.0.0/24\n"))


@pytest.mark.parametrize("oid", [".1", ".1.3.6.1", "iso"])
def test_community_whole_tree_oid(oid):
    assert "community-whole-tree-oid" in ids(
        based(f"rocommunity {STRONG} 10.0.0.0/24 {oid}\n"))


def test_community_mib2_oid_low():
    assert "community-broad-oid" in ids(
        based(f"rocommunity {STRONG} 10.0.0.0/24 .1.3.6.1.2.1\n"))


def test_community_private_oid_low():
    assert "community-private-oid" in ids(
        based(f"rocommunity {STRONG} 10.0.0.0/24 .1.3.6.1.4.1.9999\n"))


def test_community_restricted_is_only_v1v2c_finding():
    result = based(f"rocommunity {STRONG} 10.0.0.0/24 .1.3.6.1.2.1.1\n")
    serious = [f["id"] for f in result["findings"]
               if f["severity"] in ("critical", "high", "medium")]
    assert serious == ["v1v2c-community-present"]


def test_community_duplicated():
    line = f"rocommunity {STRONG} 10.0.0.0/24 .1.3.6.1.2.1.1\n"
    assert "community-duplicated" in ids(based(line + line))


def test_community_ro_and_rw_same_string():
    result = based(f"rocommunity {STRONG} 10.0.0.0/24 .1.3.6.1.2.1.1\n"
                   f"rwcommunity {STRONG} 10.0.0.0/24 .1.3.6.1.2.1.1\n")
    assert "community-ro-and-rw" in ids(result)


def test_com2sec_default_source_and_community():
    result = based("com2sec legacy default public\n")
    assert "default-community" in ids(result)
    assert "community-no-source-restriction" in ids(result)


def test_trapcommunity_weak_and_short():
    assert "trap-community-weak" in ids(based("trapcommunity public\n"))
    assert "trap-community-short" in ids(based("trapcommunity Ab3xY9\n"))
    assert "trap-community-weak" not in ids(
        based(f"trapcommunity {STRONG}\n"))


def test_defcommunity_flagged():
    assert "def-community" in ids(based(f"defCommunity {STRONG}\n"))


# --- SNMPv3 users -------------------------------------------------------------
def test_v3_noauth_read_high_write_critical():
    read = based("rouser other_ops noauth\n")
    write = based("rwuser other_ops noauth\n")
    assert next(f for f in read["findings"]
                if f["id"] == "v3-noauth")["severity"] == "high"
    assert next(f for f in write["findings"]
                if f["id"] == "v3-noauth")["severity"] == "critical"


def test_v3_auth_no_priv():
    assert "v3-auth-no-priv" in ids(based("rouser other_ops auth\n"))


def test_v3_priv_ok():
    result = based("rouser other_ops priv\n")
    assert "v3-noauth" not in ids(result)
    assert "v3-auth-no-priv" not in ids(result)


def test_v3_level_not_explicit():
    assert "v3-level-not-explicit" in ids(based("rouser other_ops\n"))


def test_v3_write_user_priv_medium():
    assert "v3-write-user" in ids(based("rwuser other_ops priv\n"))


@pytest.mark.parametrize("user", ["admin", "snmp", "monitor", "root"])
def test_v3_predictable_username(user):
    assert "default-v3-username" in ids(based(f"rouser {user} priv\n"))


def test_v3_user_whole_tree_oid():
    assert "v3-user-whole-tree" in ids(based("rouser other_ops priv .1\n"))


def test_authuser_write_noauth():
    result = based("authuser read,write other_ops noauth\n")
    assert "v3-noauth" in ids(result)


def test_createuser_password_in_config_flagged_and_redacted():
    result = based("createUser other_ops SHA-256 Str0ngAuthPassphrase99 "
                   "AES256 Str0ngPrivPassphrase88\n")
    assert "createuser-password-in-config" in ids(result)
    blob = json.dumps(result)
    assert "Str0ngAuthPassphrase99" not in blob
    assert "Str0ngPrivPassphrase88" not in blob


def test_createuser_no_auth_critical():
    result = based("createUser other_ops\n")
    assert "createuser-no-auth" in ids(result)


@pytest.mark.parametrize("proto,fid", [("MD5", "weak-auth-protocol-md5"),
                                       ("SHA", "weak-auth-protocol-sha1"),
                                       ("SHA-224", "auth-protocol-sha224")])
def test_createuser_weak_auth_protocols(proto, fid):
    result = based(f"createUser other_ops {proto} Str0ngAuthPassphrase99 "
                   "AES256 Str0ngPrivPassphrase88\n")
    assert fid in ids(result)


def test_createuser_sha256_aes256_no_weak_protocol():
    result = based("createUser other_ops SHA-256 Str0ngAuthPassphrase99 "
                   "AES256 Str0ngPrivPassphrase88\n")
    assert not [i for i in ids(result) if "weak" in i or "protocol" in i]


@pytest.mark.parametrize("proto", ["DES", "3DES"])
def test_createuser_weak_priv_protocol(proto):
    result = based(f"createUser other_ops SHA-256 Str0ngAuthPassphrase99 "
                   f"{proto} Str0ngPrivPassphrase88\n")
    assert "weak-priv-protocol-des" in ids(result)


def test_createuser_aes128_info_only():
    result = based("createUser other_ops SHA-256 Str0ngAuthPassphrase99 "
                   "AES Str0ngPrivPassphrase88\n")
    finding = next(f for f in result["findings"]
                   if f["id"] == "priv-protocol-aes128")
    assert finding["severity"] == "info"


def test_createuser_no_priv():
    result = based("createUser other_ops SHA-256 Str0ngAuthPassphrase99\n")
    assert "createuser-no-priv" in ids(result)


def test_createuser_weak_passwords():
    result = based("createUser other_ops SHA-256 short1 AES256 short2\n")
    assert "createuser-weak-auth-password" in ids(result)
    assert "createuser-weak-priv-password" in ids(result)


def test_createuser_password_equals_username():
    result = based("createUser longusername1 SHA-256 longusername1 "
                   "AES256 Str0ngPrivPassphrase88\n")
    assert "createuser-weak-auth-password" in ids(result)


def test_createuser_same_passwords():
    result = based("createUser other_ops SHA-256 SamePassphrase12345 "
                   "AES256 SamePassphrase12345\n")
    assert "createuser-same-passwords" in ids(result)


def test_createuser_clone_low():
    assert "createuser-clone" in ids(
        based("createUser other_ops cloneFrom ops_monitor\n"))


def test_createuser_engine_id_low():
    result = based("createUser -e 0x1234 other_ops SHA-256 "
                   "Str0ngAuthPassphrase99 AES256 Str0ngPrivPassphrase88\n")
    assert "createuser-engine-id" in ids(result)


def test_usmuser_keys_flagged():
    line = ("usmUser 0x1234 0x1234 \"ops_monitor\" 0x1234 0x5678 "
            "0x9abc 0xdef0 \"\" \n")
    assert "usmuser-keys-in-config" in ids(based(line))


def test_v3_user_defined_elsewhere_info():
    assert "v3-user-defined-elsewhere" in ids(based(""))


def test_no_access_configured():
    result = audit("agentaddress udp:127.0.0.1:161\nagentuser snmp\n")
    assert "no-access-configured" in ids(result)


# --- agentaddress -------------------------------------------------------------
@pytest.mark.parametrize("spec", ["udp:161", "udp:0.0.0.0:161",
                                  "udp6:[::]:161", "161"])
def test_agentaddress_all_interfaces(spec):
    result = audit(f"agentaddress {spec}\nagentuser snmp\n"
                   "rouser ops_monitor priv\n")
    assert "agentaddress-all-interfaces" in ids(result)


def test_agentaddress_missing_defaults_all_interfaces():
    result = audit("agentuser snmp\nrouser ops_monitor priv\n")
    assert "agentaddress-default-all-interfaces" in ids(result)


def test_agentaddress_public():
    result = audit("agentaddress udp:203.0.113.5:161\nagentuser snmp\n"
                   "rouser ops_monitor priv\n")
    assert "agentaddress-public" in ids(result)


def test_agentaddress_private_info_and_loopback_clean():
    private = audit("agentaddress udp:10.20.0.15:161\nagentuser snmp\n"
                    "rouser ops_monitor priv\n")
    assert "agentaddress-private" in ids(private)
    assert "agentaddress-private" not in ids(based(""))


def test_agentaddress_hostname_tcp_and_port():
    result = audit("agentaddress tcp:nms.example.invalid:1161\n"
                   "agentuser snmp\nrouser ops_monitor priv\n")
    assert "agentaddress-hostname" in ids(result)
    assert "agentaddress-tcp" in ids(result)
    assert "agentaddress-nonstandard-port" in ids(result)


def test_agentaddress_unix_socket_info():
    result = audit("agentaddress unix:/var/run/snmpd.sock\n"
                   "agentuser snmp\nrouser ops_monitor priv\n")
    assert "agentaddress-unix-socket" in ids(result)


# --- views / VACM ---------------------------------------------------------------
@pytest.mark.parametrize("oid,fid", [(".1", "view-whole-tree"),
                                     (".1.3.6.1", "view-whole-tree"),
                                     (".1.3.6.1.2.1", "view-mib2"),
                                     (".1.3.6.1.2.1.25", "view-host-resources"),
                                     (".1.3.6.1.4.1.9999",
                                      "view-private-subtree")])
def test_view_breadth(oid, fid):
    assert fid in ids(based(f"view extra included {oid}\n"))


def test_view_excluded_and_restricted_ok():
    result = based("view extra excluded .1\n"
                   "view extra included .1.3.6.1.2.1.1.5\n")
    assert "view-whole-tree" not in ids(result)


def test_vacm_write_view():
    result = based('access g "" usm authPriv exact restrictedView '
                   'restrictedView none\n')
    assert "vacm-write-view" in ids(result)


@pytest.mark.parametrize("model,level,fid", [
    ("usm", "noAuthNoPriv", "vacm-noauth-access"),
    ("usm", "authNoPriv", "vacm-authnopriv-access"),
    ("any", "authPriv", "vacm-any-model"),
    ("v2c", "noAuthNoPriv", "vacm-legacy-model"),
])
def test_vacm_access_problems(model, level, fid):
    result = based(f'access g "" {model} {level} exact restrictedView '
                   'none none\n')
    assert fid in ids(result)


def test_vacm_good_access_clean():
    result = based('access g "" usm authPriv exact restrictedView '
                   'none none\n')
    assert not [i for i in ids(result) if i.startswith("vacm-")]


@pytest.mark.parametrize("model", ["v1", "v2c"])
def test_group_legacy_model(model):
    assert "group-legacy-model" in ids(based(f"group g {model} secname\n"))


# --- sys info / traps -----------------------------------------------------------
def test_syscontact_email_disclosure_redacted():
    result = based("sysContact admin@example.invalid\n")
    assert "syscontact-disclosure" in ids(result)
    assert "admin@example.invalid" not in json.dumps(result)


def test_syslocation_detailed_disclosure():
    result = based("sysLocation Room 101 Building A\n")
    assert "syslocation-disclosure" in ids(result)


def test_sysinfo_generic_info_only():
    result = based("sysLocation Data centre\nsysContact Network Operations\n"
                   "sysName agent-01\n")
    assert "syslocation-present" in ids(result)
    assert "syscontact-disclosure" not in ids(result)
    assert result["score"] == 100


def test_sysobjectid_info():
    assert "sysobjectid-set" in ids(based("sysObjectID .1.3.6.1.4.1.9999\n"))


def test_trap_sink_public():
    result = based(f"trap2sink 203.0.113.10 {STRONG}\n")
    assert "trap-sink-public" in ids(result)


def test_trap_sink_private_and_hostname():
    assert "trap-sink-private" in ids(
        based(f"trap2sink 10.0.0.20 {STRONG}\n"))
    assert "trap-sink-hostname" in ids(
        based(f"trap2sink nms.example.invalid {STRONG}\n"))


def test_trap_sink_weak_community_and_v2c():
    assert "trap-sink-weak-community" in ids(
        based("trap2sink 10.0.0.20 public\n"))
    assert "trap-sink-v2c" in ids(based(f"trap2sink 10.0.0.20 {STRONG}\n"))


def test_trap_sink_no_community_without_iquery():
    assert "trap-sink-no-community" in ids(based("informsink 10.0.0.20\n"))


def test_trap_sink_with_iquery_ok():
    result = based("iquerySecName ops_monitor\ninformsink 10.0.0.20\n")
    assert "trap-sink-no-community" not in ids(result)


def test_authtrap_disabled_and_unset():
    assert "authtrap-disabled" in ids(based("authtrapenable 2\n"))
    assert "authtrap-not-set" in ids(
        based("iquerySecName ops_monitor\ninformsink 10.0.0.20\n"))
    assert "authtrap-not-set" not in ids(
        based("authtrapenable 1\niquerySecName ops_monitor\n"
              "informsink 10.0.0.20\n"))


def test_linkupdown_info():
    assert "linkupdown-notifications" in ids(
        based("linkUpDownNotifications yes\n"))


# --- exec / modules / agentx / misc ---------------------------------------------
@pytest.mark.parametrize("line", [
    "extend disk /usr/local/bin/check_disk\n",
    "exec check /usr/local/bin/check_thing\n",
    "pass .1.3.6.1.4.1.9999 /usr/local/bin/pass_thing\n",
    "pass_persist .1.3.6.1.4.1.9999 /usr/local/bin/pass_thing\n",
])
def test_exec_directives_medium(line):
    assert "exec-directive" in ids(based(line))


def test_exec_shell_and_tmp_high():
    assert "exec-shell-interpreter" in ids(
        based("extend x /bin/sh /usr/local/bin/x.sh\n"))
    assert "exec-writable-path" in ids(
        based("extend x /tmp/check.sh\n"))


def test_dlmod_smux_proxy_include():
    result = based("dlmod mod1 /usr/lib/snmp/mod1.so\n"
                   "smuxpeer .1.3.6.1.4.1.9999 smuxsecretvalue\n"
                   f"proxy -v 2c -c {STRONG} 10.0.0.50 .1.3.6.1\n"
                   "includeFile /etc/snmp/extra.conf\n")
    for fid in ("dlmod-loading", "smuxpeer-legacy", "proxy-directive",
                "include-directive"):
        assert fid in ids(result)
    assert "smuxsecretvalue" not in json.dumps(result)
    assert STRONG not in json.dumps(result)


def test_include_writable_path_high():
    assert "include-writable-path" in ids(
        based("includeDir /tmp/snmp.d\n"))


def test_agentx_no_perms_and_loose_perms():
    assert "agentx-perms-not-set" in ids(based("master agentx\n"))
    assert "agentx-perms-loose" in ids(
        based("master agentx\nagentxperms 0777 0777\n"))
    assert "agentx-perms-loose" in ids(
        based("master agentx\nagentxperms 0770 0770 snmp snmp\n"))


def test_agentx_good_perms_and_tmp_socket():
    good = based("master agentx\nagentxsocket /var/agentx/master\n"
                 "agentxperms 0700 0700 snmp snmp\n")
    assert not [i for i in ids(good) if i.startswith("agentx-")]
    assert "agentx-socket-tmp" in ids(
        based("master agentx\nagentxsocket /tmp/agentx/master\n"
              "agentxperms 0700 0700 snmp snmp\n"))


def test_agentuser_root_and_missing():
    assert "agentuser-root" in ids(audit(
        "agentaddress udp:127.0.0.1:161\nagentuser root\n"
        "rouser ops_monitor priv\n"))
    assert "no-agentuser" in ids(audit(
        "agentaddress udp:127.0.0.1:161\nrouser ops_monitor priv\n"))


@pytest.mark.parametrize("line,fid", [
    ("dontLogTCPWrappersConnects yes\n", "dontlog-tcpwrappers"),
    ("ignoreAuthFailure yes\n", "ignore-auth-failure"),
    ("doDebugging yes\n", "debug-logging"),
    ("dumpPacket yes\n", "debug-logging"),
    ("engineID 0x0102030405\n", "hardcoded-engineid"),
    ("persistentDir /tmp/snmp-persist\n", "persistentdir-tmp"),
    ("pidfile /tmp/snmpd.pid\n", "pidfile-tmp"),
    ("defVersion 2c\n", "def-version-legacy"),
    ("defVersion 1\n", "def-version-legacy"),
    ("defSecurityLevel noAuthNoPriv\n", "def-security-level-weak"),
    ("defSecurityLevel authNoPriv\n", "def-security-level-weak"),
    ("defAuthType MD5\n", "def-auth-type-weak"),
    ("defPrivType DES\n", "def-priv-type-weak"),
    ("defaultMonitors yes\n", "disman-monitors"),
])
def test_misc_scalar_checks(line, fid):
    assert fid in ids(based(line))


def test_misc_scalar_good_values_clean():
    result = based("dontLogTCPWrappersConnects no\ndefVersion 3\n"
                   "defSecurityLevel authPriv\ndefAuthType SHA-256\n"
                   "defPrivType AES\npersistentDir /var/lib/snmp\n")
    for fid in ("dontlog-tcpwrappers", "def-version-legacy",
                "def-security-level-weak", "def-auth-type-weak",
                "def-priv-type-weak", "persistentdir-tmp"):
        assert fid not in ids(result)


# --- redaction -------------------------------------------------------------------
def test_custom_community_never_in_output():
    result = based(f"rwcommunity {STRONG} 10.0.0.0/24 .1\n"
                   f"trap2sink 10.0.0.20 {STRONG}\n")
    assert STRONG not in json.dumps(result)
    assert STRONG not in to_markdown(result)


def test_exec_args_secret_never_in_output():
    result = based("extend x /usr/local/bin/check --token=supersecretvalue\n")
    assert "supersecretvalue" not in json.dumps(result)
    assert "supersecretvalue" not in to_markdown(result)


def test_findings_sorted_by_severity():
    result = run_demo("bad")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranks = [order[f["severity"]] for f in result["findings"]]
    assert ranks == sorted(ranks)


def test_every_finding_has_fix_and_evidence():
    for key in DEMO_CONFIGS:
        for f in run_demo(key)["findings"]:
            assert f["fix"] and f["why"] and f["evidence"] and f["title"]


# --- demos / report / db / cli / app ----------------------------------------------
def test_demo_scores_and_order():
    good, mixed, bad = (run_demo(k) for k in ("good", "mixed", "bad"))
    assert good["score"] >= 90 and good["grade"] == "A"
    assert 40 <= mixed["score"] < good["score"]
    assert bad["score"] < mixed["score"] and bad["grade"] == "F"


def test_demo_good_has_no_serious_findings():
    assert all(f["severity"] == "info" for f in run_demo("good")["findings"])


def test_demo_bad_covers_key_checks():
    bad_ids = set(ids(run_demo("bad")))
    for fid in ("default-community", "rw-community", "v3-noauth",
                "weak-auth-protocol-md5", "weak-priv-protocol-des",
                "createuser-password-in-config",
                "agentaddress-all-interfaces", "view-whole-tree",
                "vacm-write-view", "dlmod-loading", "agentuser-root"):
        assert fid in bad_ids


def test_demo_bad_secrets_redacted_in_report():
    md = to_markdown(run_demo("bad"))
    assert "admin123" not in md and "smuxsecretvalue" not in md
    assert "BY: KADIM Mohamed" in md


def test_run_demo_unknown():
    assert run_demo("nope") is None


def test_markdown_report_shape():
    md = to_markdown(run_demo("mixed"))
    assert "# SNMP Config Security Audit" in md
    assert "**Score:**" in md and "## Findings" in md
    assert "no SNMP agent was contacted" in md


def test_db_round_trip(tmp_path):
    path = str(tmp_path / "audits.db")
    with dbmod.init_db(path) as conn:
        aid = dbmod.save_audit(conn, run_demo("mixed"))
        rows = dbmod.list_audits(conn)
        got = dbmod.get_audit(conn, aid)
    assert rows[0]["id"] == aid
    assert got["score"] == run_demo("mixed")["score"]
    assert got["findings"] and got["counts"]
    assert dbmod.get_audit(dbmod.init_db(path), 9999) is None


def test_cli_list_demos(capsys):
    assert cli.main(["--list-demos"]) == 0
    out = capsys.readouterr().out
    assert "good" in out and "mixed" in out and "bad" in out


def test_cli_demo_no_save(capsys):
    assert cli.main(["--demo", "good", "--no-save"]) == 0
    assert "grade A" in capsys.readouterr().out


def test_cli_file_and_out(tmp_path, capsys):
    conf = tmp_path / "snmpd.conf"
    conf.write_text(BASE + "rocommunity public\n", encoding="utf-8")
    out = tmp_path / "report.md"
    assert cli.main(["--file", str(conf), "--no-save",
                     "--out", str(out)]) == 0
    assert "Report written" in capsys.readouterr().out
    assert "default-community" in out.read_text(encoding="utf-8")


def test_cli_no_args_returns_2(capsys):
    assert cli.main([]) == 2


@pytest.fixture()
def client(tmp_path):
    app = create_app(str(tmp_path / "web.db"))
    app.config["TESTING"] = True
    return app.test_client()


def test_web_index(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"SNMP Config Security Auditor" in resp.data
    assert b"signature.svg" in resp.data
    assert b"KADIM Mohamed" in resp.data


def test_web_demo_flow_and_markdown(client):
    resp = client.post("/audit", data={"demo": "bad"})
    assert resp.status_code == 302
    page = client.get(resp.headers["Location"])
    assert page.status_code == 200
    assert b"Grade F" in page.data
    assert b"admin123" not in page.data
    md = client.get(resp.headers["Location"] + ".md")
    assert md.status_code == 200
    assert b"SNMP Config Security Audit" in md.data
    assert b"admin123" not in md.data


def test_web_paste_audit(client):
    resp = client.post("/audit", data={
        "name": "My agent", "input": BASE + "rwcommunity private\n"})
    assert resp.status_code == 302
    page = client.get(resp.headers["Location"])
    assert b"My agent" in page.data
    assert b"rwcommunity p***" in page.data  # community shown redacted


def test_web_upload_audit(client):
    data = {"name": "Uploaded",
            "file": (io.BytesIO((BASE + "rocommunity public\n").encode()),
                     "snmpd.conf")}
    resp = client.post("/audit", data=data,
                       content_type="multipart/form-data")
    assert resp.status_code == 302
    assert b"Uploaded" in client.get(resp.headers["Location"]).data


def test_web_unknown_demo_and_missing_audit_404(client):
    assert client.post("/audit", data={"demo": "nope"}).status_code == 404
    assert client.get("/audit/9999").status_code == 404
    assert client.get("/audit/9999.md").status_code == 404
