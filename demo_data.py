"""Demo snmpd.conf configs: good / mixed / bad. Fictional only.

The "bad" demo deliberately uses well-known default/weak values so the
auditor can flag them; they are not real credentials. Findings redact
them like any other secret.
"""
from checker import audit_text

GOOD = """
# Fictional hardened agent: SNMPv3 authPriv only, management network only.
# The v3 user itself was created in the persistent file
# (/var/lib/snmp/snmpd.conf, chmod 600) with net-snmp-create-v3-user
# using SHA-256 auth and AES256 privacy, so no passphrase is in this file.
agentaddress udp:10.20.0.15:161
agentuser snmp
agentgroup snmp
sysLocation Data centre
sysContact Network Operations
sysName snmp-agent-01
dontLogTCPWrappersConnects no
view restrictedView included .1.3.6.1.2.1.1
view restrictedView included .1.3.6.1.2.1.2
view restrictedView excluded .1.3.6.1.2.1.25
group monitorGroup usm monitor_ops
access monitorGroup "" usm authPriv exact restrictedView none none
rouser monitor_ops priv -V restrictedView
iquerySecName monitor_ops
authtrapenable 1
informsink 10.20.0.20
master agentx
agentxsocket /var/agentx/master
agentxperms 0700 0700 snmp snmp
persistentDir /var/lib/snmp
"""

MIXED = """
# Fictional partly-hardened agent.
agentaddress udp:192.168.1.20:161
sysLocation Branch site
sysContact netops@example.invalid
rocommunity Tr7kQ9mZ2xLp8wNv 192.168.1.0/24 .1.3.6.1
rouser ops_reader auth
rwuser netops_admin priv
view allView included .1.3.6.1.2.1
trap2sink 192.168.1.30 Tr7kQ9mZ2xLp8wNv
"""

BAD = """
# Fictional badly exposed agent (defaults and weak values on purpose).
agentaddress udp:161
agentuser root
sysLocation Room 101, Building A, 12 Example Street
sysContact admin@example.invalid +212600000000
rocommunity public
rwcommunity private
rocommunity cisco
com2sec legacyUser default public
group legacyGroup v2c legacyUser
view all included .1
access legacyGroup "" any noAuthNoPriv exact all all all
createUser admin MD5 admin123 DES admin123
rouser admin noauth
rwuser root noauth
trapcommunity public
trap2sink 203.0.113.10 public
authtrapenable 2
exec checkthing /bin/sh /tmp/check.sh
pass_persist .1.3.6.1.4.1.9999 /tmp/pass_script.py
dlmod example_module /tmp/example_module.so
smuxpeer .1.3.6.1.4.1.9999 smuxsecretvalue
proxy -v 2c -c public 192.168.1.50 .1.3.6.1.2.1
includeFile /tmp/extra-snmp.conf
master agentx
agentxsocket /tmp/agentx/master
agentxperms 0777 0777
dontLogTCPWrappersConnects yes
ignoreAuthFailure yes
doDebugging yes
engineID 0x0102030405
persistentDir /tmp/snmp-persist
defCommunity public
defVersion 2c
defSecurityLevel noAuthNoPriv
defAuthType MD5
defPrivType DES
"""

DEMO_CONFIGS = {"good": GOOD, "mixed": MIXED, "bad": BAD}
DEMO_NAMES = {"good": "Demo: good SNMP config",
              "mixed": "Demo: mixed SNMP config",
              "bad": "Demo: bad SNMP config"}


def run_demo(key):
    text = DEMO_CONFIGS.get(key)
    if text is None:
        return None
    result = audit_text(text, DEMO_NAMES[key])
    result["demo_key"] = key
    return result
