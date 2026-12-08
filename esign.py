#!/usr/bin/env python3
"""AppleJr E-Sign installer for a-Shell.

RootShell 1.0.18 turned off WebAssembly, which the RootShell installer runs
on. a-Shell (App Store) has no sockets for WebAssembly either, but its
Python has them. So the same installer module runs here in a-Shell's own
browser (internalbrowser), in a Web Worker, and every call it makes to the
network or to its folder comes to this program over one local HTTP
connection, which answers it with Python's sockets and files:

    a-Shell browser  ─ page: shows the installer's own setup page in a frame
        └ Worker     ─ runs esign-full-*.wasm; WASI and rootshell_socket
                       calls → synchronous requests to this program
    Python (this)    ─ files under ~/Documents/.applejr-esign, sockets

The module is the RootShell one, byte for byte (checked by its SHA-256), so
pairing, Apple sign-in, signing and installing are the same code that runs
in RootShell. Only standard Python is used: nothing is installed with pip.

Usage: esign            the installer
       esign log        the last run's log
       esign --version  its version
"""

import errno as _errno
import hashlib
import http.server
import ipaddress
import json
import os
import plistlib
import re
import runpy
import secrets
import select
import shutil
import socket
import ssl
import stat as _stat
import struct
import subprocess
import sys
import threading
import time
import urllib.request

VERSION = "0.5.13 (45) · a-Shell 13"
# The installer module, as published for RootShell (set by build-ashell.sh).
MODULE_URL = "https://applejr.net/sideload/rootshell/esign-full-45-fdc7813f35ec.wasm"
MODULE_SHA256 = "fdc7813f35ecdd26aa81a3524dfb60c7fbff720e9705e79e1f7b5de405b38729"
MODULE_BYTES = 12183379

# How long one request from the Worker waits at most before it asks again.
SLICE = 15.0
# The mDNS group and port, and the address LocalDevVPN answers on.
MDNS = ("224.0.0.251", 5353)
LOCALDEVVPN = "10.7.0.1"


def documents():
    """a-Shell's Documents folder (its home is the container above it)."""
    override = os.environ.get("ESIGN_HOME")
    if override:
        return os.path.realpath(override)
    home = os.path.expanduser("~")
    docs = os.path.join(home, "Documents")
    return os.path.realpath(docs if os.path.isdir(docs) else home)


ROOT = documents()
STATE = os.path.join(ROOT, ".applejr-esign")


def say(text=""):
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


# ───────────────────────────── Wi-Fi ─────────────────────────────


def run_command(args):
    """Runs one of a-Shell's commands and gives its output ("" if none)."""
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=20)
        return (done.stdout or "") + (done.stderr or "")
    except Exception:
        pass
    try:
        with os.popen(" ".join(args)) as pipe:
            return pipe.read()
    except Exception:
        return ""


def unglued(text):
    """ifconfig's text with the line breaks some iPhones leave out put back
    (RootShell's and a-Shell's ifconfig run a `hwassist=` line into the next
    one: "…TSO_V6>en0: flags=…" or "…>\tinet …")."""
    text = text.replace("\r", "")
    text = re.sub(r"(?<=[^\n])\t", "\n\t", text)
    text = re.sub(r"(\bmtu \d+)([A-Za-z][A-Za-z0-9_]*: flags=)", r"\1\n\2", text)
    return re.sub(r"(?<=[^\sA-Za-z0-9_])([A-Za-z][A-Za-z0-9_]*: flags=)", r"\n\1", text)


def interfaces(text):
    """ifconfig's text → {name: {"v4": [(ip, broadcast)], "v6": [ip]}}."""
    found = {}
    current = None
    for raw in unglued(text).splitlines():
        head = re.match(r"^([A-Za-z][A-Za-z0-9_]*): flags=", raw)
        if head:
            current = found.setdefault(head.group(1), {"v4": [], "v6": []})
        if current is None:
            continue
        v4 = re.search(r"\binet (\d+\.\d+\.\d+\.\d+)(?:.*?broadcast (\d+\.\d+\.\d+\.\d+))?", raw)
        if v4:
            current["v4"].append((v4.group(1), v4.group(2)))
        v6 = re.search(r"\binet6 ([0-9a-fA-F:]+)(%\w+)?", raw)
        if v6:
            current["v6"].append(v6.group(1) + (v6.group(2) or ""))
    return found


def system_interfaces():
    """The same as ifconfig prints, read from the system (getifaddrs), for
    when a-Shell's ifconfig gives nothing usable. "" if it can't."""
    try:
        import ctypes

        class Sockaddr(ctypes.Structure):
            _fields_ = [("sa_len", ctypes.c_uint8), ("sa_family", ctypes.c_uint8)]

        class Ifaddrs(ctypes.Structure):
            pass

        Ifaddrs._fields_ = [("ifa_next", ctypes.POINTER(Ifaddrs)), ("ifa_name", ctypes.c_char_p),
                            ("ifa_flags", ctypes.c_uint), ("ifa_addr", ctypes.POINTER(Sockaddr)),
                            ("ifa_netmask", ctypes.POINTER(Sockaddr)), ("ifa_dstaddr", ctypes.POINTER(Sockaddr)),
                            ("ifa_data", ctypes.c_void_p)]
        libc = ctypes.CDLL(None)
        head = ctypes.POINTER(Ifaddrs)()
        if libc.getifaddrs(ctypes.byref(head)) != 0:
            return ""

        def address(pointer):
            if not pointer:
                return None, None
            raw = ctypes.string_at(pointer, max(16, pointer.contents.sa_len))
            if raw[1] == socket.AF_INET:
                return socket.AF_INET, socket.inet_ntoa(raw[4:8])
            if raw[1] == socket.AF_INET6 and len(raw) >= 28:
                return socket.AF_INET6, (socket.inet_ntop(socket.AF_INET6, raw[8:24]), struct.unpack("<I", raw[24:28])[0])
            return None, None

        blocks = {}
        node = head
        try:
            while node:
                item = node.contents
                name = item.ifa_name.decode()
                lines = blocks.setdefault(name, ["%s: flags=%x<%s> mtu 1500" % (name, item.ifa_flags, "UP" if item.ifa_flags & 1 else "")])
                family, value = address(item.ifa_addr)
                if family == socket.AF_INET:
                    _, mask = address(item.ifa_netmask)
                    _, other = address(item.ifa_dstaddr)
                    mask_hex = "0x%08x" % struct.unpack(">I", socket.inet_aton(mask))[0] if mask else "0xffffffff"
                    if item.ifa_flags & 0x10 and other:  # IFF_POINTOPOINT
                        lines.append("\tinet %s --> %s netmask %s" % (value, other, mask_hex))
                    else:
                        lines.append("\tinet %s netmask %s%s" % (value, mask_hex, " broadcast " + other if other and item.ifa_flags & 0x2 else ""))
                elif family == socket.AF_INET6:
                    ip, scope = value
                    lines.append("\tinet6 %s%s prefixlen 64" % (ip, "%" + name if ip.startswith("fe80") else ""))
                node = item.ifa_next
        finally:
            libc.freeifaddrs(head)
        return "\n".join("\n".join(lines) for lines in blocks.values()) + "\n"
    except Exception:
        return ""


def wifi_of(found):
    """The Wi-Fi interface in `found` that has an IPv4 address: en0, or else
    another enN. (name, info), or (None, None)."""
    names = sorted((n for n in found if re.match(r"^en\d+$", n)), key=lambda n: (n != "en0", len(n), n))
    for name in names:
        if found[name]["v4"]:
            return name, found[name]
    return None, None


def bound_address(name="en0"):
    """The IPv4 address the system picks for `name`, read from a UDP socket
    bound to it (IP_BOUND_IF): no ifconfig, no ctypes, nothing is sent.
    None when there is none."""
    if sys.platform not in ("darwin", "ios"):
        return None
    try:
        index = socket.if_nametoindex(name)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_BOUND_IF", 25), index)
            sock.connect(("224.0.0.251", 5353))
            ip = sock.getsockname()[0]
        finally:
            sock.close()
    except (OSError, ValueError):
        return None
    return ip if ip and ip != "0.0.0.0" and not ip.startswith("127.") else None


class Network:
    """This iPhone's Wi-Fi addresses, read from ifconfig (or the system)."""

    def __init__(self):
        self.text = ""
        self.v4 = None
        self.broadcast = None
        self.v6 = []
        self.source = ""
        self.name = "en0"
        self.found = {}

    def refresh(self):
        self.text, self.source = run_command(["ifconfig"]), "ifconfig"
        found = interfaces(self.text)
        if not wifi_of(found)[0]:
            fallback = system_interfaces()
            if wifi_of(interfaces(fallback))[0] or not found:
                self.text, self.source, found = fallback, "system", interfaces(fallback)
        self.name, wifi = wifi_of(found)
        if wifi:
            (self.v4, self.broadcast), self.v6 = wifi["v4"][0], wifi["v6"]
        else:
            self.name = "en0"
            self.v4, self.broadcast = bound_address("en0"), None
            self.v6 = found.get("en0", {}).get("v6", [])
            if self.v4:
                self.source += "+bound"
        self.found = found
        os.makedirs(STATE, exist_ok=True)
        with open(os.path.join(STATE, "wifi.txt"), "w") as out:
            out.write(self.text)
        return self.v4

    def describe(self):
        """For the log, without addresses: what was read and from where."""
        names = ["%s(%d/%d)" % (n, len(i["v4"]), len(i["v6"])) for n, i in sorted(self.found.items())]
        return "network from %s: %d chars, interfaces (IPv4/IPv6) %s, Wi-Fi %s" % (
            self.source, len(self.text), ",".join(names) or "none", self.name if self.v4 else "NO")

    def why_not(self):
        """Why no Wi-Fi address was found, as advice for the person."""
        if self.v6 or self.found.get("en0", {}).get("v6"):
            return ["This Wi-Fi gave the iPhone no IPv4 address (IPv6 only).",
                    "Join another Wi-Fi, or another phone's hotspot, then type: esign"]
        return ["Check that Wi-Fi is on and joined (not only mobile data).",
                "Turn Wi-Fi off and on again, then type: esign"]


NETWORK = Network()


# ───────────────────────────── TLS ─────────────────────────────


# Apple Root CA (SHA-256 B0B1730E CBC7FF45 05142C49 F1295E6E DA6BCAED
# 7E2C68C5 BE91B5A1 1001F024, as apple.com/certificateauthority lists it).
# Apple's sign-in server, gsa.apple.com, is certified under it, and it is in
# iOS's trust store but not in the public lists Python uses.
APPLE_ROOT_CA = """-----BEGIN CERTIFICATE-----
MIIEuzCCA6OgAwIBAgIBAjANBgkqhkiG9w0BAQUFADBiMQswCQYDVQQGEwJVUzET
MBEGA1UEChMKQXBwbGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlv
biBBdXRob3JpdHkxFjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwHhcNMDYwNDI1MjE0
MDM2WhcNMzUwMjA5MjE0MDM2WjBiMQswCQYDVQQGEwJVUzETMBEGA1UEChMKQXBw
bGUgSW5jLjEmMCQGA1UECxMdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkx
FjAUBgNVBAMTDUFwcGxlIFJvb3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
ggEKAoIBAQDkkakJH5HbHkdQ6wXtXnmELes2oldMVeyLGYne+Uts9QerIjAC6Bg+
+FAJ039BqJj50cpmnCRrEdCju+QbKsMflZ56DKRHi1vUFjczy8QPTc4UadHJGXL1
XQ7Vf1+b8iUDulWPTV0N8WQ1IxVLFVkds5T39pyez1C6wVhQZ48ItCD3y6wsIG9w
tj8BMIy3Q88PnT3zK0koGsj+zrW5DtleHNbLPbU6rfQPDgCSC7EhFi501TwN22IW
q6NxkkdTVcGvL0Gz+PvjcM3mo0xFfh9Ma1CWQYnEdGILEINBhzOKgbEwWOxaBDKM
aLOPHd5lc/9nXmW8Sdh2nzMUZaF3lMktAgMBAAGjggF6MIIBdjAOBgNVHQ8BAf8E
BAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUK9BpR5R2Cf70a40uQKb3
R01/CF4wHwYDVR0jBBgwFoAUK9BpR5R2Cf70a40uQKb3R01/CF4wggERBgNVHSAE
ggEIMIIBBDCCAQAGCSqGSIb3Y2QFATCB8jAqBggrBgEFBQcCARYeaHR0cHM6Ly93
d3cuYXBwbGUuY29tL2FwcGxlY2EvMIHDBggrBgEFBQcCAjCBthqBs1JlbGlhbmNl
IG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcnR5IGFzc3VtZXMgYWNjZXB0
YW5jZSBvZiB0aGUgdGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBj
b25kaXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9saWN5IGFuZCBjZXJ0aWZp
Y2F0aW9uIHByYWN0aWNlIHN0YXRlbWVudHMuMA0GCSqGSIb3DQEBBQUAA4IBAQBc
NplMLXi37Yyb3PN3m/J20ncwT8EfhYOFG5k9RzfyqZtAjizUsZAS2L70c5vu0mQP
y3lPNNiiPvl4/2vIB+x9OYOLUyDTOMSxv5pPCmv/K/xZpwUJfBdAVhEedNO3iyM7
R6PVbyTi69G3cN8PReEnyvFteO3ntRcXqNx+IjXKJdXZD9Zr1KIkIxH3oayPc4Fg
xhtbCS+SsvhESPBgOJ4V9T0mZyCKM2r3DYLP3uujL/lTaltkwGMzd/c6ByxW69oP
IQ7aunMZT7XZNn/Bh1XZp5m5MkL72NVxnn6hUrcbvZNCJBIqxw8dtk2cXmPIS4AX
UKqK1drk/NAJBzewdXUh
-----END CERTIFICATE-----
"""


# DigiCert Global Root G2 (SHA-256 CB3CCBB7 6031E5E0 138F8DD3 9A23F9DE
# 47FFC35E 43C1144C EA27D46A 5AB1CB5F) and G3 (SHA-256 31AD6648 F8104138
# C738F39E A4320133 393E3A18 CC02296E F97C2AC9 EF6731D0). Apple's developer
# servers (developerservices2, idmsa, developer.apple.com) are certified under
# them. a-Shell's Python may have no CA list at all, and with Apple's root
# alone the developer teams step failed as "the connection to Apple failed".
DIGICERT_ROOTS = """-----BEGIN CERTIFICATE-----
MIIDjjCCAnagAwIBAgIQAzrx5qcRqaC7KGSxHQn65TANBgkqhkiG9w0BAQsFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBH
MjAeFw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
b20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEcyMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzfNNNx7a8myaJCtSnX/RrohCgiN9RlUyfuI
2/Ou8jqJkTx65qsGGmvPrC3oXgkkRLpimn7Wo6h+4FR1IAWsULecYxpsMNzaHxmx
1x7e/dfgy5SDN67sH0NO3Xss0r0upS/kqbitOtSZpLYl6ZtrAGCSYP9PIUkY92eQ
q2EGnI/yuum06ZIya7XzV+hdG82MHauVBJVJ8zUtluNJbd134/tJS7SsVQepj5Wz
tCO7TG1F8PapspUwtP1MVYwnSlcUfIKdzXOS0xZKBgyMUNGPHgm+F6HmIcr9g+UQ
vIOlCsRnKPZzFBQ9RnbDhxSJITRNrw9FDKZJobq7nMWxM4MphQIDAQABo0IwQDAP
BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQUTiJUIBiV
5uNu5g/6+rkS7QYXjzkwDQYJKoZIhvcNAQELBQADggEBAGBnKJRvDkhj6zHd6mcY
1Yl9PMWLSn/pvtsrF9+wX3N3KjITOYFnQoQj8kVnNeyIv/iPsGEMNKSuIEyExtv4
NeF22d+mQrvHRAiGfzZ0JFrabA0UWTW98kndth/Jsw1HKj2ZL7tcu7XUIOGZX1NG
Fdtom/DzMNU+MeKNhJ7jitralj41E6Vf8PlwUHBHQRFXGU7Aj64GxJUTFy8bJZ91
8rGOmaFvE7FBcf6IKshPECBV1/MUReXgRPTqh5Uykw7+U0b6LJ3/iyK5S9kJRaTe
pLiaWN0bfVKfjllDiIGknibVb63dDcY3fe0Dkhvld1927jyNxF1WW6LZZm6zNTfl
MrY=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIICPzCCAcWgAwIBAgIQBVVWvPJepDU1w6QP1atFcjAKBggqhkjOPQQDAzBhMQsw
CQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cu
ZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBHMzAe
Fw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVTMRUw
EwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20x
IDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEczMHYwEAYHKoZIzj0CAQYF
K4EEACIDYgAE3afZu4q4C/sLfyHS8L6+c/MzXRq8NOrexpu80JX28MzQC7phW1FG
fp4tn+6OYwwX7Adw9c+ELkCDnOg/QW07rdOkFFk2eJ0DQ+4QE2xy3q6Ip6FrtUPO
Z9wj/wMco+I+o0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAd
BgNVHQ4EFgQUs9tIpPmhxdiuNkHMEWNpYim8S8YwCgYIKoZIzj0EAwMDaAAwZQIx
AK288mw/EkrRLTnDCgmXc/SINoyIJ7vmiI1Qhadj+Z4y3maTD/HMsQmP3Wyr+mt/
oAIwOWZbwmSNuJ5Q3KjVSaLtx9zRSX8XAbjIho9OjIgrqJqpisXRAL34VOKa5Vt8
sycX
-----END CERTIFICATE-----
"""


def tls_context():
    """A context that checks servers against a CA list, and Apple's root.
    a-Shell's Python may have no list configured, so pip's own copy of
    certifi's list is used then."""
    ctx = ssl.create_default_context()
    if not ctx.cert_store_stats().get("x509_ca", 0):
        for name in ("certifi", "pip._vendor.certifi"):
            try:
                module = __import__(name, fromlist=["where"])
                ctx.load_verify_locations(module.where())
                break
            except Exception:
                continue
    ctx.load_verify_locations(cadata=APPLE_ROOT_CA)
    ctx.load_verify_locations(cadata=DIGICERT_ROOTS)
    return ctx


TLS = tls_context()


# ─────────────────────────── the module ───────────────────────────


def module_path():
    return os.path.join(STATE, "full-%s.wasm" % MODULE_SHA256[:12])


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ─────────────────────────── updates ───────────────────────────

# What `curl … install.sh | sh` installs. esign follows it, so typing esign
# always installs the latest E-Sign, not the one this esign was made for.
INSTALLER_URL = "https://applejr.net/sideload/ashell/install.sh"
HOST_URL = re.compile(r'"(https://applejr\.net/sideload/ashell/esign-\d+-a\d+\.py)"')
HOST_SHA = re.compile(r'"([0-9a-f]{64})"')


def latest_host(script):
    """The esign file install.sh names and its SHA-256, or None."""
    url, sha = HOST_URL.search(script), HOST_SHA.search(script)
    return (url.group(1), sha.group(1)) if url and sha else None


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "E-Sign-a-Shell"})
    with urllib.request.urlopen(request, timeout=10, context=TLS) as answer:
        return answer.read(4 << 20)


def self_update(own, fetch=download):
    """Replaces the esign file `own` with the one install.sh names when they
    differ. Returns True when it was replaced. Anything unexpected (no
    connection, a damaged download) keeps the current one."""
    try:
        found = latest_host(fetch(INSTALLER_URL).decode("utf-8", "replace"))
        if not found or sha256_of(own) == found[1]:
            return False
        url, sha = found
        data = fetch(url)
        if hashlib.sha256(data).hexdigest() != sha or b'\nVERSION = "' not in data:
            note("[update] %s did not match its SHA-256; keeping this esign" % url)
            return False
        # Not next to esign: a-Shell runs every file in bin as a command,
        # and a run cut off here would leave an "esign.new" command behind.
        os.makedirs(STATE, exist_ok=True)
        fresh = os.path.join(STATE, "esign.new")
        with open(fresh, "wb") as out:
            out.write(data)
        try:
            os.chmod(fresh, 0o755)
        except OSError:
            pass
        os.replace(fresh, own)
        note("[update] esign replaced by %s" % url)
        return True
    except Exception as error:  # noqa: BLE001 - never stop setup for this
        note("[update] check failed: %s" % error)
        return False


def handed_off():
    """True while an older esign hands over to the newer one it just got.
    a8 and a9 mark that with "1", newer ones with the time. a-Shell keeps
    one environment for all commands, so a mark left by a run that was cut
    off counts for a minute only and never stops updates for long."""
    mark = os.environ.get("ESIGN_UPDATED", "")
    if mark == "1":
        return True
    try:
        return 0 <= time.time() - float(mark) < 60
    except ValueError:
        return False


def hand_off(own):
    """Runs the newer esign at `own` in place of this one, once."""
    os.environ["ESIGN_UPDATED"] = "%.3f" % time.time()
    try:
        runpy.run_path(own, run_name="__main__")
    finally:
        os.environ.pop("ESIGN_UPDATED", None)


# ─────────────────────────── iOS version ───────────────────────────

# Pairing with no computer needs iOS 27: only from 27 on does iOS list a
# pairable host in Settings › Privacy & Security › Developer Mode.
MINIMUM_IOS = 27
SYSTEM_VERSION = "/System/Library/CoreServices/SystemVersion.plist"


def system_version(path=SYSTEM_VERSION):
    """This device's iOS version, such as "26.2", or None when it can't be
    read (then setup goes on: an unknown version is never turned away)."""
    try:
        with open(path, "rb") as f:
            version = plistlib.load(f).get("ProductVersion")
        major = int(str(version).split(".")[0])
        return str(version) if major > 0 else None
    except (OSError, ValueError, AttributeError, plistlib.InvalidFileException):
        return None


def too_old(version):
    """True when `version` is known and older than MINIMUM_IOS."""
    return version is not None and int(version.split(".")[0]) < MINIMUM_IOS


def bar(percent):
    full = round(20 * percent / 100)
    sys.stdout.write("\r  %s %3d%% " % ("█" * full + "░" * (20 - full), percent))
    sys.stdout.flush()


def fetch_module():
    """Downloads the installer module once, in parts so a percentage shows,
    and keeps it only if its size and SHA-256 are the release's."""
    local = os.environ.get("ESIGN_MODULE")
    if local:
        return local
    path = module_path()
    if os.path.exists(path) and os.path.getsize(path) == MODULE_BYTES and sha256_of(path) == MODULE_SHA256:
        return path
    os.makedirs(STATE, exist_ok=True)
    for old in os.listdir(STATE):
        if old.startswith("full-") and old.endswith((".wasm", ".part")):
            try:
                os.remove(os.path.join(STATE, old))
            except OSError:
                pass
    say("  Downloading the installer…")
    part = path + ".part"
    digest = hashlib.sha256()
    got = 0
    bar(0)
    with open(part, "wb") as out:
        step = -(-MODULE_BYTES // 20)
        while got < MODULE_BYTES:
            end = min(MODULE_BYTES, got + step) - 1
            request = urllib.request.Request(MODULE_URL, headers={"Range": "bytes=%d-%d" % (got, end), "User-Agent": "E-Sign-a-Shell"})
            for attempt in range(3):
                try:
                    with urllib.request.urlopen(request, timeout=60, context=TLS) as answer:
                        data = answer.read()
                    break
                except Exception:
                    if attempt == 2:
                        raise SystemExit("\n  Could not reach applejr.net. Check your connection and run esign again.")
                    time.sleep(2)
            if answer.status == 200:  # no ranges: the whole file came
                data = data[got:]
            if not data or got + len(data) > MODULE_BYTES:
                raise SystemExit("\n  The download was damaged. Run esign again.")
            out.write(data)
            digest.update(data)
            got += len(data)
            bar(got * 100 // MODULE_BYTES)
    if digest.hexdigest() != MODULE_SHA256:
        os.remove(part)
        raise SystemExit("\n  The download does not match the release. Run esign again.")
    os.replace(part, path)
    say("")
    return path


# ─────────────────────────── WASI files ───────────────────────────

# WASI errno values.
W = {
    "SUCCESS": 0, "ACCES": 2, "AGAIN": 6, "BADF": 8, "EXIST": 20, "INVAL": 28,
    "IO": 29, "ISDIR": 31, "NAMETOOLONG": 37, "NOENT": 44, "NOSYS": 52,
    "NOTDIR": 54, "NOTEMPTY": 55, "PERM": 63, "SPIPE": 70, "NOTCAPABLE": 76,
}
FROM_OS = {
    _errno.EACCES: W["ACCES"], _errno.EBADF: W["BADF"], _errno.EEXIST: W["EXIST"],
    _errno.EINVAL: W["INVAL"], _errno.EISDIR: W["ISDIR"], _errno.ENAMETOOLONG: W["NAMETOOLONG"],
    _errno.ENOENT: W["NOENT"], _errno.ENOTDIR: W["NOTDIR"], _errno.ENOTEMPTY: W["NOTEMPTY"],
    _errno.EPERM: W["PERM"], _errno.ESPIPE: W["SPIPE"],
}
FILETYPE_DIR, FILETYPE_FILE, FILETYPE_LINK = 3, 4, 7
O_CREAT, O_DIRECTORY, O_EXCL, O_TRUNC = 1, 2, 4, 8
FD_APPEND = 1
RIGHT_READ, RIGHT_WRITE = 1 << 1, 1 << 6


class WasiError(Exception):
    def __init__(self, code):
        self.code = code


def os_error(error):
    return FROM_OS.get(error.errno, W["IO"])


class Files:
    """The module's open files and folders. fd 3 is ".", a-Shell's
    Documents folder; nothing outside it can be named."""

    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        for entry in getattr(self, "fds", {}).values():
            if entry.get("os") is not None:
                try:
                    os.close(entry["os"])
                except OSError:
                    pass
        self.fds = {3: {"dir": True, "path": ROOT}}
        self.next = 4

    def entry(self, fd):
        if fd not in self.fds:
            raise WasiError(W["BADF"])
        return self.fds[fd]

    def resolve(self, fd, path):
        base = self.entry(fd)
        if not base.get("dir"):
            raise WasiError(W["NOTDIR"])
        if path.startswith("/") or "\0" in path:
            raise WasiError(W["NOTCAPABLE"])
        full = os.path.normpath(os.path.join(base["path"], path))
        if full != ROOT and not full.startswith(ROOT + os.sep):
            raise WasiError(W["NOTCAPABLE"])
        return full

    def add(self, entry):
        fd = self.next
        self.next += 1
        self.fds[fd] = entry
        return fd

    def open(self, dirfd, path, oflags, rights, fdflags):
        full = self.resolve(dirfd, path)
        if oflags & O_DIRECTORY or (os.path.isdir(full) and not oflags & O_CREAT):
            if not os.path.isdir(full):
                raise WasiError(W["NOTDIR"] if os.path.exists(full) else W["NOENT"])
            return self.add({"dir": True, "path": full})
        read = bool(rights & RIGHT_READ)
        write = bool(rights & RIGHT_WRITE) or bool(oflags & (O_CREAT | O_TRUNC))
        flags = os.O_RDWR if read and write else (os.O_WRONLY if write else os.O_RDONLY)
        if oflags & O_CREAT:
            flags |= os.O_CREAT
        if oflags & O_EXCL:
            flags |= os.O_EXCL
        if oflags & O_TRUNC:
            flags |= os.O_TRUNC
        if fdflags & FD_APPEND:
            flags |= os.O_APPEND
        if os.path.isdir(full):
            raise WasiError(W["ISDIR"])
        handle = os.open(full, flags, 0o600)
        return self.add({"dir": False, "path": full, "os": handle, "append": bool(fdflags & FD_APPEND)})

    def handle(self, fd):
        entry = self.entry(fd)
        if entry.get("dir"):
            raise WasiError(W["ISDIR"])
        return entry["os"]

    def close(self, fd):
        if fd == 3 or fd not in self.fds:
            raise WasiError(W["BADF"])
        entry = self.fds.pop(fd)
        if entry.get("os") is not None:
            os.close(entry["os"])

    @staticmethod
    def stat_values(st):
        if _stat.S_ISDIR(st.st_mode):
            kind = FILETYPE_DIR
        elif _stat.S_ISLNK(st.st_mode):
            kind = FILETYPE_LINK
        else:
            kind = FILETYPE_FILE
        return [st.st_dev & 0xFFFFFFFFFFFFFFFF, st.st_ino & 0xFFFFFFFFFFFFFFFF, kind, st.st_nlink,
                st.st_size, int(st.st_atime * 1e9), int(st.st_mtime * 1e9), int(st.st_ctime * 1e9)]

    def readdir(self, fd, cookie, size):
        entry = self.entry(fd)
        if not entry.get("dir"):
            raise WasiError(W["NOTDIR"])
        names = [".", ".."] + sorted(os.listdir(entry["path"]))
        out = bytearray()
        for index in range(cookie, len(names)):
            name = names[index].encode()
            full = os.path.join(entry["path"], names[index])
            try:
                st = os.lstat(full)
                kind = Files.stat_values(st)[2]
                ino = st.st_ino & 0xFFFFFFFFFFFFFFFF
            except OSError:
                kind, ino = 0, 0
            out += struct.pack("<QQIB3x", index + 1, ino, len(name), kind) + name
            if len(out) >= size:
                break
        return bytes(out[:size])


FILES = Files()


# ─────────────────────────── sockets ───────────────────────────

# rootshell's socket errors, in WASI's numbers (see net.rs `check`).
S_INUSE, S_DENIED, S_AGAIN, S_BADF, S_REFUSED, S_INVAL = 1, 2, 6, 8, 14, 28
S_PIPE, S_NOTFOUND, S_UNREACH, S_UNSUPPORTED, S_TIMEDOUT = 29, 44, 50, 52, 73


def socket_error(error):
    if isinstance(error, ssl.SSLCertVerificationError):
        return S_REFUSED
    if isinstance(error, (socket.timeout, TimeoutError)):
        return S_TIMEDOUT
    if isinstance(error, socket.gaierror):
        return S_NOTFOUND
    code = getattr(error, "errno", None)
    return {
        _errno.EADDRINUSE: S_INUSE, _errno.EACCES: S_DENIED, _errno.EPERM: S_DENIED,
        _errno.ECONNREFUSED: S_REFUSED, _errno.ECONNRESET: S_PIPE, _errno.EPIPE: S_PIPE,
        _errno.ENETUNREACH: S_UNREACH, _errno.EHOSTUNREACH: S_UNREACH,
        _errno.ETIMEDOUT: S_TIMEDOUT, _errno.EINVAL: S_INVAL,
    }.get(code, S_PIPE)


SOCKET_NOTES = [0]


def socket_failed(op, body, n, error):
    """A line in esign log for a failed socket call: the Apple server's name,
    or only the port for a local address, and the error. At most 40 lines."""
    if SOCKET_NOTES[0] >= 40:
        return
    SOCKET_NOTES[0] += 1
    try:
        if op in ("connect_host", "tls_connect_host"):
            target = "%s:%s" % (body.decode("utf-8", "replace")[:80], n("port"))
        elif op in ("connect", "bind") and len(body) >= 4:
            target = "port %d" % struct.unpack(">H", body[2:4])[0]
        else:
            target = "socket"
        note("net: %s %s failed: %s: %s" % (op, target, type(error).__name__, str(error)[:160]))
    except Exception:  # noqa: BLE001 — the log line must never stop the answer
        pass


def sockaddr(raw):
    """rootshell's sockaddr_in: family, 0, port (big-endian), address."""
    if len(raw) < 8:
        raise WasiError(S_INVAL)
    return socket.inet_ntoa(raw[4:8]), struct.unpack(">H", raw[2:4])[0]


class Sockets:
    def __init__(self):
        self.lock = threading.Lock()
        self.items = {}
        self.next = 100
        self.ports = set()

    def reset(self):
        for item in self.items.values():
            try:
                item["sock"].close()
            except Exception:
                pass
        self.items = {}
        self.ports = set()

    def get(self, fd):
        if fd not in self.items:
            raise WasiError(S_BADF)
        return self.items[fd]

    def add(self, sock, kind):
        fd = self.next
        self.next += 1
        self.items[fd] = {"sock": sock, "kind": kind, "timeout": 0}
        return fd

    def create(self, kind):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == 1 else socket.SOCK_DGRAM)
        return self.add(sock, kind)

    def replace(self, fd, sock):
        old = self.get(fd)["sock"]
        if old is not sock:
            try:
                old.close()
            except Exception:
                pass
        self.items[fd]["sock"] = sock

    def close(self, fd):
        item = self.items.pop(fd, None)
        if item is None:
            raise WasiError(S_BADF)
        port = item.get("port")
        if port:
            self.ports.discard(port)
        try:
            item["sock"].close()
        except Exception:
            pass

    @staticmethod
    def wait_readable(sock, seconds):
        if isinstance(sock, ssl.SSLSocket) and sock.pending():
            return True
        try:
            ready, _, _ = select.select([sock], [], [], max(0.0, seconds))
        except (OSError, ValueError):
            return True  # let the read itself say what is wrong
        return bool(ready)


SOCKETS = Sockets()


def mdns_targets():
    """Where an mDNS announcement goes without the multicast entitlement
    a-Shell lacks: this iPhone's own Wi-Fi address, its broadcast address
    and its IPv6 addresses, all at port 5353, where mDNSResponder listens."""
    targets = [(socket.AF_INET, MDNS)]
    if NETWORK.v4:
        targets.append((socket.AF_INET, (NETWORK.v4, 5353)))
    if NETWORK.broadcast:
        targets.append((socket.AF_INET, (NETWORK.broadcast, 5353)))
    for v6 in NETWORK.v6:
        targets.append((socket.AF_INET6, (v6, 5353)))
    return targets


def udp_socket(family, from_5353):
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    if family == socket.AF_INET:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if from_5353:
        # mDNS answers are taken only from port 5353 (RFC 6762 §6).
        try:
            sock.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", 5353))
        except OSError:
            pass
    return sock


def note(line):
    """A line for esign log (and the terminal's log page)."""
    line = line.rstrip("\n") + "\n"
    LOG.append(line)
    try:
        with open(os.path.join(STATE, "esign.log"), "a") as log:
            log.write(time.strftime("%H:%M:%S ") + line)
    except OSError:
        pass


def send_mdns(data, report=None):
    """Sends `data` every way there is; `report`, a list, gets each way's
    result (no addresses: the log may be shared)."""
    sent = 0
    for family, target in mdns_targets():
        sock = None
        kind = "multicast" if target == MDNS else ("broadcast" if target[0] == NETWORK.broadcast else ("wifi" if family == socket.AF_INET else "ipv6"))
        try:
            sock = udp_socket(family, True)
            if family == socket.AF_INET6:
                info = socket.getaddrinfo(target[0], 5353, socket.AF_INET6, socket.SOCK_DGRAM)[0][4]
                sock.sendto(data, info)
            else:
                sock.sendto(data, target)
            if kind != "multicast":
                sent += 1
            if report is not None:
                report.append(kind + " ok")
        except OSError as error:
            if report is not None:
                report.append("%s failed (%s)" % (kind, error.errno))
        finally:
            if sock:
                sock.close()
    return sent


def with_ttl(packet, ttl):
    """The mDNS response `packet` with every record's TTL set to `ttl`
    (0 stays 0). None if it can't be read."""
    try:
        data = bytearray(packet)
        counts = struct.unpack(">HHHH", data[4:12])
        offset = 12
        for _ in range(counts[0]):
            _, offset = dns_name(data, offset)
            offset += 4
        everything_zero = True
        for _ in range(sum(counts[1:])):
            _, offset = dns_name(data, offset)
            old = struct.unpack(">I", data[offset + 4:offset + 8])[0]
            if old:
                everything_zero = False
                data[offset + 4:offset + 8] = struct.pack(">I", ttl)
            length = struct.unpack(">H", data[offset + 8:offset + 10])[0]
            offset += 10 + length
        return bytes(data), everything_zero
    except Exception:
        return None, False


class Announcer:
    """The installer announces itself as a pairable host every 15 s, which
    multicast carries to Settings at once. Sent to this iPhone's own
    addresses instead, mDNSResponder takes an answer only while Settings'
    own question is open, so here it goes out every second for 30 s, then
    every 3 s, kept for 2 minutes (a stopped a-Shell leaves no entry that
    lasts), until the goodbye."""

    def __init__(self):
        self.lock = threading.Lock()
        self.packet = None
        self.since = 0.0
        threading.Thread(target=self.loop, daemon=True).start()

    def send(self, data):
        short, goodbye = with_ttl(data, 120)
        if short is None:
            return send_mdns(data)
        fresh = False
        with self.lock:
            if goodbye:
                self.packet = None
            elif self.packet is None or short != self.packet:
                self.packet = short
                self.since = time.time()
                self.count = 0
                fresh = True
        report = []
        sent = send_mdns(short, report)
        if goodbye:
            send_mdns(short)
            note("mdns: goodbye sent (%s)" % ", ".join(report))
        elif fresh:
            note("mdns: announcing Pair with E-Sign (%s)" % ", ".join(report))
        return sent

    def stop(self):
        with self.lock:
            self.packet = None

    def loop(self):
        while True:
            with self.lock:
                packet, since = self.packet, self.since
            if packet is None:
                time.sleep(0.5)
                continue
            age = time.time() - since
            if age > 15 * 60:
                self.stop()
                note("mdns: stopped announcing after 15 minutes")
                continue
            sent = send_mdns(packet)
            self.count = getattr(self, "count", 0) + 1
            if self.count % 20 == 0:
                note("mdns: still announcing, %d sends so far, %d ways ok now" % (self.count, sent))
            time.sleep(1.0 if age < 30 else 3.0)


ANNOUNCER = None


def dns_name(data, offset):
    labels = []
    jumped = False
    end = offset
    for _ in range(128):
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if not jumped:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            jumped = True
            continue
        offset += 1
        if length == 0:
            break
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (end if jumped else offset)


def mdns_query(kind, seconds):
    """Asks this iPhone's mDNSResponder, by unicast, who offers `kind`
    (RFC 6762 §6.7: a question from another port is answered to it)."""
    if not NETWORK.v4:
        return []
    name = kind.rstrip(".") + ".local"
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    packet = struct.pack(">HHHHHH", secrets.randbelow(65535), 0, 1, 0, 0, 0) + question + struct.pack(">HH", 12, 0x8001)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    found = {}
    addresses = {}
    try:
        for target in ((NETWORK.v4, 5353), (LOCALDEVVPN, 5353)):
            try:
                sock.sendto(packet, target)
            except OSError:
                pass
        deadline = time.time() + seconds
        while time.time() < deadline:
            ready, _, _ = select.select([sock], [], [], deadline - time.time())
            if not ready:
                break
            data, _ = sock.recvfrom(9000)
            try:
                counts = struct.unpack(">HHHH", data[4:12])
                offset = 12
                for _ in range(counts[0]):
                    _, offset = dns_name(data, offset)
                    offset += 4
                for _ in range(sum(counts[1:])):
                    owner, offset = dns_name(data, offset)
                    rtype, _, _, length = struct.unpack(">HHIH", data[offset:offset + 10])
                    offset += 10
                    rdata = data[offset:offset + length]
                    if rtype == 33 and length >= 7:  # SRV
                        target, _ = dns_name(data, offset + 6)
                        found[owner] = (struct.unpack(">H", rdata[4:6])[0], target)
                    elif rtype == 1 and length == 4:
                        addresses.setdefault(owner, []).append(socket.inet_ntoa(rdata))
                    elif rtype == 28 and length == 16:
                        addresses.setdefault(owner, []).append(socket.inet_ntop(socket.AF_INET6, rdata))
                    offset += length
            except Exception:
                continue
    finally:
        sock.close()
    services = []
    for owner, (port, host) in found.items():
        services.append((owner, host, port, addresses.get(host, []) or [NETWORK.v4]))
    return services


def scan_ports(seconds, skip):
    """The ports this iPhone listens on in iOS's dynamic range, through
    LocalDevVPN, lowest first. A closed one refuses at once there."""
    import selectors
    deadline = time.time() + seconds
    found = []
    ports = [p for p in range(49152, 65536) if p not in skip]
    selector = selectors.DefaultSelector()
    pending = {}
    index = 0
    try:
        while (index < len(ports) or pending) and time.time() < deadline:
            while index < len(ports) and len(pending) < 128:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setblocking(False)
                try:
                    sock.connect_ex((LOCALDEVVPN, ports[index]))
                    selector.register(sock, selectors.EVENT_WRITE, ports[index])
                    pending[sock] = time.time()
                except OSError:
                    sock.close()
                index += 1
            for key, _ in selector.select(timeout=0.05):
                sock = key.fileobj
                if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                    found.append(key.data)
                selector.unregister(sock)
                pending.pop(sock, None)
                sock.close()
            now = time.time()
            for sock, began in list(pending.items()):
                if now - began > 0.5:
                    selector.unregister(sock)
                    pending.pop(sock)
                    sock.close()
            if len(found) >= 8:
                break
    finally:
        for sock in pending:
            sock.close()
        selector.close()
    return sorted(found)


def bonjour(kind, wait_ms):
    """rootshell's Bonjour lookup, answered without multicast: mDNS by
    unicast first, then the ports that answer through LocalDevVPN."""
    seconds = max(1.0, min(wait_ms / 1000.0, 60.0))
    services = mdns_query(kind, min(2.0, seconds))
    if not services and kind.startswith("_remotepairing.") and NETWORK.v4:
        skip = set(SOCKETS.ports) | {SERVER_PORT}
        services = [("E-Sign scan", "iphone.local", port, [NETWORK.v4]) for port in scan_ports(max(1.0, seconds - 2.0), skip)]
    return "".join("%s\t%s\t%d\t%s\n" % (name, host, port, ",".join(addrs)) for name, host, port, addrs in services)


# ─────────────────────────── the calls ───────────────────────────


def reply(head, data=b""):
    return json.dumps(head).encode() + b"\n" + data


def call(op, q, body):
    """One call of the module's, from the Worker. q holds its numbers."""
    n = lambda key: int(q.get(key, "0"))
    try:
        # Files.
        if op == "path_open":
            fd = FILES.open(n("fd"), body.decode(), n("oflags"), int(q["rights"]), n("fdflags"))
            return reply({"e": 0, "v": fd})
        if op == "fd_read":
            if n("fd") == 0:
                return reply({"e": 0})
            return reply({"e": 0}, os.read(FILES.handle(n("fd")), n("len")))
        if op == "fd_pread":
            return reply({"e": 0}, os.pread(FILES.handle(n("fd")), n("len"), int(q["offset"])))
        if op == "fd_write":
            handle = FILES.handle(n("fd"))
            view = memoryview(body)
            while view:
                view = view[os.write(handle, view):]
            return reply({"e": 0, "v": len(body)})
        if op == "fd_seek":
            return reply({"e": 0, "v": str(os.lseek(FILES.handle(n("fd")), int(q["offset"]), n("whence")))})
        if op == "fd_close":
            FILES.close(n("fd"))
            return reply({"e": 0})
        if op == "fd_fdstat_get":
            entry = FILES.entry(n("fd"))
            return reply({"e": 0, "type": FILETYPE_DIR if entry.get("dir") else FILETYPE_FILE, "flags": FD_APPEND if entry.get("append") else 0})
        if op == "fd_filestat_get":
            entry = FILES.entry(n("fd"))
            st = os.stat(entry["path"]) if entry.get("dir") else os.fstat(entry["os"])
            return reply({"e": 0, "st": [str(x) for x in Files.stat_values(st)]})
        if op == "fd_filestat_set_size":
            os.ftruncate(FILES.handle(n("fd")), int(q["size"]))
            return reply({"e": 0})
        if op == "fd_sync":
            entry = FILES.entry(n("fd"))
            if not entry.get("dir"):
                os.fsync(entry["os"])
            return reply({"e": 0})
        if op == "fd_readdir":
            return reply({"e": 0}, FILES.readdir(n("fd"), int(q["cookie"]), n("len")))
        if op == "path_create_directory":
            os.mkdir(FILES.resolve(n("fd"), body.decode()), 0o700)
            return reply({"e": 0})
        if op == "path_filestat_get":
            full = FILES.resolve(n("fd"), body.decode())
            st = os.stat(full) if n("flags") & 1 else os.lstat(full)
            return reply({"e": 0, "st": [str(x) for x in Files.stat_values(st)]})
        if op == "path_remove_directory":
            os.rmdir(FILES.resolve(n("fd"), body.decode()))
            return reply({"e": 0})
        if op == "path_unlink_file":
            full = FILES.resolve(n("fd"), body.decode())
            if os.path.isdir(full) and not os.path.islink(full):
                raise WasiError(W["ISDIR"])
            os.unlink(full)
            return reply({"e": 0})
        if op == "path_rename":
            old, _, new = body.decode().partition("\0")
            os.replace(FILES.resolve(n("fd"), old), FILES.resolve(n("fd2"), new))
            return reply({"e": 0})
        if op == "sleep":
            time.sleep(min(SLICE, max(0, n("ms")) / 1000.0))
            return reply({"e": 0})
    except WasiError as error:
        return reply({"e": error.code})
    except OSError as error:
        return reply({"e": os_error(error)})

    try:
        # Sockets (rootshell_socket_*).
        if op == "socket":
            return reply({"e": 0, "v": SOCKETS.create(n("kind"))})
        if op == "bind":
            item = SOCKETS.get(n("fd"))
            host, port = sockaddr(body)
            item["sock"].setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            item["sock"].bind((host, port))
            item["port"] = port
            SOCKETS.ports.add(port)
            return reply({"e": 0})
        if op == "listen":
            SOCKETS.get(n("fd"))["sock"].listen(max(1, n("backlog")))
            return reply({"e": 0})
        if op == "accept":
            sock = SOCKETS.get(n("fd"))["sock"]
            if not Sockets.wait_readable(sock, SLICE):
                return reply({"again": 1})
            conn, _ = sock.accept()
            conn.setblocking(True)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return reply({"e": 0, "v": SOCKETS.add(conn, 1)})
        if op == "connect":
            item = SOCKETS.get(n("fd"))
            host, port = sockaddr(body)
            item["sock"].settimeout(20)
            item["sock"].connect((host, port))
            item["sock"].settimeout(None)
            item["sock"].setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return reply({"e": 0})
        if op in ("connect_host", "tls_connect_host"):
            host = body.decode()
            SOCKETS.get(n("fd"))
            sock = socket.create_connection((host, n("port")), timeout=30)
            if op == "tls_connect_host":
                sock = TLS.wrap_socket(sock, server_hostname=host)
            sock.settimeout(None)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            SOCKETS.replace(n("fd"), sock)
            return reply({"e": 0})
        if op == "send":
            SOCKETS.get(n("fd"))["sock"].sendall(body)
            return reply({"e": 0, "v": len(body)})
        if op == "recv":
            item = SOCKETS.get(n("fd"))
            wait = n("wait")  # ms left of the read's time limit, or -1
            slice_ = SLICE if wait < 0 else min(SLICE, wait / 1000.0)
            deadline = time.time() + slice_
            while True:
                if Sockets.wait_readable(item["sock"], deadline - time.time()):
                    try:
                        return reply({"e": 0}, item["sock"].recv(n("len")))
                    except (ssl.SSLWantReadError, BlockingIOError):
                        if time.time() < deadline:
                            continue
                if wait >= 0 and wait / 1000.0 <= SLICE:
                    return reply({"e": S_AGAIN})
                return reply({"again": 1})
        if op == "sendto":
            item = SOCKETS.get(n("fd"))
            host, port = sockaddr(bytes.fromhex(q["addr"]))
            if (host, port) == MDNS:
                if not NETWORK.v4:
                    note("mdns: no Wi-Fi address, nothing to announce through")
                if ANNOUNCER.send(body):
                    return reply({"e": 0, "v": len(body)})
                return reply({"e": S_UNREACH})
            return reply({"e": 0, "v": item["sock"].sendto(body, (host, port))})
        if op == "close":
            SOCKETS.close(n("fd"))
            return reply({"e": 0})
        if op == "set_recv_timeout":
            SOCKETS.get(n("fd"))["timeout"] = n("ms")
            return reply({"e": 0})
        if op == "bonjour":
            answer = bonjour(body.decode(), n("ms")).encode()
            if not answer:
                return reply({"e": S_TIMEDOUT})
            return reply({"e": 0}, answer)
    except WasiError as error:
        return reply({"e": error.code})
    except Exception as error:  # noqa: BLE001 — every socket failure is an answer
        socket_failed(op, body, n, error)
        return reply({"e": socket_error(error)})
    return reply({"e": W["NOSYS"]})


# ───────────────────── the setup page, through here ─────────────────────

# The installer's own setup page is made for RootShell and Safari, and asks
# not to be shown in a frame. The page here shows it in a frame from this
# address instead, so it is the same site as the page that keeps a-Shell
# running, and its words name a-Shell.
WORDS = [
    ("Keep RootShell and LocalDevVPN running", "Keep a-Shell open and LocalDevVPN connected"),
    ("RootShell also shows the code in a notification at the top of the screen while you are in Settings.",
     "The small picture-in-picture window shows the code while you are in Settings."),
    ("Safari cannot open Settings for you. Go to your Home Screen and open Settings yourself.",
     "A small window keeps a-Shell running and shows this code. Go to your Home Screen and open Settings."),
    ("run the RootShell command again", "run esign in a-Shell again"),
    ("Return to RootShell while it checks Wi-Fi and reopens setup.", "Setup checks Wi-Fi again by itself."),
    ("You can close Safari and RootShell now.", "You can close a-Shell now."),
    ("Keep RootShell running", "Keep a-Shell open"),
    ("Go back to Safari", "Go back to a-Shell"),
    ("RootShell", "a-Shell"),
    ("Safari", "a-Shell"),
]


def reword(html):
    parts = re.split(r"(<script\b.*?</script>)", html, flags=re.S)
    for i in range(0, len(parts), 2):
        for old, new in WORDS:
            parts[i] = parts[i].replace(old, new)
    return "".join(parts)


def proxy(handler, method, rest, body):
    """GET or POST app/PORT/PATH → the installer's page at 127.0.0.1:PORT/PATH."""
    port_text, _, path = rest.partition("/")
    if not port_text.isdigit() or int(port_text) not in SOCKETS.ports:
        return handler.send(404, "text/plain", b"Not found")
    port = int(port_text)
    authority = "127.0.0.1:%d" % port
    lines = ["%s /%s HTTP/1.1" % (method, path.split("?")[0]), "Host: " + authority, "Connection: close"]
    if method == "POST":
        lines += ["Origin: http://" + authority,
                  "Content-Type: " + handler.headers.get("Content-Type", ""),
                  "Content-Length: %d" % len(body)]
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
            data = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return handler.send(502, "text/plain", b"Setup is busy. Pull down to reload.")
    head, _, content = data.partition(b"\r\n\r\n")
    head_lines = head.decode("latin-1").split("\r\n")
    try:
        code = int(head_lines[0].split()[1])
    except (IndexError, ValueError):
        return handler.send(502, "text/plain", b"Setup gave no answer.")
    extra = {}
    kind = "text/html; charset=utf-8"
    for line in head_lines[1:]:
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        low = key.lower()
        if low == "content-type":
            kind = value
        elif low == "content-security-policy":
            extra[key] = value.replace("frame-ancestors 'none'", "frame-ancestors 'self'")
        elif low in ("referrer-policy", "x-content-type-options", "location", "refresh"):
            extra[key] = value
    if kind.startswith("text/html"):
        content = reword(content.decode("utf-8", "replace")).encode()
    return handler.send(code, kind, content, extra)


# ─────────────────────────── the page ───────────────────────────

HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN = secrets.token_hex(16)
SERVER_PORT = 0
LOG = []
FINISHED = threading.Event()


def page_files():
    """The page and the Worker. Kept inside this file (below) so a-Shell
    needs only this one."""
    return {"index.html": ("text/html; charset=utf-8", PAGE.encode()),
            "worker.js": ("text/javascript; charset=utf-8", WORKER.encode())}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "E-Sign"

    def log_message(self, *args):
        pass

    def send(self, code, kind, data, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def allowed(self):
        # Only this page, at this address (no other site, no rebinding).
        host = self.headers.get("Host", "")
        return host == "127.0.0.1:%d" % SERVER_PORT and self.path.startswith("/%s/" % TOKEN)

    def do_GET(self):
        if not self.allowed():
            return self.send(404, "text/plain", b"Not found")
        name = self.path.split("?")[0][len(TOKEN) + 2:] or "index.html"
        if name.startswith("app/"):
            return proxy(self, "GET", name[4:], b"")
        if name == "module.wasm":
            with open(MODULE, "rb") as f:
                return self.send(200, "application/wasm", f.read())
        if name == "log":
            return self.send(200, "text/plain; charset=utf-8", "".join(LOG[-400:]).encode())
        files = page_files()
        if name in files:
            kind, data = files[name]
            return self.send(200, kind, data)
        return self.send(404, "text/plain", b"Not found")

    def do_POST(self):
        if not self.allowed():
            return self.send(404, "text/plain", b"Not found")
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        path, _, query = self.path.partition("?")
        op = path[len(TOKEN) + 2:]
        q = dict(part.split("=", 1) for part in query.split("&") if "=" in part)
        if op.startswith("app/"):
            return proxy(self, "POST", op[4:], body)
        if op.startswith("api/"):
            return self.send(200, "application/octet-stream", call(op[4:], q, body))
        if op == "out":
            text = body.decode("utf-8", "replace")
            LOG.append(text)
            # The terminal shows the module's lines; its escape codes for
            # RootShell (links, notifications, progress) are left out.
            shown = re.sub(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)", "", text)
            shown = re.sub(r"[^\n]*\(if Safari did not open\)\n?", "", shown)
            shown = shown.replace("E-Sign setup is open in Safari.", "E-Sign setup is open in a-Shell's browser.")
            for before, after in WORDS:
                shown = shown.replace(before, after)
            try:
                with open(os.path.join(STATE, "esign.log"), "a") as log:
                    log.write(time.strftime("%H:%M:%S ") + re.sub(r"\x1b\[[0-9;]*m", "", shown))
            except OSError:
                pass
            sys.stdout.write(shown)
            sys.stdout.flush()
            return self.send(200, "text/plain", b"ok")
        if op == "start":
            # Before each run: a clean slate and Wi-Fi as it is now.
            FILES.reset()
            SOCKETS.reset()
            ANNOUNCER.stop()
            NETWORK.refresh()
            vpn = any(re.search(r"inet 10\.7\.\d+\.\d+", block) for block in re.split(r"\n(?=\w)", NETWORK.text) if block.startswith("utun"))
            note("start: Wi-Fi %s, %d IPv6, LocalDevVPN %s" % ("yes" if NETWORK.v4 else "NO", len(NETWORK.v6), "connected" if vpn else "NOT connected"))
            return self.send(200, "application/json", json.dumps({"wifi": bool(NETWORK.v4)}).encode())
        if op == "open":
            # A link that isn't the setup page (Settings, another app).
            target = body.decode()
            if not re.fullmatch(r"App-prefs:[A-Za-z&=_]*", target):
                return self.send(400, "text/plain", b"not allowed")
            threading.Thread(target=lambda: note("open settings: " + (run_command(["openurl", target]).strip()[:120] or "done")), daemon=True).start()
            return self.send(200, "text/plain", b"ok")
        if op == "quit":
            self.send(200, "text/plain", b"ok")
            FINISHED.set()
            return
        return self.send(404, "text/plain", b"Not found")


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # a-Shell's browser drops requests it no longer needs (when it goes
        # to the background): nothing to show for those.
        error = sys.exc_info()[1]
        if isinstance(error, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def open_browser(url):
    """a-Shell's own browser keeps a-Shell in front, so iOS keeps this
    program running. Safari would leave a-Shell in the background."""
    for command in (["internalbrowser", url],):
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=10)
            if done.returncode == 0:
                return True
        except Exception:
            continue
    return False


MODULE = None


def main():
    global MODULE, SERVER_PORT
    if "--version" in sys.argv[1:]:
        say("E-Sign installer for a-Shell " + VERSION)
        return
    if sys.argv[1:2] == ["log"]:
        # The last run's log, to share when something goes wrong.
        try:
            with open(os.path.join(STATE, "esign.log")) as log:
                say(log.read()[-20000:])
        except OSError:
            say("No log yet.")
        return
    say("\n  \x1b[1mE-Sign · AppleJr\x1b[0m  " + VERSION)
    say("  Keep a-Shell open until E-Sign is installed.\n")
    try:
        os.makedirs(STATE, exist_ok=True)
        # After an update hand-off, keep the older installer's lines.
        mode = "a" if handed_off() else "w"
        with open(os.path.join(STATE, "esign.log"), mode) as log:
            log.write("E-Sign for a-Shell %s, %s\n" % (VERSION, time.strftime("%Y-%m-%d %H:%M:%S")))
    except OSError:
        pass
    # Typing esign must install the latest E-Sign: an older esign gets the
    # current one and hands over to it (once; ESIGN_UPDATED stops a loop).
    own = os.path.abspath(__file__)
    if not handed_off() and not os.environ.get("ESIGN_MODULE"):
        say("  Checking for updates…")
        if self_update(own):
            say("  Got the latest installer. Starting it…\n")
            hand_off(own)
            return
    version = system_version()
    note("iOS %s" % (version or "unknown"))
    if too_old(version):
        say("  \x1b[31mThis needs iOS 27 or later.\x1b[0m This device has iOS %s." % version)
        say("  On iOS 26 and earlier, iOS has no \"Pair with E-Sign\" in Settings,")
        say("  so E-Sign can't be installed from a-Shell alone. Update iOS,")
        say("  or install E-Sign from a computer with Sideloadly, iLoader or Impactor.")
        say("  Details: applejr.net/sideload")
        return
    found = NETWORK.refresh()
    note(NETWORK.describe())
    if not found:
        say("  This iPhone's Wi-Fi address was not found.")
        for line in NETWORK.why_not():
            say("  " + line)
        say("  Still not working? Type: esign log  and send us what it shows.")
        return
    global ANNOUNCER
    ANNOUNCER = Announcer()
    # iOS asks for Local Network access only while a-Shell is in front:
    # ask now, with one mDNS question to this iPhone's own address.
    mdns_query("_remotepairing._tcp", 0.3)
    MODULE = fetch_module()
    server = Server(("127.0.0.1", 0), Handler)
    SERVER_PORT = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d/%s/" % (SERVER_PORT, TOKEN)
    if open_browser(url):
        say("  \x1b[32m✓\x1b[0m Setup is open in a-Shell's browser.")
    else:
        say("  Open this in a-Shell's browser:\n  internalbrowser " + url)
    say("  To go back to it from here: tap the globe button, or run esign again.\n")
    try:
        last = time.time()
        while not FINISHED.wait(1):
            # A second that took much longer: iOS paused a-Shell meanwhile.
            now = time.time()
            if now - last > 5:
                note("[a-Shell] paused by iOS for %d s" % (now - last))
            last = now
    except KeyboardInterrupt:
        pass
    server.shutdown()
    SOCKETS.reset()
    say("\n  E-Sign setup closed.")


# ─────────────────────── the page and the Worker ───────────────────────

PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>E-Sign setup</title>
<style>
:root{color-scheme:dark;--bg:#0e131c;--card:#161d29;--ink:#f2f5f9;--dim:#9aa6b5;--blue:#9fc3ff;--line:#263042}
button{color:#0e131c!important}button.plain{color:var(--blue)!important}
[hidden]{display:none!important}*{box-sizing:border-box}html,body{margin:0;height:100%;background:var(--bg);color:var(--ink);font:15px/1.4 -apple-system,system-ui,sans-serif}
body{display:flex;flex-direction:column}
header{display:flex;align-items:center;gap:10px;padding:calc(env(safe-area-inset-top) + 8px) 16px 8px;border-bottom:1px solid var(--line);background:var(--card)}
header b{font-size:16px}header span{color:var(--dim);font-size:13px;flex:1;text-align:right;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
main{flex:1;position:relative}
iframe{position:absolute;inset:0;width:100%;height:100%;border:0;background:var(--bg)}
.center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;text-align:center;gap:12px}
.bar{width:220px;height:6px;border-radius:3px;background:var(--line);overflow:hidden}.bar i{display:block;height:100%;width:0;background:var(--blue);transition:width .3s}
button{font:inherit;font-weight:600;border:0;border-radius:12px;padding:13px 18px;background:var(--blue);color:#fff;width:100%;max-width:340px}
button.plain{background:transparent;color:var(--blue)}
#sheet{position:fixed;left:0;right:0;bottom:0;background:var(--card);border-top-left-radius:16px;border-top-right-radius:16px;box-shadow:0 -8px 30px rgba(0,0,0,.25);padding:18px 18px calc(env(safe-area-inset-bottom) + 18px);display:none;flex-direction:column;gap:10px;align-items:center;text-align:center}
#sheet.show{display:flex}#sheet .pin{font:700 34px ui-monospace,Menlo,monospace;letter-spacing:4px}
#sheet ol{text-align:left;margin:0;padding-left:20px;color:var(--dim)}#sheet .hint{margin:0;color:var(--dim);font-size:13px}
video{position:fixed;width:2px;height:2px;opacity:.02;left:0;top:0;pointer-events:none}
</style></head><body>
<header><b>E-Sign · AppleJr</b><span id="status">Starting…</span></header>
<main>
<div class="center" id="loading"><div>Preparing the installer…</div><div class="bar"><i id="meter"></i></div></div>
<iframe id="frame" hidden title="E-Sign setup"></iframe>
<div class="center" id="ended" hidden><h2 id="endTitle"></h2><p id="endText"></p><button id="again">Run setup again</button><button class="plain" id="close">Close</button></div>
</main>
<div id="sheet" role="dialog" aria-labelledby="sheetTitle">
<b id="sheetTitle">Pair with E-Sign</b>
<div>Your pairing code</div><div class="pin" id="pin"></div>
<button id="keep">Open Settings</button>
<ol><li>In Settings, open <b>Privacy &amp; Security → Developer Mode</b>.</li>
<li>Tap <b>Pair with E-Sign</b> and enter this code.</li>
<li>Come back to a-Shell. Setup continues by itself.</li></ol>
<p class="hint" id="settingsHint" hidden>Settings did not open? Go to the Home Screen and open it yourself. The small window keeps showing the code.</p>
<button class="plain" id="hide">Hide</button>
</div>
<canvas id="canvas" width="640" height="360" hidden></canvas>
<video id="video" muted playsinline webkit-playsinline></video>
<script>
(() => {
  "use strict";
  const base = location.pathname;
  const $ = id => document.getElementById(id);
  let worker = null, pip = false, code = "", line2 = "", paired = false;

  function status(text) { $("status").textContent = text; }
  function post(path, body) { return fetch(base + path, { method: "POST", body: body || "" }); }

  function note(text) { post("out", "[page] " + text + "\n"); }

  // While Settings is in front, iOS keeps a-Shell (and this installer)
  // running only while it plays something: a picture-in-picture window,
  // drawn here with the code, and one second of silence on a loop. Both
  // start from a tap. a-Shell's browser plays video full screen on an
  // iPhone, so the video goes to picture-in-picture first, then plays, and
  // plays nowhere else.
  const canvas = $("canvas"), video = $("video"), ctx = canvas.getContext("2d");
  let flip = false;
  function draw() {
    ctx.fillStyle = "#0e131c"; ctx.fillRect(0, 0, 640, 360);
    // A canvas stream sends a frame only when the canvas changes.
    flip = !flip; ctx.fillStyle = flip ? "#0e131c" : "#0f141d"; ctx.fillRect(0, 0, 1, 1);
    ctx.textAlign = "center"; ctx.fillStyle = "#9fc3ff";
    ctx.font = "600 28px -apple-system, system-ui";
    ctx.fillText(paired ? "E-SIGN PAIRED" : (code && code !== "······" ? "PAIRING CODE" : "WAITING FOR SETTINGS"), 320, 70);
    ctx.fillStyle = "#fff";
    ctx.font = "700 96px ui-monospace, Menlo, monospace";
    ctx.fillText(paired ? "✓" : (code || "······"), 320, 195);
    ctx.font = "25px -apple-system, system-ui"; ctx.fillStyle = "#c9d1dc";
    ctx.fillText(paired ? "Go back to a-Shell. Setup continues there." : "Settings › Privacy & Security ›", 320, 265);
    ctx.fillText(paired ? "" : "Developer Mode › Pair with E-Sign", 320, 305);
  }
  setInterval(draw, 250);
  draw();
  // Attached now, so the video knows its size before the tap.
  if (canvas.captureStream) video.srcObject = canvas.captureStream(8);
  function silence() {
    const rate = 8000, n = rate, buf = new ArrayBuffer(44 + n * 2), d = new DataView(buf);
    const w = (o, t) => { for (let i = 0; i < t.length; i++) d.setUint8(o + i, t.charCodeAt(i)); };
    w(0, "RIFF"); d.setUint32(4, 36 + n * 2, true); w(8, "WAVEfmt "); d.setUint32(16, 16, true);
    d.setUint16(20, 1, true); d.setUint16(22, 1, true); d.setUint32(24, rate, true); d.setUint32(28, rate * 2, true);
    d.setUint16(32, 2, true); d.setUint16(34, 16, true); w(36, "data"); d.setUint32(40, n * 2, true);
    const audio = new Audio(URL.createObjectURL(new Blob([buf], { type: "audio/wav" })));
    audio.loop = true;
    return audio;
  }
  const quiet = silence();
  function toPip() {
    try {
      if (video.webkitSupportsPresentationMode && video.webkitSupportsPresentationMode("picture-in-picture")) {
        video.webkitSetPresentationMode("picture-in-picture");
      } else if (video.requestPictureInPicture) {
        video.requestPictureInPicture().catch(e => note("pip: " + e));
      }
    } catch (e) { note("pip: " + e); }
  }
  function startPip() {
    if (pip) return;
    pip = true;
    draw();
    quiet.play().catch(e => note("sound: " + e));
    toPip();
    video.play().catch(e => note("pip play: " + e));
    note("keep running: started");
  }
  function inPip() {
    return video.webkitPresentationMode === "picture-in-picture" || document.pictureInPictureElement === video;
  }
  video.addEventListener("webkitpresentationmodechanged", () => {
    if (pip && video.webkitPresentationMode === "fullscreen") toPip();
  });
  // Paused behind other apps: a muted video may play again without a tap.
  video.addEventListener("pause", () => { if (pip && inPip()) video.play().catch(() => {}); });
  document.addEventListener("visibilitychange", () => { if (pip && inPip()) video.play().catch(() => {}); });
  setInterval(() => {
    if (pip && inPip() && video.paused) video.play().catch(() => {});
    if (pip && quiet.paused) quiet.play().catch(() => {});
  }, 1000);
  // The picture-in-picture window closes once a-Shell is in front again;
  // the silence goes on until setup ends, so iOS keeps setup running if
  // a-Shell goes to the background while it signs or installs.
  function closeWindow() {
    try {
      if (video.webkitPresentationMode === "picture-in-picture") { video.pause(); video.webkitSetPresentationMode("inline"); }
      else if (document.pictureInPictureElement) { video.pause(); document.exitPictureInPicture(); }
    } catch (e) {}
  }
  function stopPip() {
    if (!pip) return;
    pip = false;
    quiet.pause();
    video.pause();
    closeWindow();
  }
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && paired && pip) setTimeout(closeWindow, 1500);
  });
  // Open Settings: keeps a-Shell running (from this tap) and asks a-Shell
  // to open Settings at Privacy & Security, where Developer Mode is.
  $("keep").onclick = () => {
    startPip();
    post("open", "App-prefs:Privacy");
    note("open settings: asked");
    setTimeout(() => { if (!document.hidden) $("settingsHint").hidden = false; }, 1500);
  };
  // The setup page's own pairing sheet would need an OK first: this page
  // shows the code and Open Settings instead.
  function closeOwnSheet(doc) {
    const own = doc && doc.getElementById("pair-sheet");
    if (own && own.open) { try { own.close(); } catch (e) {} }
  }
  // The setup page is this site's too: its Start pairing tap starts the
  // picture-in-picture window, which must start from a tap.
  $("frame").addEventListener("load", () => {
    let doc = null;
    try { doc = $("frame").contentDocument; } catch (e) {}
    if (!doc) return;
    closeOwnSheet(doc);
    new MutationObserver(() => closeOwnSheet(doc)).observe(doc.documentElement, { subtree: true, attributes: true, attributeFilter: ["open"] });
    doc.addEventListener("click", event => {
      const button = event.target.closest && event.target.closest("button");
      if (button && button.name === "action" && button.value === "yes" && /Start pairing/.test(button.textContent)) {
        code = ""; paired = false; startPip();
      }
    }, true);
  });
  $("hide").onclick = () => $("sheet").classList.remove("show");

  function notified(title, body) {
    const pin = /Pairing code (\d{3} \d{3})/.exec(title);
    if (pin) {
      code = pin[1]; paired = false;
      $("pin").textContent = code;
      draw();
      $("settingsHint").hidden = true;
      $("sheet").classList.add("show");
      try { closeOwnSheet($("frame").contentDocument); } catch (e) {}
    }
    if (/^E-Sign paired/.test(title)) {
      paired = true; draw();
      $("sheet").classList.remove("show");
      note("paired; a-Shell keeps running until setup ends");
    }
    status(title);
  }

  function ended(exit) {
    stopPip();
    $("frame").hidden = true; $("loading").hidden = true; $("ended").hidden = false;
    $("endTitle").textContent = exit === 0 ? "Setup finished" : "Setup stopped";
    $("endText").textContent = exit === 0 ? "If E-Sign was installed, open it from your Home Screen." : "Check Wi-Fi and LocalDevVPN, then run setup again.";
    status(exit === 0 ? "Finished" : "Stopped");
  }

  async function start() {
    $("ended").hidden = true; $("loading").hidden = false; $("frame").hidden = true;
    status("Starting…");
    await post("start");
    worker.postMessage({ start: true });
  }

  worker = new Worker(base + "worker.js");
  worker.onmessage = ({ data }) => {
    if (data.loaded !== undefined) $("meter").style.width = data.loaded + "%";
    if (data.open) {
      const local = /^http:\/\/127\.0\.0\.1:(\d+)\/(.*)$/.exec(data.open);
      if (local) {
        $("frame").src = base + "app/" + local[1] + "/" + local[2]; $("frame").hidden = false; $("loading").hidden = true;
        status("Setup is open");
      } else {
        post("open", data.open);
      }
    }
    if (data.notify) notified(data.notify[0], data.notify[1]);
    if (data.progress !== undefined) status(data.progress === null ? "" : "Working… " + data.progress + "%");
    if (data.exit !== undefined) {
      if (data.exit === 75) start(); else ended(data.exit);
    }
    if (data.crash) { status("Error"); ended(1); $("endText").textContent = data.crash; }
  };
  $("again").onclick = start;
  $("close").onclick = () => { post("quit"); status("Closed"); $("endText").textContent = "You can close this window."; };
  start();
})();
</script></body></html>
"""

WORKER = r"""
"use strict";
const base = self.location.pathname.replace(/worker\.js$/, "");
const td = new TextDecoder(), te = new TextEncoder();
let mod = null, memory = null, outBuffer = "";

class Exit { constructor(code) { this.code = code; } }

function call(op, query, body) {
  for (;;) {
    const x = new XMLHttpRequest();
    x.open("POST", base + "api/" + op + "?" + new URLSearchParams(query).toString(), false);
    x.responseType = "arraybuffer";
    x.send(body === undefined ? null : body);
    if (x.status !== 200) throw new Error("E-Sign's a-Shell side stopped answering (" + x.status + ")");
    const u = new Uint8Array(x.response);
    const nl = u.indexOf(10);
    const head = JSON.parse(td.decode(u.subarray(0, nl)));
    if (head.again) continue;
    head.data = u.subarray(nl + 1);
    return head;
  }
}

const mem8 = () => new Uint8Array(memory.buffer);
const view = () => new DataView(memory.buffer);
const bytes = (ptr, len) => mem8().slice(ptr, ptr + len);
const str = (ptr, len) => td.decode(mem8().subarray(ptr, ptr + len));
function iovecs(iovs, n) {
  const v = view(), list = [];
  for (let i = 0; i < n; i++) list.push([v.getUint32(iovs + i * 8, true), v.getUint32(iovs + i * 8 + 4, true)]);
  return list;
}

// What the module prints: lines for the terminal, and RootShell's escape
// codes, which this page acts on (open a link, a notification, progress).
function printed(text) {
  outBuffer += text;
  let m;
  const osc = /\x1b\](1337;OpenURL=:([A-Za-z0-9+/=]+)|777;notify;([^;\x07]*);([^\x07]*)|9;4;(\d)(?:;(\d+))?)\x07/g;
  while ((m = osc.exec(text))) {
    if (m[2]) postMessage({ open: atob(m[2]) });
    else if (m[3] !== undefined) postMessage({ notify: [m[3], m[4]] });
    else if (m[5] !== undefined) postMessage({ progress: m[5] === "1" ? Number(m[6] || 0) : null });
  }
  if (outBuffer.length > 0) {
    const x = new XMLHttpRequest();
    x.open("POST", base + "out", false);
    x.send(outBuffer);
    outBuffer = "";
  }
}

const STDIO = new Set([0, 1, 2]);
const ALL_RIGHTS = 0x1fffffffn;

function wasi() {
  const ok = 0;
  const filestat = (ptr, st) => {
    const v = view();
    v.setBigUint64(ptr, BigInt(st[0]), true); v.setBigUint64(ptr + 8, BigInt(st[1]), true);
    v.setUint8(ptr + 16, Number(st[2])); for (let i = 17; i < 24; i++) v.setUint8(ptr + i, 0);
    v.setBigUint64(ptr + 24, BigInt(st[3]), true); v.setBigUint64(ptr + 32, BigInt(st[4]), true);
    v.setBigUint64(ptr + 40, BigInt(st[5]), true); v.setBigUint64(ptr + 48, BigInt(st[6]), true);
    v.setBigUint64(ptr + 56, BigInt(st[7]), true);
  };
  const args = ["esign-full"], env = ["ESIGN_HOST=a-Shell"];
  const sizes = list => [list.length, list.reduce((n, s) => n + te.encode(s).length + 1, 0)];
  const fill = (list, ptrs, buf) => {
    const v = view(); let at = buf;
    list.forEach((s, i) => { const b = te.encode(s + "\0"); v.setUint32(ptrs + i * 4, at, true); mem8().set(b, at); at += b.length; });
    return ok;
  };
  return {
    args_sizes_get(c, s) { const [n, b] = sizes(args); view().setUint32(c, n, true); view().setUint32(s, b, true); return ok; },
    args_get(p, b) { return fill(args, p, b); },
    environ_sizes_get(c, s) { const [n, b] = sizes(env); view().setUint32(c, n, true); view().setUint32(s, b, true); return ok; },
    environ_get(p, b) { return fill(env, p, b); },
    clock_time_get(id, _precision, out) {
      const ns = id === 0 ? BigInt(Date.now()) * 1000000n : BigInt(Math.round((performance.timeOrigin + performance.now()) * 1e6));
      view().setBigUint64(out, ns, true); return ok;
    },
    random_get(ptr, len) {
      for (let at = 0; at < len; at += 65536) crypto.getRandomValues(new Uint8Array(memory.buffer, ptr + at, Math.min(65536, len - at)));
      return ok;
    },
    sched_yield() { return ok; },
    proc_exit(code) { throw new Exit(code); },
    poll_oneoff(inp, out, n, nout) {
      const v = view(); let wait = 0, events = 0;
      for (let i = 0; i < n; i++) {
        const s = inp + i * 48, tag = v.getUint8(s + 8);
        if (tag === 0) {
          let t = Number(v.getBigUint64(s + 24, true)) / 1e6;
          if (v.getUint16(s + 40, true) & 1) t -= Date.now();
          wait = Math.max(wait, t);
        }
      }
      if (wait > 0) {
        let left = wait;
        const until = Date.now() + wait;
        while (left > 0) { call("sleep", { ms: Math.ceil(left) }); left = until - Date.now(); }
      }
      for (let i = 0; i < n; i++) {
        const s = inp + i * 48, e = out + events * 32;
        v.setBigUint64(e, v.getBigUint64(s, true), true);
        v.setUint16(e + 8, 0, true); v.setUint8(e + 10, v.getUint8(s + 8));
        for (let k = 11; k < 32; k++) v.setUint8(e + k, 0);
        events++;
      }
      v.setUint32(nout, events, true); return ok;
    },
    fd_prestat_get(fd, ptr) {
      if (fd !== 3) return 8;
      view().setUint8(ptr, 0); view().setUint32(ptr + 4, 1, true); return ok;
    },
    fd_prestat_dir_name(fd, ptr, len) {
      if (fd !== 3) return 8;
      mem8()[ptr] = 46; return ok;
    },
    fd_fdstat_get(fd, ptr) {
      const v = view();
      let type = 2, flags = 0;
      if (!STDIO.has(fd)) { const r = call("fd_fdstat_get", { fd }); if (r.e) return r.e; type = r.type; flags = r.flags; }
      v.setUint8(ptr, type); v.setUint8(ptr + 1, 0); v.setUint16(ptr + 2, flags, true); v.setUint32(ptr + 4, 0, true);
      v.setBigUint64(ptr + 8, ALL_RIGHTS, true); v.setBigUint64(ptr + 16, ALL_RIGHTS, true);
      return ok;
    },
    fd_fdstat_set_flags() { return ok; },
    fd_filestat_get(fd, ptr) {
      if (STDIO.has(fd)) { filestat(ptr, [0, 0, 2, 1, 0, 0, 0, 0]); return ok; }
      const r = call("fd_filestat_get", { fd }); if (r.e) return r.e; filestat(ptr, r.st); return ok;
    },
    fd_filestat_set_size(fd, size) { return call("fd_filestat_set_size", { fd, size: size.toString() }).e; },
    fd_read(fd, iovs, n, nread) {
      const list = iovecs(iovs, n), total = list.reduce((a, [, l]) => a + l, 0);
      if (fd === 0) { view().setUint32(nread, 0, true); return ok; }
      const r = call("fd_read", { fd, len: total }); if (r.e) return r.e;
      let at = 0; const m = mem8();
      for (const [p, l] of list) { const piece = r.data.subarray(at, at + l); m.set(piece, p); at += piece.length; if (piece.length < l) break; }
      view().setUint32(nread, at, true); return ok;
    },
    fd_write(fd, iovs, n, nwritten) {
      const list = iovecs(iovs, n), total = list.reduce((a, [, l]) => a + l, 0);
      const all = new Uint8Array(total); let at = 0;
      for (const [p, l] of list) { all.set(mem8().subarray(p, p + l), at); at += l; }
      if (fd === 1 || fd === 2) { printed(td.decode(all)); view().setUint32(nwritten, total, true); return ok; }
      const r = call("fd_write", { fd }, all); if (r.e) return r.e;
      view().setUint32(nwritten, r.v, true); return ok;
    },
    fd_seek(fd, offset, whence, out) {
      if (STDIO.has(fd)) return 70;
      const r = call("fd_seek", { fd, offset: offset.toString(), whence }); if (r.e) return r.e;
      view().setBigUint64(out, BigInt(r.v), true); return ok;
    },
    fd_close(fd) { if (STDIO.has(fd)) return ok; return call("fd_close", { fd }).e; },
    fd_sync(fd) { if (STDIO.has(fd)) return ok; return call("fd_sync", { fd }).e; },
    fd_readdir(fd, buf, len, cookie, used) {
      const r = call("fd_readdir", { fd, len, cookie: cookie.toString() }); if (r.e) return r.e;
      mem8().set(r.data, buf); view().setUint32(used, r.data.length, true); return ok;
    },
    path_open(fd, _dirflags, p, l, oflags, rights, _inherit, fdflags, out) {
      const r = call("path_open", { fd, oflags, rights: rights.toString(), fdflags }, bytes(p, l)); if (r.e) return r.e;
      view().setUint32(out, r.v, true); return ok;
    },
    path_create_directory(fd, p, l) { return call("path_create_directory", { fd }, bytes(p, l)).e; },
    path_filestat_get(fd, flags, p, l, ptr) {
      const r = call("path_filestat_get", { fd, flags }, bytes(p, l)); if (r.e) return r.e; filestat(ptr, r.st); return ok;
    },
    path_readlink() { return 28; },
    path_remove_directory(fd, p, l) { return call("path_remove_directory", { fd }, bytes(p, l)).e; },
    path_unlink_file(fd, p, l) { return call("path_unlink_file", { fd }, bytes(p, l)).e; },
    path_rename(fd, p, l, fd2, p2, l2) {
      const both = new Uint8Array(l + 1 + l2); both.set(bytes(p, l)); both.set(bytes(p2, l2), l + 1);
      return call("path_rename", { fd, fd2 }, both).e;
    },
  };
}

// rootshell's socket calls (net.rs), answered by Python's sockets.
const timeouts = new Map();
function sockets() {
  const out32 = (ptr, value) => view().setUint32(ptr, value >>> 0, true);
  const s = {
    rootshell_socket_socket(domain, kind, out) { const r = call("socket", { kind }); if (!r.e) out32(out, r.v); return r.e; },
    rootshell_socket_bind(fd, a, l) { return call("bind", { fd }, bytes(a, l)).e; },
    rootshell_socket_listen(fd, backlog) { return call("listen", { fd, backlog }).e; },
    rootshell_socket_accept(fd, out) { const r = call("accept", { fd }); if (!r.e) out32(out, r.v); return r.e; },
    rootshell_socket_connect(fd, a, l) { return call("connect", { fd }, bytes(a, l)).e; },
    rootshell_socket_connect_host(fd, h, l, port) { return call("connect_host", { fd, port }, bytes(h, l)).e; },
    rootshell_socket_tls_connect_host(fd, h, l, port) { return call("tls_connect_host", { fd, port }, bytes(h, l)).e; },
    rootshell_socket_send(fd, b, l, out) { const r = call("send", { fd }, bytes(b, l)); if (!r.e) out32(out, r.v); return r.e; },
    rootshell_socket_recv(fd, b, l, out) {
      const limit = timeouts.get(fd) || 0;
      const until = limit ? Date.now() + limit : 0;
      for (;;) {
        const wait = until ? Math.max(0, until - Date.now()) : -1;
        const r = call("recv", { fd, len: l, wait });
        if (r.e) return r.e;
        mem8().set(r.data, b); out32(out, r.data.length); return 0;
      }
    },
    rootshell_socket_sendto(fd, b, l, a, al, out) {
      const addr = Array.from(bytes(a, al), x => x.toString(16).padStart(2, "0")).join("");
      const r = call("sendto", { fd, addr }, bytes(b, l)); if (!r.e) out32(out, r.v); return r.e;
    },
    rootshell_socket_close(fd) { timeouts.delete(fd); return call("close", { fd }).e; },
  };
  const env = {
    rootshell_socket_set_recv_timeout(fd, ms) {
      if (fd < 0) return 8;
      const r = call("set_recv_timeout", { fd, ms: ms >>> 0 }); if (!r.e) timeouts.set(fd, ms >>> 0); return r.e;
    },
    rootshell_socket_bonjour_lookup(k, kl, ms, out, max, outLen) {
      const r = call("bonjour", { ms: ms >>> 0 }, bytes(k, kl)); if (r.e) return r.e;
      if (r.data.length > max) return 42;
      mem8().set(r.data, out); out32(outLen, r.data.length); return 0;
    },
  };
  return { rootshell_socket: s, env };
}

async function load() {
  if (mod) return mod;
  const answer = await fetch(base + "module.wasm");
  const total = Number(answer.headers.get("Content-Length")) || 0;
  const reader = answer.body.getReader(); const parts = []; let got = 0;
  for (;;) {
    const { done, value } = await reader.read(); if (done) break;
    parts.push(value); got += value.length;
    if (total) postMessage({ loaded: Math.floor(got * 90 / total) });
  }
  const all = new Uint8Array(got); let at = 0; for (const p of parts) { all.set(p, at); at += p.length; }
  mod = await WebAssembly.compile(all);
  postMessage({ loaded: 100 });
  return mod;
}

onmessage = async ({ data }) => {
  if (!data.start) return;
  try {
    const m = await load();
    const { rootshell_socket, env } = sockets();
    const instance = await WebAssembly.instantiate(m, { wasi_snapshot_preview1: wasi(), rootshell_socket, env });
    memory = instance.exports.memory;
    timeouts.clear();
    let code = 0;
    try { instance.exports._start(); } catch (e) { if (e instanceof Exit) code = e.code; else throw e; }
    postMessage({ exit: code });
  } catch (e) {
    postMessage({ crash: String(e && e.message || e) });
  }
};
"""


if __name__ == "__main__":
    main()
