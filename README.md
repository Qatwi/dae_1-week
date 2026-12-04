# ⚡ NetReaper v5.2

### Advanced Network Reconnaissance & Vulnerability Intelligence

NetReaper is a Python-based cybersecurity network scanner designed to identify open ports, detect running services, analyze service versions, and correlate discovered information with publicly documented vulnerabilities.

The project integrates network reconnaissance, vulnerability intelligence sources, and security analysis capabilities into a single workflow.

It was developed as a practical cybersecurity learning project for authorized network assessments and controlled laboratory environments.

---
![image_alt](https://github.com/Qatwi/dae_1-week/blob/main/Screenshot_20261203_201659.png?raw=true)

https://github.com/Qatwi/dae_1-week/blob/main/Screenshot_20261203_201659.png?raw=true

## 🚀 Features

- **Network Scanning:** Port discovery and service identification using Nmap.
- **Service Detection:** Identification of running services and available version information.
- **Operating System Fingerprinting:** Attempts to identify the target operating system.
- **Vulnerability Analysis:** Compares discovered service information against known vulnerability signatures.
- **CVE Intelligence:** Enriches findings using public vulnerability information sources.
- **EPSS Integration:** Adds vulnerability exploitation probability information where available.
- **Metasploit Integration:** Supports interaction with Metasploit Framework through RPC.
- **Packet Analysis:** Uses Scapy for network packet inspection and monitoring.
- **Data Analysis:** Uses Pandas to organize, process, and export scan results.
- **Reporting:** Generates structured security findings and CSV exports.
- **Progress Monitoring:** Provides visual feedback during scanning operations.



![image_alt](https://github.com/Qatwi/dae_1-week/blob/main/imagen_0.png?raw=true)




## 🧠 Architecture

NetReaper follows a multi-stage analysis workflow:

1. **Target Selection** — Receives the target IP address.
2. **Port Scanning** — Identifies accessible ports using Nmap.
3. **Service Identification** — Collects service and version information.
4. **Vulnerability Analysis** — Evaluates discovered information against known vulnerability references.
5. **CVE Enrichment** — Retrieves additional vulnerability intelligence.
6. **Security Analysis** — Organizes and evaluates the collected information.
7. **Reporting** — Produces structured results for further investigation.

## 🛠️ Technologies

| Technology | Purpose |
|---|---|
| Python 3 | Main programming language |
| Nmap | Network and port scanning |
| python-nmap | Python integration with Nmap |
| Scapy | Packet analysis |
| Pandas | Data processing and reporting |
| Metasploit Framework | Security testing integration |
| NVD | Public CVE information |
| CIRCL | Vulnerability intelligence |
| MITRE | CVE references |
| EPSS | Exploitation probability scoring |

## 📦 Installation

### 1. Clone the repository

```bash
git clone https://github.com/Qatwi/dae_1-week.git
cd dae_1-week
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
```

### 3. Activate the environment

```bash
source .venv/bin/activate
```

### 4. Install Nmap

On Parrot OS or Debian-based distributions:

```bash
sudo apt update
sudo apt install nmap
```

### 5. Install Python dependencies

```bash
pip install python-nmap scapy pandas pymetasploit3 psutil
```

*Additional dependencies may be required depending on the enabled modules.*

## ▶️ Usage

Navigate to the directory containing the scanner:

```bash
cd cybersecurity_basics_1
```

Run:

```bash
python3 scanner.py
```

Enter an authorized target IP address when prompted.

## 🔐 Security and Responsible Use

NetReaper is intended for educational purposes, authorized security assessments, and controlled laboratory environments.

- Only scan systems and networks for which you have explicit authorization.
- Vulnerability matches are indicators for further investigation, not automatic proof of exploitation.
- CVE correlation depends on the accuracy of service and version identification.
- Metasploit exploit execution should remain disabled during demonstrations unless explicitly authorized within a controlled lab.

## 🎓 Project Background

NetReaper was developed as part of practical cybersecurity learning, exploring network reconnaissance, vulnerability intelligence, Python programming, and security analysis.

The project demonstrates the integration of several cybersecurity technologies into a unified scanning workflow.

## 👨‍💻 Author

**Qatwi**

GitHub: https://github.com/Qatwi

---

*NetReaper — Scan. Identify. Analyze. Understand.*
