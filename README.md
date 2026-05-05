# 🔍 Log Analyzer & Threat Detector

## 📌 Overview

Modern systems generate massive volumes of logs, but without analysis, those logs provide little security value. This project simulates a **lightweight Security Information and Event Management (SIEM)-style pipeline** that transforms raw SSH authentication logs into actionable security insights.

The Log Analyzer ingests raw system logs, extracts structured authentication events, detects suspicious activity patterns (such as brute-force attempts), and generates both human-readable and machine-readable reports.

---

## 🎯 Objectives

- Demonstrate foundational **blue team cybersecurity skills**
- Simulate **real-world log analysis and threat detection workflows**
- Apply detection logic aligned with **Security+ and CySA+ domains**
- Showcase **Python-based automation and security engineering**

---

## ⚙️ Core Features

- 🔎 **Log Parsing**
  - Extracts structured authentication events from raw SSH logs
  - Supports both successful and failed login attempts

- 🚨 **Threat Detection Engine**
  - Identifies:
    - Brute force attacks
    - High activity IPs
    - Credential guessing patterns
    - Multiple username targeting
    - Suspicious success after failures

- 📊 **Reporting**
  - Human-readable CLI output
  - Machine-readable JSON export
  - Severity classification (Low / Medium / High)

- 📁 **Structured Output**
  - Organized outputs into `/output` directory:
    - `parsed_logs.json`
    - `detections.json`
    - `report.json`

---

## 🏗️ Project Structure
```
log-analyzer/  
│  
├── logs/  
│ └── sample_auth.log  
│  
├── src/  
│ ├── parser.py # Extracts structured log data  
│ ├── detector.py # Applies detection logic  
│ ├── reporter.py # Generates reports  
│ └── main.py # Orchestrates pipeline  
│  
├── output/  
│ ├── parsed_logs.json  
│ ├── detections.json  
│ └── report.json  
│  
├── README.md  
├── requirements.txt  
└── .gitignore
```

---

## 🚀 How It Works

### 1. Log Parsing
Raw SSH logs (e.g., `/var/log/auth.log`) are processed using regex to extract:

- Source IP address
- Authentication status (success / failure)
- Target username

---

### 2. Detection Engine

Aggregates behavior per IP and applies detection rules:

| Detection Rule | Description |
|------|------|
| Brute Force Detection | Multiple failed login attempts from a single IP |
| High Activity Detection | Excessive total authentication attempts |
| Credential Compromise Indicator | Failed attempts followed by a successful login |
| Account Enumeration | Multiple usernames targeted by a single IP |

---

### 3. Reporting

Outputs:

- 📟 Console report (analyst-friendly)
- 📄 JSON report (machine-readable)

Example:
==== Log Analysis Report ====

Suspicious IPs:

-   203.0.113.5  
    Severity: Medium  
    Alert(s): Brute force suspected  
    Failed Attempts: 3
 
 
---

## 🧪 How to Run

```bash
cd log-analyzer
python src/main.py
```
Output will be generated in the ***/output*** directory.

---
## 🧠 Cybersecurity Concepts Demonstrated

### 🔐 CompTIA Security+ Domains

-   **Threat Detection & Response**
    -   Identification of brute-force attacks
    -   Detection of anomalous login patterns
-   **Security Operations**
    -   Log analysis workflows
    -   Event correlation
-   **Identity & Access Management (IAM)**
    -   Authentication event tracking
    -   Credential abuse detection
-   **Security Architecture & Controls**
    -   Defense-in-depth via monitoring
    -   Detection-based security controls
---
### 🛡️ CompTIA CySA+ Concepts

-   Behavioral analytics for anomaly detection
-   Indicators of compromise (IOCs)
-   Threat detection using log data
-   Basic SIEM-style event processing
---
## 🧬 MITRE ATT&CK Mapping


| Technique | Description |
|------|------|
| ***T1110 - Brute Force*** | Repeated password guessing attempts |
| ***T1078 - Valid Accounts*** | Successful login after repeated failures |
| ***T1087 - Account Discovery*** | Attempting multiple usernames |
| ***T1046 - Network Service Scanning (related)*** | High-volume connection attempts |
---
## 📈 Example Findings (From Sample Log)

The analyzer identifies:

-   Multiple brute-force attempts from external IPs
-   Suspicious authentication patterns involving repeated failures
-   High-frequency login attempts indicative of automation or scanning

Example source log:

> `Failed password for invalid user admin from 203.0.113.5...`
---
## 🔧 Technologies Used

-   Python (Standard Library)
-   Regex (`re`)
-   JSON processing
-   File I/O
---
## 💡 Why This Project Matters

This project demonstrates the ability to:

-   Translate raw system data into actionable security insights
-   Build detection logic grounded in real-world attack patterns
-   Understand authentication-based attack vectors
-   Implement security tooling from scratch
---
## 📎 Developed by Casey Bonner

Developed as part of a cybersecurity portfolio demonstrating foundational skills in:

-   Log analysis
-   Threat detection
-   Security automation
-   Blue team operations
