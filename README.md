# Log-Shield---A-Log-Driven-Threat-Monitoring-and-Automated-Incident-Response
 Log Shield is a self-hosted SIEM and incident response automation. It normalizes authentication, firewall, and other logs for analysis and a configurable machine learning model. Alerts can carry MITRE ATTCK technique tags and support analyst-directed threat intelligence. High and critical alerts can trigger instant email notification on the phone.


🛡️ Log Shield
Self-Hosted Security Information and Event Management (SIEM) & Automated Incident Response Platform
<p align="center">
<strong>Centralized Log Monitoring | Machine Learning-Based Threat Detection | MITRE ATT&CK Mapping | Automated Incident Response</strong>
</p>

---

🛡️ Introduction
Log Shield is a self-hosted Security Information and Event Management (SIEM) platform designed to collect, normalize, analyze, and monitor security-related logs from multiple operating systems and network security sources.

The primary objective of Log Shield is to provide centralized security monitoring with intelligent threat detection and incident response automation.

The platform collects authentication logs, firewall logs, Windows event logs, Linux system logs, and other supported security events. These logs are transformed into a standardized format and processed through configurable machine learning models to identify suspicious activities, anomalies, and potentially malicious behavior.

Log Shield combines traditional security monitoring techniques with machine learning algorithms such as:

Decision Tree

Random Forest

Detected events are converted into actionable security alerts. Alerts can be enriched with MITRE ATT&CK technique mappings and analyst-directed threat intelligence information.

Additionally, Log Shield integrates workflow automation using n8n, enabling automated notification and incident response workflows.

High and critical severity alerts can trigger immediate email notifications, allowing security analysts to receive incident information directly on their mobile devices.

The platform is designed to be self-hosted using Docker, providing organizations and security researchers with greater control over their security data and deployment environment.


---

Project Overview
Log Shield aims to simplify security monitoring by combining log management, threat detection, alert prioritization, threat intelligence, and response automation into a centralized platform.

Instead of manually inspecting logs from different systems, security analysts can use Log Shield to monitor security events through a unified dashboard.

Main Capabilities

1.Centralized log collection from Linux and Windows environments.

2.Collection and processing of authentication and firewall logs.

3.Log parsing, normalization, and enrichment.

4.Machine learning-based suspicious activity detection.

5.Configurable Decision Tree and Random Forest models.

6.Security alert generation with severity classification.

7.MITRE ATT&CK technique tagging.

8.Analyst-directed threat intelligence investigation.

9.Automated workflows using n8n.

10.Email notifications for high and critical alerts.

11.Centralized security monitoring dashboard.

12.Self-hosted deployment using Docker.

Project Vision

To build an accessible, modular, and intelligent SIEM platform that helps security teams detect suspicious activities, investigate potential threats, and respond to security incidents efficiently.


---

❗ Problem Statement

Modern IT environments generate enormous amounts of security-related log data from operating systems, applications, servers, firewalls, and network devices.

Monitoring these logs manually is difficult because of several challenges:

Logs are generated in different formats.

Security events are distributed across multiple systems.

Identifying suspicious authentication patterns requires continuous monitoring.

Traditional rule-based detection may fail to identify certain unusual behaviors.

Security analysts must correlate multiple events to understand an incident.

Critical security alerts may go unnoticed without an effective notification mechanism.

Threat intelligence investigation often requires switching between multiple tools.

Incident response processes can involve repetitive manual tasks.

Many existing enterprise SIEM solutions can also be expensive or complicated to deploy for smaller organizations, laboratories, and individual security researchers.

Proposed Solution

Log Shield addresses these challenges by providing a self-hosted security monitoring platform that:

Collects logs from multiple sources.

Converts heterogeneous logs into a common schema.

Uses configurable machine learning models to identify suspicious behavior.

Generates structured and prioritized security alerts.

Associates alerts with relevant MITRE ATT&CK techniques.

Supports analyst-directed threat intelligence enrichment.

Automates selected incident response workflows.

Sends immediate email notifications for high-priority security events.


---

🏗️ System Architecture
Log Shield follows a modular architecture consisting of log collection, ingestion, normalization, detection, alert management, threat intelligence, and response automation components.

High-Level Architecture

```text
                ┌───────────────────────────┐
                │       LOG SOURCES         │
                └───────────────────────────┘
                           │
           ┌───────────────┼────────────────┐
           │               │                │
           ▼               ▼                ▼
     Linux Logs       Windows Logs     Firewall Logs
           │               │                │
           └───────────────┼────────────────┘
                           │
                           ▼
                ┌────────────────────┐
                │   LOG INGESTION    │
                │                    │
                │   Collection API   │
                └────────────────────┘
                           │
                           ▼
                ┌────────────────────┐
                │ LOG NORMALIZATION  │
                │                    │
                │ Parsing & Mapping  │
                └────────────────────┘
                           │
                           ▼
                ┌────────────────────┐
                │   LOG STORAGE      │
                │                    │
                │ PostgreSQL         │
                │ MongoDB            │
                └────────────────────┘
                           │
                           ▼
                ┌────────────────────┐
                │  DETECTION ENGINE  │
                │                    │
                │ Decision Tree      │
                │ Random Forest      │
                └────────────────────┘
                           │
                           ▼
                ┌────────────────────┐
                │   ALERT ENGINE     │
                │                    │
                │ Severity           │
                │ MITRE ATT&CK       │
                └────────────────────┘
                           │
               ┌───────────┴───────────┐
               │                       │
               ▼                       ▼
      ┌─────────────────┐     ┌─────────────────┐
      │ Threat          │     │ Analyst         │
      │ Intelligence    │     │ Dashboard       │
      └─────────────────┘     └─────────────────┘
               │                       │
               └───────────┬───────────┘
                           │
                           ▼
                ┌────────────────────┐
                │  n8n AUTOMATION    │
                │                    │
                │ Enrichment         │
                │ Notification       │
                │ Response Workflows │
                └────────────────────┘
                           │
                           ▼
                ┌────────────────────┐
                │ EMAIL NOTIFICATION │
                │                    │
                │ High / Critical    │
                └────────────────────┘

```

Architecture Explanation

1. Log Sources

Security events are generated by different systems, including Windows machines, Linux servers, firewalls, and other supported infrastructure.

2. Log Ingestion

The ingestion layer receives log events and forwards them to the backend for processing.

3. Log Normalization

Incoming logs are parsed and converted into a standardized schema.

4. Storage Layer

PostgreSQL and MongoDB are used to maintain structured application data and flexible log-related data.

5. Detection Engine

The detection engine processes normalized events using configurable machine learning models and detection logic.

6. Alert Engine

Suspicious events are converted into alerts with severity levels and contextual information.

7. Threat Intelligence

Analysts can investigate indicators associated with alerts and attach relevant intelligence findings.

8. Automation Layer

n8n manages configured workflows for alert enrichment, notification, and selected response activities.

9. Notification Layer

High and critical alerts can trigger email notifications that analysts can access from their phones or computers.


---
## 🧰 Tech Stack

| Category | Technology | Description |
|:---|:---|:---|
| Frontend | React.js | User interface |
| Backend | Node.js | Backend services |
| Backend | FastAPI | Log processing APIs |
| Database | PostgreSQL | Relational data storage |
| Database | MongoDB | Log data storage |
| Query Language | SQL | Database management |
| Containerization | Docker | Application deployment |
| Programming Language | Python | ML and log processing |
| Machine Learning | Scikit-learn | ML implementation |
| ML Algorithm | Decision Tree | Event classification |
| ML Algorithm | Random Forest | Threat classification |
| Automation | n8n | Workflow automation |
| Operating System | Linux | System log monitoring |
| Operating System | Windows | Event log monitoring |




---

🧪 Testing

Testing is an important part of ensuring that Log Shield functions correctly.

The following testing categories are recommended.

1. Unit Testing
   
Test individual components independently.

Examples:

Log parsers.

Normalization functions.

Feature extraction.

ML prediction functions.

Severity classification.

Alert generation.

2. Integration Testing
   
Verify communication between different components.

Examples:

React and Node.js API communication.

Node.js and FastAPI communication.

FastAPI and PostgreSQL.

FastAPI and MongoDB.

Alert engine and n8n.

Notification service and SMTP.

3. Machine Learning Testing
   
Evaluate:

Accuracy.

Precision.

Recall.

F1-score.

Confusion matrix.

False-positive rate.

False-negative rate.

4. API Testing
   
Test API functionality, validation, authentication, and error handling.

FastAPI provides interactive API documentation through Swagger UI when enabled.

5. Docker Testing
   
Verify:

Container startup.

Service dependencies.

Database persistence.

Internal service communication.

Restart behavior.

Environment configuration.

6. End-to-End Testing
   
Validate the complete workflow:


```text
Log Generation
      |
      ▼
Log Collection
      |
      ▼
Normalization
      |
      ▼
Storage
      |
      ▼
ML Detection
      |
      ▼
Alert Generation
      |
      ▼
n8n Automation
      |
      ▼
Email Notification
      |
      ▼
Analyst Investigation

```

---

