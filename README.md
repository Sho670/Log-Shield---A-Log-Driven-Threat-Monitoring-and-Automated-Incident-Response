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
