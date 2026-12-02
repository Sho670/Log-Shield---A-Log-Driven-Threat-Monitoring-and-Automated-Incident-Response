"""
A curated subset of the MITRE ATT&CK (Enterprise) framework covering the
techniques relevant to LogSHIELD's detections.

This is intentionally a hand-picked subset rather than the full ~600-technique
matrix, since embedding the entire framework isn't necessary for the
detections this platform implements. Source technique IDs/names are public
domain data from https://attack.mitre.org (Enterprise ATT&CK).
"""
from typing import Dict, Optional, TypedDict


class Technique(TypedDict):
    id: str
    name: str
    tactic: str
    url: str


TECHNIQUES: Dict[str, Technique] = {
    "T1110": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1110.003": {
        "id": "T1110.003",
        "name": "Password Spraying",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/003/",
    },
    "T1078": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    "T1595": {
        "id": "T1595",
        "name": "Active Scanning",
        "tactic": "Reconnaissance",
        "url": "https://attack.mitre.org/techniques/T1595/",
    },
    "T1046": {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "T1190": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "T1059": {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/",
    },
    "T1068": {
        "id": "T1068",
        "name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1068/",
    },
    "T1548": {
        "id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation, Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1548/",
    },
    "T1041": {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "url": "https://attack.mitre.org/techniques/T1041/",
    },
    "T1530": {
        "id": "T1530",
        "name": "Data from Cloud Storage",
        "tactic": "Collection",
        "url": "https://attack.mitre.org/techniques/T1530/",
    },
    "T1036": {
        "id": "T1036",
        "name": "Masquerading",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1036/",
    },
    "T1055": {
        "id": "T1055",
        "name": "Process Injection",
        "tactic": "Defense Evasion, Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1055/",
    },
    "T1204": {
        "id": "T1204",
        "name": "User Execution",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1204/",
    },
    "T1531": {
        "id": "T1531",
        "name": "Account Access Removal",
        "tactic": "Impact",
        "url": "https://attack.mitre.org/techniques/T1531/",
    },
    "T1071": {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
    "T1499": {
        "id": "T1499",
        "name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "url": "https://attack.mitre.org/techniques/T1499/",
    },
}


def get_technique(technique_id: Optional[str]) -> Optional[Technique]:
    if not technique_id:
        return None
    return TECHNIQUES.get(technique_id)


def list_techniques() -> Dict[str, Technique]:
    return TECHNIQUES
