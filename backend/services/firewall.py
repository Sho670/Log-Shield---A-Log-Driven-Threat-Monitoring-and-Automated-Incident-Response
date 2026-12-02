"""
Real, kernel-level IP blocking for LogSHIELD's own backend, using iptables.

Scope, stated plainly: this blocks traffic to the LogSHIELD backend
container itself (its own network namespace) - it does NOT reach out and
configure your host machine's firewall, your router, or any external
infrastructure. A blocked IP genuinely cannot reach LogSHIELD's API
anymore once applied, which is a real and testable enforcement action, but
it protects LogSHIELD, not your entire network. If you want the block
propagated to your actual perimeter (a real firewall, cloud security
group, etc.), see n8n/README.md for wiring that in separately - that part
necessarily depends on your specific infrastructure and credentials,
which this project has no way to safely guess or test against.

Requires the backend container to run with the NET_ADMIN capability (see
docker-compose.yml) and the `iptables` package (see backend/Dockerfile).
Every function degrades gracefully (returns a status dict, never raises)
if either of those isn't available - e.g. because someone runs the backend
outside Docker, or without the added capability.
"""
import subprocess
from typing import Any, Dict

from loguru import logger

_IPTABLES = "iptables"


def _run(args: list) -> subprocess.CompletedProcess:
    return subprocess.run(
        [_IPTABLES, *args],
        capture_output=True,
        text=True,
        timeout=5,
    )


def is_available() -> bool:
    """Check whether iptables is installed and this process has permission
    to use it (i.e. NET_ADMIN capability is actually granted)."""
    try:
        result = _run(["-L", "INPUT", "-n"])
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def _rule_exists(ip_address: str) -> bool:
    result = _run(["-C", "INPUT", "-s", ip_address, "-j", "DROP"])
    return result.returncode == 0


def block_ip(ip_address: str) -> Dict[str, Any]:
    """Insert a DROP rule for this IP. Idempotent - if the rule already
    exists, this is a no-op success rather than a duplicate rule."""
    try:
        if _rule_exists(ip_address):
            return {"applied": True, "already_blocked": True}

        result = _run(["-I", "INPUT", "-s", ip_address, "-j", "DROP"])
        if result.returncode != 0:
            logger.warning("iptables block failed for {}: {}", ip_address, result.stderr.strip())
            return {"applied": False, "reason": result.stderr.strip() or "iptables command failed"}

        logger.info("Firewall: blocked {} at the kernel level (iptables)", ip_address)
        return {"applied": True, "already_blocked": False}
    except FileNotFoundError:
        return {"applied": False, "reason": "iptables not installed in this container"}
    except subprocess.TimeoutExpired:
        return {"applied": False, "reason": "iptables command timed out"}
    except PermissionError:
        return {"applied": False, "reason": "permission denied - container needs NET_ADMIN capability"}
    except OSError as exc:
        return {"applied": False, "reason": str(exc)}


def unblock_ip(ip_address: str) -> Dict[str, Any]:
    """Remove the DROP rule for this IP, if present."""
    try:
        if not _rule_exists(ip_address):
            return {"removed": True, "was_blocked": False}

        result = _run(["-D", "INPUT", "-s", ip_address, "-j", "DROP"])
        if result.returncode != 0:
            logger.warning("iptables unblock failed for {}: {}", ip_address, result.stderr.strip())
            return {"removed": False, "reason": result.stderr.strip() or "iptables command failed"}

        logger.info("Firewall: unblocked {}", ip_address)
        return {"removed": True, "was_blocked": True}
    except FileNotFoundError:
        return {"removed": False, "reason": "iptables not installed in this container"}
    except subprocess.TimeoutExpired:
        return {"removed": False, "reason": "iptables command timed out"}
    except PermissionError:
        return {"removed": False, "reason": "permission denied - container needs NET_ADMIN capability"}
    except OSError as exc:
        return {"removed": False, "reason": str(exc)}


def list_blocked_ips() -> list:
    """Return the IPs currently DROP-blocked at the kernel level (ground
    truth from iptables itself, useful for reconciling against the
    database's view of what's blocked)."""
    try:
        result = _run(["-L", "INPUT", "-n"])
        if result.returncode != 0:
            return []
        ips = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "DROP":
                ips.append(parts[3])
        return ips
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return []
