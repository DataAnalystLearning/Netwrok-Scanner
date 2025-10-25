# utils.py
import subprocess
import socket
import re
import platform
import ipaddress
import time
import logging
from typing import List, Tuple, Optional

# Optional: Load config for advanced features
try:
    from config import load_config
    _config = load_config("config.json")
    NETWORK_IPS = _config.get("network_ips", [".1"])
except Exception as e:
    logger.debug(f"Failed to load network_ips from config: {e}")
    NETWORK_IPS = [".1"]  # fallback

logger = logging.getLogger(__name__)

def ping_host_with_latency(host: str, count: int = 1, timeout_ms: int = 200) -> Tuple[bool, Optional[float]]:
    param = "-n" if platform.system().lower() == "windows" else "-c"
    timeout_param = "-w" if platform.system().lower() == "windows" else "-W"
    #effective_timeout = timeout_ms * 2 if any(host.endswith(s) for s in ['.1','.20']) else timeout_ms
    # old: network_boost = ['.1','.20']
    # new: use config-driven list
    boosted = any(host.endswith(suffix) for suffix in NETWORK_IPS)
    effective_timeout = timeout_ms * 2 if boosted else timeout_ms
    timeout_val = str(effective_timeout) if platform.system().lower() == "windows" else str(effective_timeout / 1000.0)
    cmd = ["ping", param, "1", timeout_param, timeout_val, host]

    try:
        command_timeout = (effective_timeout / 1000.0) + 2.0
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=command_timeout)
        if result.returncode == 0:
            if platform.system().lower() == "windows":
                match = re.search(r"time[=<](\d+)ms", result.stdout)
                if match:
                    return True, float(match.group(1))
                return True, effective_timeout / 2
            else:
                match = re.search(r"time=([\d.]+) ms", result.stdout)
                if match:
                    return True, float(match.group(1))
                return True, effective_timeout / 2
        return False, None
    except subprocess.TimeoutExpired:
        return False, None
    except Exception as e:
        logger.debug(f"Ping failed: {e}")
        return False, None

def tcp_ping(host: str, port: int = 80, timeout: float = 1.0) -> Optional[float]:
    try:
        start = time.time()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((host, port))
        return (time.time() - start) * 1000
    except Exception:
        return None

def resolve_hostname(ip: str) -> Optional[str]:
    """Resolve hostname via DNS or NetBIOS (Windows only)"""
    ip_str = str(ip)
    # 1. DNS reverse lookup
    try:
        name = socket.gethostbyaddr(ip_str)[0]
        if name and name.lower() not in [ip_str, f"{ip_str}.", f"{ip_str}.local"]:
            logger.info(f"DNS -> {ip_str}: {name}")
            return name
    except (socket.herror, socket.gaierror, OSError):
        pass

    # 2. NetBIOS (Windows only)
    if platform.system().lower() == "windows":
        try:
            result = subprocess.run(
                ['nbtstat', '-A', ip_str],
                capture_output=True, text=True, timeout=4, shell=True
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if '<00>' in line and 'UNIQUE' in line:
                        nb_name = line.strip().split()[0]
                        if nb_name and nb_name != ip_str:
                            logger.info(f"NetBIOS -> {ip_str}: {nb_name}")
                            return nb_name
        except Exception as e:
            logger.debug(f"NetBIOS fail for {ip_str}: {e}")

    # 3. Fallback
    return f"host-{ip_str.split('.')[-1]}"

def parse_targets(targets: List[str]) -> List[str]:
    result = []
    for target in targets:
        try:
            if "/" in target:
                net = ipaddress.ip_network(target, strict=False)
                result.extend(str(ip) for ip in net.hosts())
            else:
                ipaddress.ip_address(target)
                result.append(target)
        except ValueError as e:
            logger.warning(f"Invalid target {target}: {e}")
    return list(set(result))