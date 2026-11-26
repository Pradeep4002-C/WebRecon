"""Nmap execution constrained by an authorization pin."""

import ipaddress
import re
import subprocess
import time
import xml.etree.ElementTree as ET

import core.execution
from config import SCAN_PORTS
from core.execution import (
    ExecutionAuthorizationError,
    current_authoritative_policy,
    pinned_execution_targets,
    run_authorized_subprocess,
)
from core.targets import parse_ports
from models import AuthorizationCapability, AuthorizationDecision, ScopePolicy


_SCAN_TIMEOUT = 45
_NMAP_STATES = {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}


def resolve_executable(name: str):
    return core.execution.resolve_executable(name)


def _parse_run(output, networks, ports):
    """Accept a completed TCP scan only when its evidence agrees with the command."""
    # Accept Nmap's bare declaration and reject DTDs before invoking the parser.
    xml = output.replace("<!DOCTYPE nmaprun>", "", 1)
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", xml, re.IGNORECASE):
        raise ValueError("Unexpected Nmap document declaration.")
    run = ET.fromstring(xml)
    finished = run.find("runstats/finished")
    counts = run.find("runstats/hosts")
    info = run.findall("scaninfo")
    if (
        run.tag != "nmaprun" or run.get("scanner") != "nmap"
        or finished is None or finished.get("exit") != "success"
        or counts is None or len(info) != 1 or info[0].get("protocol") != "tcp"
        or parse_ports(info[0].get("services", "")) != ports
    ):
        raise ValueError("Incomplete or unexpected Nmap scan metadata.")

    total = int(counts.get("total", "-1"))
    up = int(counts.get("up", "-1"))
    down = int(counts.get("down", "-1"))
    if total != sum(network.num_addresses for network in networks) or min(up, down) < 0 or up + down != total:
        raise ValueError("Nmap address counts do not match the scan.")

    hosts = []
    observations = []
    seen = set()
    for node in run.findall("host"):
        address_nodes = [item for item in node.findall("address") if item.get("addrtype") in {"ipv4", "ipv6"}]
        if len(address_nodes) != 1:
            raise ValueError("Nmap reported a host without one numeric address.")
        address_node = address_nodes[0]
        address = ipaddress.ip_address(address_node.get("addr", ""))
        if (
            address_node.get("addrtype") != f"ipv{address.version}"
            or address in seen or not any(address in network for network in networks)
        ):
            raise ValueError("Nmap reported an unexpected address.")
        seen.add(address)
        status = node.find("status")
        if status is None or status.get("state") not in {"up", "down"}:
            raise ValueError("Nmap reported an unknown host state.")
        host_up = status.get("state") == "up"
        hostname = node.find("hostnames/hostname")
        name = hostname.get("name") if hostname is not None else None
        host_ports = []
        seen_ports = set()
        omitted = 0
        for extra in node.findall("ports/extraports"):
            count = int(extra.get("count", "-1"))
            if count < 0 or extra.get("state") not in _NMAP_STATES - {"open"}:
                raise ValueError("Invalid Nmap aggregate port state.")
            omitted += count

        for entry in node.findall("ports/port"):
            port = int(entry.get("portid", "-1"))
            state_node = entry.find("state")
            state = state_node.get("state") if state_node is not None else None
            if (
                not host_up or entry.get("protocol") != "tcp"
                or port not in ports or port in seen_ports or state not in _NMAP_STATES
            ):
                raise ValueError("Nmap reported an unexpected port.")
            seen_ports.add(port)
            service_node = entry.find("service")
            details = service_node.attrib if service_node is not None else {}
            host_ports.append({
                "host_address": str(address),
                "host_name": name,
                "port": port,
                "protocol": "tcp",
                "state": state,
                "service": details.get("name") or "unknown",
                "tentative": details.get("method") != "probed",
                "product": details.get("product"),
                "version": details.get("version"),
                "extra_info": details.get("extrainfo"),
                "tunnel": details.get("tunnel"),
            })
        if host_up and len(host_ports) + omitted != len(ports):
            raise ValueError("Nmap did not account for every requested port.")
        hosts.append({
            "address": str(address), "name": name, "up": host_up,
            "port_count": len(host_ports),
            "open_port_count": sum(port["state"] == "open" for port in host_ports),
        })
        observations.extend(host_ports)

    if sum(host["up"] for host in hosts) != up:
        raise ValueError("Nmap host records do not match its completion summary.")
    return {
        "hosts": hosts, "ports": observations, "scanned_addresses": total, "hosts_up": up,
        "nmap_version": run.get("version"),
    }


def scan_target(
    decision: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
    *,
    ports: tuple[int, ...] = SCAN_PORTS,
):
    """Run separate TCP scans by address family using only authorized targets."""
    nmap_path = resolve_executable("nmap")
    if nmap_path is None:
        return {"success": False, "error": "Nmap is not installed."}

    outputs = []
    runs = []
    port_list = ",".join(map(str, ports))
    try:
        ports = parse_ports(port_list)
        authoritative = current_authoritative_policy()
        targets, _ = pinned_execution_targets(
            decision, authoritative, module="scan", ports=ports, allow_cidr=True,
        )
        deadline = time.monotonic() + _SCAN_TIMEOUT
        networks = tuple(ipaddress.ip_network(target) for target in targets)
        if not networks:
            raise ExecutionAuthorizationError("The pin has no execution targets.")
        for version in (4, 6):
            group = tuple(network for network in networks if network.version == version)
            if not group:
                continue
            target_args = [target for target, network in zip(targets, networks) if network.version == version]
            args = [nmap_path, "-n", "-sT", "-sV", "--version-light", "-T4",
                    "-p", ",".join(map(str, ports)), "-oX", "-"]
            if version == 6:
                args.append("-6")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(args, _SCAN_TIMEOUT)
            result = run_authorized_subprocess(
                decision, authoritative, module="scan", ports=ports, allow_cidr=True,
                args=[*args, *target_args], timeout=remaining,
            )
            outputs.append(result.stdout)
            if result.returncode != 0:
                return {"success": False, "output": "\n".join(outputs), "scan_format": "nmap_xml",
                        "error": f"Nmap IPv{version} scan exited with status {result.returncode}."}
            parsed = _parse_run(result.stdout, group, ports)
            runs.append({**parsed, "address_family": f"IPv{version}", "targets": target_args})

    except subprocess.TimeoutExpired:
        error = "Nmap scan timed out."
    except FileNotFoundError:
        error = "Nmap is not installed."
    except OSError:
        error = "Nmap could not be executed."
    except ExecutionAuthorizationError:
        error = "A valid target authorization is required."
    except (ET.ParseError, ValueError):
        error = "Nmap returned incomplete or inconsistent scan evidence."
    else:
        return {
            "success": True, "error": None, "output": "\n".join(outputs), "scan_format": "nmap_xml",
            "scan_data": {
                "parsed": True, "nmap_version": runs[0]["nmap_version"],
                "hosts": [host for run in runs for host in run["hosts"]],
                "ports": [port for run in runs for port in run["ports"]],
                "hosts_up": sum(run["hosts_up"] for run in runs),
                "scanned_addresses": sum(run["scanned_addresses"] for run in runs),
                "execution_groups": [
                    {"family": run["address_family"], "targets": run["targets"]} for run in runs
                ],
                "scanned_ports": list(ports), "warnings": [],
            },
        }

    return {"success": False, "output": "\n".join(outputs), "scan_format": "nmap_xml", "error": error}
