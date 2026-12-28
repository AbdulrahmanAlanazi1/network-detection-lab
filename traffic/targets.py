"""Where the attacks and normal users send their traffic.

Every address is a lab address, filled in from the environment or the lab
defaults. There is no way to point any of this outside the lab.
"""

import ipaddress
import os
from dataclasses import dataclass

LAB_NETWORK = ipaddress.ip_network("10.77.0.0/16")


@dataclass(frozen=True)
class Targets:
    """The lab's own servers, by address and by name."""

    web_ip: str = os.environ.get("LAB_TARGET", "10.77.0.10")
    web_name: str = "shop.lab"
    collector_ip: str = os.environ.get("LAB_COLLECTOR", "10.77.0.20")
    collector_name: str = "updates.lab"
    dns_ip: str = os.environ.get("LAB_DNS", "10.77.0.53")
    exfil_domain: str = "syncbox.lab"  # names here are forwarded to the collector

    def __post_init__(self):
        for value in (self.web_ip, self.collector_ip, self.dns_ip):
            if ipaddress.ip_address(value) not in LAB_NETWORK:
                raise ValueError(f"{value} is outside the lab network {LAB_NETWORK}")
