# Grouped AND helpers

OpenWrt packages install the shared Go helper `cidr-intersect` for CIDR intersection, provider preparation, grouped artifact finalization and nft batch rendering. The helper also reads the firewall projection of the Mihomo configuration. If it cannot prepare a complete configuration snapshot, the firewall update stops before replacing the active rules.

The grouped-and inspection utilities can capture and verify grouped inputs and artifacts. The regression fixtures exercise capture under the operation lock, provider-cache verification and consistency checks. Apply and rollback are handled by clash-rules.
