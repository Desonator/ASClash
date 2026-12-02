# Grouped AND helpers

OpenWrt packages install the shared Go helper cidr-intersect. The Makefile selects Go implementations for CIDR intersection, provider preparation, grouped artifact finalization and nft batch rendering. The Go helper also reads the firewall projection of the Mihomo configuration. Unsupported YAML forms use the Shell parser fallback.

The grouped-and inspection utilities can capture and verify grouped inputs and artifacts. The regression fixtures exercise capture under the operation lock, provider-cache verification and consistency checks. Apply and rollback are handled by clash-rules.
