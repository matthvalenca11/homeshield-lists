# HomeShield Balanced list publisher

This repository generates the compact Balanced blocklist for HomeShield from a pinned revision of HaGeZi Multi Normal. The workflow publishes a signed list bundle, the original domain list, a provenance manifest and the HaGeZi license. [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) · [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE)

The data files are `balanced.hslu`, `balanced-source.txt`, `balanced.json` and `LICENSE-HAGEZI.txt`. The publisher normalizes ASCII domain names, deduplicates them, sorts reversed labels and compresses independently decodable blocks. The domain set is preserved. Builds reject malformed sources, implausible counts and images that exceed the 4 MiB ESP32 layout's per-generation budget.

Each bundle begins with a 76-byte little-endian manifest. Its fields are the four-byte magic `HSLU`, 16-bit format version, 16-bit manifest size, 64-bit generation, 32-bit domain count, 32-bit image size, 20-byte source Git commit and 32-byte image SHA-256. A 16-bit DER-signature length follows the manifest, then the ECDSA P-256 signature and the HSBL image. The signature authenticates the entire manifest with SHA-256. Provision the public key through an independent trusted channel.
