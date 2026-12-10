# compose-guard

A lightweight, zero-dependency Python CLI tool to lint and audit `docker-compose.yml` / `compose.yaml` files for common self-hosting misconfigurations before deployment.

## Why compose-guard?

Standard YAML syntax checkers only verify formatting, while full DevOps scanners are often too heavy for personal servers and small self-hosted setups. `compose-guard` catches practical runtime and security mistakes using only the Python standard library.

## Rules Checked

| Code | Severity | Description |
| :--- | :--- | :--- |
| `CG001` | WARN | Deprecated top-level `version:` attribute (obsolete in Compose v2) |
| `CG002` | WARN | Unpinned image tags (`:latest` or missing tag) |
| `CG003` | HIGH | Container running with `privileged: true` |
| `CG004` | WARN | Port exposed on all interfaces (`0.0.0.0`) instead of `127.0.0.1` |
| `CG005` | INFO | Service missing a `restart:` policy |
| `CG006` | HIGH | Potential hardcoded secret in `environment` instead of `${VAR}` |

## Usage

Requires Python 3.8+ (no external packages needed):

```bash
python3 compose_guard.py docker-compose.yml
