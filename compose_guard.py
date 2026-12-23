#!/usr/bin/env python3
"""Lint docker-compose files for common self-hosting misconfigurations.

Zero-dependency, line-based checks (not a full YAML parser):

  CG001 WARN  Deprecated top-level `version:` attribute
  CG002 WARN  Unpinned image tag (`:latest` or missing tag)
  CG003 HIGH  Container running with `privileged: true`
  CG004 WARN  Port exposed on all interfaces instead of 127.0.0.1
  CG005 INFO  Service missing a `restart:` policy
  CG006 HIGH  Potential hardcoded secret in `environment`

Usage:
    python3 compose_guard.py docker-compose.yml

Exit status: 0 = clean, 1 = findings, 2 = usage or file error.
"""

import re
import sys

SECRET_KEY = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL)",
    re.IGNORECASE,
)


def _strip_quotes(value):
    value = value.strip().strip(",")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _image_is_unpinned(image):
    image = _strip_quotes(image.split("#")[0])
    if not image or "@" in image:  # digest-pinned
        return False
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return True
    return last.rsplit(":", 1)[-1] in ("", "latest")


def _port_is_exposed(spec):
    spec = _strip_quotes(spec.split("#")[0])
    if not spec or "/" in spec and ":" not in spec:
        return False
    spec = spec.split("/")[0]  # drop /tcp, /udp
    parts = spec.split(":")
    if len(parts) < 2:
        return False  # container port only, no host binding
    host = ":".join(parts[:-2]) if len(parts) > 2 else ""
    return host in ("", "0.0.0.0", "::", "[::]")


def _secret_value_is_hardcoded(value):
    value = _strip_quotes(value.split("#")[0])
    return bool(value) and not value.startswith("${")


def analyze_compose(text):
    """Return a list of (severity, code, message) findings."""
    findings = []
    in_services = False
    current_service = None
    service_has_restart = True
    section = None  # "ports" or "environment" within a service

    def close_service():
        if current_service is not None and not service_has_restart:
            findings.append(
                ("INFO", "CG005",
                 "service '%s' has no restart policy" % current_service)
            )

    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()

        if indent == 0:
            close_service()
            current_service = None
            section = None
            key = line.split(":", 1)[0]
            in_services = key == "services"
            if key == "version":
                findings.append(
                    ("WARN", "CG001",
                     "top-level 'version:' is obsolete in Compose v2")
                )
            continue

        if not in_services:
            continue

        if indent == 2 and line.endswith(":"):
            close_service()
            current_service = line[:-1].strip("\"'")
            service_has_restart = False
            section = None
            continue

        if current_service is None:
            continue

        if indent == 4:
            key, _, value = line.partition(":")
            key = key.strip()
            section = key if key in ("ports", "environment") else None
            if key == "restart":
                service_has_restart = True
            elif key == "image" and _image_is_unpinned(value):
                findings.append(
                    ("WARN", "CG002",
                     "service '%s' uses an unpinned image tag" % current_service)
                )
            elif key == "privileged" and _strip_quotes(value).lower() == "true":
                findings.append(
                    ("HIGH", "CG003",
                     "service '%s' runs privileged" % current_service)
                )
            continue

        # Nested lines: list items under ports/environment, or
        # mapping-style environment entries.
        item = line[2:].strip() if line.startswith("- ") else line
        if section == "ports" and line.startswith("-"):
            if _port_is_exposed(item):
                findings.append(
                    ("WARN", "CG004",
                     "service '%s' exposes a port on all interfaces"
                     % current_service)
                )
        elif section == "environment":
            if "=" in item:
                key, _, value = item.partition("=")
            else:
                key, _, value = item.partition(":")
            if SECRET_KEY.search(key.strip()) and _secret_value_is_hardcoded(value):
                findings.append(
                    ("HIGH", "CG006",
                     "service '%s' may hardcode secret '%s'; use ${VAR}"
                     % (current_service, key.strip()))
                )

    close_service()
    return findings


def main(argv):
    if len(argv) != 2:
        print("usage: python3 compose_guard.py <compose-file>", file=sys.stderr)
        return 2
    try:
        with open(argv[1], "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        print("compose-guard: %s" % exc, file=sys.stderr)
        return 2
    findings = analyze_compose(text)
    for severity, code, message in findings:
        print("%s [%s] %s" % (code, severity, message))
    if not findings:
        print("compose-guard: no issues found")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
