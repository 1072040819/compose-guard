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


def _strip_comment(line):
    """Drop a YAML trailing comment (` #...`) outside quotes.

    Without this, `web: # main` is not recognised as a service name and
    the whole service is silently skipped, and `privileged: true # tun`
    does not compare equal to "true".
    """
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and i > 0 and line[i - 1] in " \t":
            return line[:i].rstrip()
    return line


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
    if not value:
        return False
    if value.startswith("${"):
        # ${VAR} / ${VAR:?err} reference the environment, but a literal
        # fallback (${VAR:-abc123} / ${VAR:=abc123}) is a hardcoded
        # secret whenever the variable is unset.
        match = re.match(r"^\$\{[^}:]*:[-=](.+)\}$", value)
        return bool(match) and not match.group(1).startswith("$")
    return True


def _split_flow(value):
    """Split a flow-style value's items on top-level commas.

    Commas/braces inside ${VAR} references or quotes do not split, so
    environment: {API_KEY: ${API_KEY}, MODE: prod} stays two items.
    """
    value = value.strip()
    if len(value) >= 2 and value[0] in "[{" and value[-1] in "]}":
        value = value[1:-1]
    items, buf, depth, quote = [], [], 0, None
    for ch in value:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch == "{":
            depth += 1
            buf.append(ch)
        elif ch == "}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            items.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        items.append("".join(buf))
    return [item.strip() for item in items if item.strip()]


def _expand_anchors(text):
    """Resolve YAML anchors, aliases and merge keys before checking.

    Without this, everything inherited through `<<: *common` (the usual
    x-common pattern) is invisible: an unpinned image, privileged: true
    or a hardcoded secret defined once in the anchor and merged into
    every service reports clean. Explicit keys in a service override
    merged ones, per YAML merge semantics, so an overridden bad value
    does not false-positive.
    """
    lines = text.splitlines()
    block_anchors = {}   # name -> (step, [(rel_indent, content), ...])
    scalar_anchors = {}  # name -> value

    def indent_of(raw):
        return len(raw) - len(raw.lstrip(" "))

    for i, raw in enumerate(lines):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        line = _strip_comment(raw.strip())
        match = re.match(r"^(?:-\s+)?[^:]+:\s*&([\w-]+)\s*(.*)$", line)
        if not match:
            match = re.match(r"^-\s+&([\w-]+)\s+(.+)$", line)
            if match:
                scalar_anchors[match.group(1)] = match.group(2).strip()
            continue
        name, rest = match.group(1), match.group(2).strip()
        if rest:
            scalar_anchors[name] = rest
            continue
        base = indent_of(raw)
        block = []
        for nxt in lines[i + 1:]:
            if not nxt.strip() or nxt.lstrip().startswith("#"):
                continue
            if indent_of(nxt) <= base:
                break
            block.append((indent_of(nxt) - base,
                          _strip_comment(nxt.strip())))
        if block:
            step = min(rel for rel, _ in block)
            block_anchors[name] = (
                step, [(rel - step, content) for rel, content in block])

    def explicit_keys(idx, indent):
        keys = set()
        for step in (-1, 1):
            j = idx + step
            while 0 <= j < len(lines):
                raw = lines[j]
                if raw.strip() and not raw.lstrip().startswith("#"):
                    if indent_of(raw) < indent:
                        break
                    if indent_of(raw) == indent:
                        key = _strip_comment(raw.strip()).split(":", 1)[0]
                        keys.add(_strip_quotes(key.strip()))
                j += step
        return keys

    out = []
    for i, raw in enumerate(lines):
        if not raw.strip() or raw.lstrip().startswith("#"):
            out.append(raw)
            continue
        indent = indent_of(raw)
        line = _strip_comment(raw.strip())

        merge = re.match(r"^<<:\s*(.+)$", line)
        if merge:
            names = re.findall(r"\*([\w-]+)", merge.group(1))
            taken = explicit_keys(i, indent)
            for name in names:
                if name not in block_anchors:
                    continue
                _, block = block_anchors[name]
                include = False
                for rel, content in block:
                    if rel == 0:
                        key = _strip_quotes(content.split(":", 1)[0].strip())
                        include = key not in taken
                        if include:
                            taken.add(key)
                    if include:
                        out.append(" " * (indent + rel) + content)
            continue

        alias_block = re.match(r"^([^:]+):\s*\*([\w-]+)\s*$", line)
        if alias_block and alias_block.group(2) in block_anchors:
            step, block = block_anchors[alias_block.group(2)]
            out.append(" " * indent + alias_block.group(1).strip() + ":")
            for rel, content in block:
                out.append(" " * (indent + step + rel) + content)
            continue

        # Strip the anchor token itself, keep the anchored value/block.
        line = re.sub(r"(:\s*)&[\w-]+(\s+|$)", r"\1", line)
        line = re.sub(r"^(-\s+)&[\w-]+\s+", r"\1", line)
        # Resolve scalar aliases: image: *img / - *port / {KEY: *val}
        def _alias(m):
            return m.group(1) + scalar_anchors.get(m.group(2), m.group(0)[len(m.group(1)):])
        line = re.sub(r"([:\[\{,]\s*)\*([\w-]+)(?=[,\]\}]|$)",
                      _alias, line)
        line = re.sub(r"^(-\s+)\*([\w-]+)$", _alias, line)
        out.append(" " * indent + line)
    return "\n".join(out)


def analyze_compose(text):
    """Return a list of (severity, code, message) findings.

    Indentation is inferred from the file (2-space, 4-space, ...),
    so a differently indented compose file is checked the same way
    instead of silently passing.
    """
    # A UTF-8 BOM (common from Windows editors) would otherwise make the
    # first key unrecognisable and silently skip the whole file.
    text = _expand_anchors(text.lstrip("\ufeff"))
    findings = []
    in_services = False
    current_service = None
    service_has_restart = True
    service_indent = None  # indent of service names under `services:`
    key_indent = None      # indent of keys inside the current service
    section = None         # "ports" or "environment" within a service
    long_port = None       # dict for a long-syntax ports entry

    def flag_port():
        findings.append(
            ("WARN", "CG004",
             "service '%s' exposes a port on all interfaces"
             % current_service)
        )

    def flush_long_port():
        nonlocal long_port
        if long_port is not None and "published" in long_port:
            host = _strip_quotes(long_port.get("host_ip", ""))
            if host in ("", "0.0.0.0", "::", "[::]"):
                flag_port()
        long_port = None

    def close_service():
        flush_long_port()
        if current_service is not None and not service_has_restart:
            findings.append(
                ("INFO", "CG005",
                 "service '%s' has no restart policy" % current_service)
            )

    def check_secret(item):
        if "=" in item:
            key, _, value = item.partition("=")
        else:
            key, _, value = item.partition(":")
        key = _strip_quotes(key.strip())
        if SECRET_KEY.search(key) and _secret_value_is_hardcoded(value):
            findings.append(
                ("HIGH", "CG006",
                 "service '%s' may hardcode secret '%s'; use ${VAR}"
                 % (current_service, key))
            )

    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = _strip_comment(raw.strip())

        if indent == 0:
            close_service()
            current_service = None
            service_indent = key_indent = None
            section = None
            key = _strip_quotes(line.split(":", 1)[0].strip())
            in_services = key == "services"
            if key == "version":
                findings.append(
                    ("WARN", "CG001",
                     "top-level 'version:' is obsolete in Compose v2")
                )
            continue

        if not in_services:
            continue

        if service_indent is None:
            service_indent = indent
        if indent == service_indent and line.endswith(":"):
            close_service()
            current_service = line[:-1].strip("\"'")
            service_has_restart = False
            key_indent = None
            section = None
            continue

        if current_service is None or indent <= service_indent:
            continue
        if key_indent is None:
            key_indent = indent

        if indent == key_indent:
            flush_long_port()
            key, _, value = line.partition(":")
            key = _strip_quotes(key.strip())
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
            elif section and value.strip()[:1] in ("[", "{"):
                # Flow style: ports: ["8080:80"] / environment: [KEY=val]
                # or mapping style: environment: {KEY: val}
                for item in _split_flow(value):
                    item = _strip_quotes(item)
                    if section == "ports" and _port_is_exposed(item):
                        flag_port()
                    elif section == "environment":
                        check_secret(item)
                section = None
            continue

        # Nested lines: list items under ports/environment, mapping-style
        # environment entries, or long-syntax port fields.
        if section == "ports":
            if line.startswith("-"):
                flush_long_port()
                item = line[1:].strip()
                if not item:
                    long_port = {}
                elif ":" in item and not item[0].isdigit() and item.split(":", 1)[0].strip() in (
                        "target", "published", "host_ip", "protocol", "mode", "app_protocol", "name"):
                    k, _, v = item.partition(":")
                    long_port = {k.strip(): v.strip()}
                elif _port_is_exposed(item):
                    flag_port()
            elif long_port is not None and ":" in line:
                k, _, v = line.partition(":")
                long_port[k.strip()] = v.strip()
        elif section == "environment":
            item = line[2:].strip() if line.startswith("- ") else line
            check_secret(item)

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
