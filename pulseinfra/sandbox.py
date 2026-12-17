"""Layer 4: Dual-Mode Air-Gapped Sandbox (DockerSandbox + SimulatedSandbox)."""
from __future__ import annotations

import io
import logging
import posixpath
import re
import tarfile
import time
from typing import Any, Protocol

import bashlex

from pulseinfra.ast_guard import (
    ALLOWED_SERVICES,
    ALLOWED_STORAGE_FILES,
    ALLOWED_STORAGE_PREFIXES,
    ALLOWED_WRITE_PREFIXES,
    validate_command_ast,
)
from pulseinfra.models import CommandExecResult, ConfigSnapshot, NodeId

LOGGER = logging.getLogger(__name__)
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_SNAPSHOT_FILE_BYTES = 20 * 1024 * 1024


class SandboxBackend(Protocol):
    """Unified sandbox interface shared by cloud simulation and local Docker."""

    mode_name: str

    def exec_command(self, node_id: NodeId, command: str) -> CommandExecResult: ...
    def read_file(self, path: str) -> str: ...
    def write_file(self, path: str, content: str) -> None: ...
    def get_disk_usage(self) -> tuple[float, float]: ...
    def check_port(self, port: int) -> bool: ...
    def check_service(self, service: str) -> bool: ...
    def inject_syntax_crash(self) -> str: ...
    def inject_disk_full(self) -> str: ...
    def inject_dead_port(self) -> str: ...
    def capture_snapshot(self, snapshot_id: str, node_id: NodeId) -> ConfigSnapshot: ...
    def restore_snapshot(self, snapshot: ConfigSnapshot) -> None: ...


DEFAULT_NGINX_CONF = """worker_processes 1;
events { worker_connections 1024; }
http {
    server {
        listen 80;
        server_name dubainow.gov.ae;
        location / {
            proxy_pass http://127.0.0.1:8080;
        }
    }
}
"""

SERVICE_ALIASES: dict[str, str] = {
    "nginx": "nginx",
    "postgresql": "postgresql",
    "salik-db": "postgresql",
    "pulseinfra-db": "postgresql",
}


def validate_nginx_syntax(conf_text: str) -> tuple[bool, str]:
    """Deterministic Nginx config validator checking braces and semicolons."""
    lines = conf_text.splitlines()
    depth = 0
    for idx, raw in enumerate(lines, start=1):
        in_quote = False
        cleaned_chars: list[str] = []
        for ch in raw:
            if ch in ("'", '"'):
                in_quote = not in_quote
            if ch == "#" and not in_quote:
                break
            cleaned_chars.append(ch)
        line = "".join(cleaned_chars).strip()
        if not line:
            continue
        depth += line.count("{") - line.count("}")
        if depth < 0:
            return False, f'nginx: [emerg] unexpected "}}" in /etc/nginx/nginx.conf:{idx}'
        if not line.endswith(("{", "}", ";")):
            return (
                False,
                f'nginx: [emerg] unexpected end of parameter, expecting ";" in /etc/nginx/nginx.conf:{idx}',
            )
    if depth != 0:
        return False, 'nginx: [emerg] unexpected end of file, expecting "}" in /etc/nginx/nginx.conf'
    return (
        True,
        "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n"
        "nginx: configuration file /etc/nginx/nginx.conf test is successful",
    )


def _is_restore_path_allowed(path: str) -> bool:
    norm = posixpath.normpath(path)
    if norm in ALLOWED_STORAGE_FILES or norm == "/var/log/pulseinfra/app.log":
        return True
    if any(norm == p or (p.endswith("/") and norm.startswith(p)) for p in ALLOWED_WRITE_PREFIXES):
        return True
    return any(p.endswith("/") and norm.startswith(p) for p in ALLOWED_STORAGE_PREFIXES)


def _parse_n_flag(args: list[str], default: int = 10) -> tuple[int, list[str]]:
    count = default
    positional: list[str] = []
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg == "-n" and idx + 1 < len(args) and args[idx + 1].isdigit():
            count = int(args[idx + 1])
            idx += 2
            continue
        if arg.startswith("-n") and arg[2:].isdigit():
            count = int(arg[2:])
            idx += 1
            continue
        if not arg.startswith("-"):
            positional.append(arg)
        idx += 1
    return count, positional


class SimulatedSandbox:
    """In-memory POSIX-like sandbox with AST-driven compound command execution."""

    mode_name = "Simulated Sandbox (Cloud Mode)"

    def __init__(self) -> None:
        self.files: dict[str, str] = {
            "/etc/nginx/nginx.conf": DEFAULT_NGINX_CONF,
            "/var/log/pulseinfra/app.log": "2026-12-03T08:00:00Z INFO gateway ready\n",
            "/var/log/pulseinfra/cache.tmp": "",
            "/var/run/pulseinfra/nginx.pid": "101",
            "/var/run/pulseinfra/postgresql.pid": "412",
        }
        self.services: dict[str, bool] = {"nginx": True, "postgresql": True}
        self.ports: dict[int, bool] = {80: True, 5432: True}
        self.disk_quota_mb: float = 16.0
        self.extra_disk_mb: float = 1.2

    def _raw_disk_used_mb(self) -> float:
        return self.extra_disk_mb + sum(len(v.encode("utf-8")) for v in self.files.values()) / (1024 * 1024)

    def get_disk_usage(self) -> tuple[float, float]:
        return round(min(self._raw_disk_used_mb(), self.disk_quota_mb), 2), self.disk_quota_mb

    def check_port(self, port: int) -> bool:
        return self.ports.get(int(port), False)

    def check_service(self, service: str) -> bool:
        canonical = SERVICE_ALIASES.get(service)
        if canonical is None:
            return False
        return self.services.get(canonical, False)

    def read_file(self, path: str) -> str:
        norm = posixpath.normpath(path)
        if norm not in self.files:
            raise FileNotFoundError(norm)
        return self.files[norm]

    def write_file(self, path: str, content: str) -> None:
        norm = posixpath.normpath(path)
        existed = norm in self.files
        old_val = self.files.get(norm, "")
        self.files[norm] = content
        if self._raw_disk_used_mb() > self.disk_quota_mb and norm != "/etc/nginx/nginx.conf":
            if existed:
                self.files[norm] = old_val
            else:
                del self.files[norm]
            raise OSError("ENOSPC: No space left on device")

    def inject_syntax_crash(self) -> str:
        broken = DEFAULT_NGINX_CONF.replace(
            "proxy_pass http://127.0.0.1:8080;",
            "proxy_pass http://127.0.0.1:8080",
        )
        self.files["/etc/nginx/nginx.conf"] = broken
        self.services["nginx"] = False
        self.ports[80] = False
        ok, err = validate_nginx_syntax(broken)
        if ok:
            raise RuntimeError("Failed to inject invalid Nginx syntax")
        return (
            f"2026/12/03 12:10:01 [warn] noise line 1\n{err}\n"
            "nginx: configuration file /etc/nginx/nginx.conf test failed"
        )

    def inject_disk_full(self) -> str:
        self.files["/var/log/pulseinfra/cache.tmp"] = "X" * int(14.8 * 1024 * 1024)
        return (
            "systemd-journald: Failed to write entry: No space left on device\n"
            "rta-transit-worker: ENOSPC: cannot flush /var/log/pulseinfra/cache.tmp "
            "(100% /var/log/pulseinfra used)"
        )

    def inject_dead_port(self) -> str:
        self.services["postgresql"] = False
        self.ports[5432] = False
        return (
            'salik-payment-api: psycopg2.OperationalError: connection to server at "127.0.0.1", '
            "port 5432 failed: Connection refused\n"
            "Is the server running on that host and accepting TCP/IP connections?"
        )

    def exec_command(self, node_id: NodeId, command: str) -> CommandExecResult:
        del node_id
        t0 = time.perf_counter()
        try:
            trees = bashlex.parse(command.strip())
        except Exception as exc:
            return CommandExecResult(command, 2, "", f"sh: syntax error: {exc}", 0.1)

        out_parts: list[str] = []
        err_parts: list[str] = []
        last_code = 0
        for tree in trees:
            code, out, err = self._eval_ast_node(tree, stdin_text="")
            last_code = code
            if out:
                out_parts.append(out)
            if err:
                err_parts.append(err)

        return CommandExecResult(
            command=command.strip(),
            exit_code=last_code,
            stdout="\n".join(out_parts),
            stderr="\n".join(err_parts),
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    def _eval_ast_node(self, node: Any, stdin_text: str) -> tuple[int, str, str]:
        kind = getattr(node, "kind", "")
        if kind == "list":
            return self._eval_list(node, stdin_text)
        if kind == "pipeline":
            return self._eval_pipeline(node, stdin_text)
        if kind == "command":
            parts = getattr(node, "parts", [])
            for part in parts:
                pk = getattr(part, "kind", "")
                if pk != "word":
                    return 126, "", f"sandbox: disallowed AST part '{pk}'"
            words = [getattr(p, "word", "") for p in parts if getattr(p, "kind", "") == "word"]
            if not words:
                return 0, "", ""
            return self._exec_simple(posixpath.basename(words[0]), words[1:], stdin_text)
        return 127, "", f"sandbox: unsupported AST node '{kind}'"

    def _eval_list(self, node: Any, stdin_text: str) -> tuple[int, str, str]:
        out_buf: list[str] = []
        err_buf: list[str] = []
        last_code = 0
        pending_op: str | None = None
        for part in getattr(node, "parts", []):
            pk = getattr(part, "kind", "")
            if pk == "operator":
                pending_op = getattr(part, "op", ";")
                continue
            if pending_op == "&&" and last_code != 0:
                pending_op = None
                continue
            if pending_op == "||" and last_code == 0:
                pending_op = None
                continue
            last_code, out, err = self._eval_ast_node(part, stdin_text)
            if out:
                out_buf.append(out)
            if err:
                err_buf.append(err)
            pending_op = None
        return last_code, "\n".join(out_buf), "\n".join(err_buf)

    def _eval_pipeline(self, node: Any, stdin_text: str) -> tuple[int, str, str]:
        cmds = [p for p in getattr(node, "parts", []) if getattr(p, "kind", "") != "pipe"]
        cur_in = stdin_text
        err_buf: list[str] = []
        last_code = 0
        for cmd in cmds:
            last_code, cur_in, err = self._eval_ast_node(cmd, cur_in)
            if err:
                err_buf.append(err)
        return last_code, cur_in, "\n".join(err_buf)

    def _exec_simple(self, exe: str, args: list[str], stdin_text: str) -> tuple[int, str, str]:
        if exe == "nginx":
            return self._exec_nginx(args)
        if exe == "systemctl":
            return self._exec_systemctl(args)
        if exe == "sed":
            return self._exec_sed(args)
        if exe == "truncate":
            return self._exec_truncate(args)
        if exe in ("cat", "head", "tail"):
            return self._exec_text_reader(exe, args, stdin_text)
        if exe in ("grep", "egrep"):
            return self._exec_grep(exe, args, stdin_text)
        return self._exec_diag(exe, args)

    def _exec_nginx(self, args: list[str]) -> tuple[int, str, str]:
        if args == ["-t"]:
            ok, msg = validate_nginx_syntax(self.files["/etc/nginx/nginx.conf"])
            return (
                (0, msg, "")
                if ok
                else (1, "", f"{msg}\nnginx: configuration file /etc/nginx/nginx.conf test failed")
            )
        if args == ["-s", "reload"]:
            if not self.services.get("nginx", False):
                return 1, "", 'nginx: [error] invalid PID number "" in "/run/nginx.pid"'
            return self._reload_nginx()
        return 1, "", f"nginx: unsupported options: {' '.join(args)}"

    def _exec_systemctl(self, args: list[str]) -> tuple[int, str, str]:
        if len(args) != 2:
            return 1, "", "systemctl: expected '<action> <service>'"
        action, raw_svc = args
        svc = SERVICE_ALIASES.get(raw_svc)
        if svc is None:
            return 1, "", f"systemctl: unknown service '{raw_svc}'"
        if action == "status":
            active = self.services.get(svc, False)
            return (0, f"{svc}.service active (running)", "") if active else (3, "", f"{svc}.service inactive (dead)")
        if action not in ("start", "restart", "reload"):
            return 1, "", f"systemctl: unsupported action '{action}' for '{raw_svc}'"
        if svc == "nginx":
            return self._reload_nginx()
        self.services["postgresql"] = True
        self.ports[5432] = True
        return 0, "postgresql.service active (running) on port 5432", ""

    def _exec_truncate(self, args: list[str]) -> tuple[int, str, str]:
        targets: list[str] = []
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg in ("-s", "--size"):
                if idx + 1 >= len(args) or args[idx + 1] != "0":
                    return 1, "", "truncate: only '-s 0' is supported"
                idx += 2
                continue
            if arg in ("-s0", "--size=0"):
                idx += 1
                continue
            if arg.startswith("-"):
                return 1, "", f"truncate: unsupported option '{arg}'"
            targets.append(arg)
            idx += 1
        if not targets:
            return 1, "", "truncate: missing file operand"
        for t in targets:
            norm = posixpath.normpath(t)
            if norm not in self.files:
                return 1, "", f"truncate: cannot open '{norm}': No such file or directory"
            self.files[norm] = ""
        return 0, f"truncated {', '.join(targets)} to 0 bytes", ""

    def _exec_text_reader(self, exe: str, args: list[str], stdin_text: str) -> tuple[int, str, str]:
        count, positional = _parse_n_flag(args, default=10)
        chunks: list[str] = []
        if positional:
            for path in positional:
                try:
                    chunks.append(self.read_file(path))
                except FileNotFoundError:
                    return 1, "", f"{exe}: {path}: No such file or directory"
            text = "\n".join(chunks)
        else:
            text = stdin_text
        lines = text.splitlines()
        if exe == "head":
            return 0, "\n".join(lines[:count]), ""
        if exe == "tail":
            return 0, "\n".join(lines[-count:] if count > 0 else []), ""
        return 0, text, ""

    def _exec_grep(self, exe: str, args: list[str], stdin_text: str) -> tuple[int, str, str]:
        positional = [a for a in args if not a.startswith("-")]
        if not positional:
            return 2, "", f"{exe}: missing pattern"
        pat = positional[0]
        if len(pat) > 200:
            return 2, "", f"{exe}: pattern too long"
        if len(positional) > 1:
            try:
                text = self.read_file(positional[1])
            except FileNotFoundError:
                return 2, "", f"{exe}: {positional[1]}: No such file or directory"
        else:
            text = stdin_text
        flags = re.IGNORECASE if "-i" in args else 0
        try:
            compiled = re.compile(pat, flags)
        except re.error as exc:
            return 2, "", f"{exe}: invalid regular expression: {exc}"
        matched = [ln for ln in text.splitlines() if compiled.search(ln)]
        return (0, "\n".join(matched), "") if matched else (1, "", "")

    def _exec_diag(self, exe: str, args: list[str]) -> tuple[int, str, str]:
        if exe == "df":
            used, quota = self.get_disk_usage()
            pct = int((used / quota) * 100) if quota > 0 else 100
            return 0, (
                "Filesystem      Size  Used Avail Use% Mounted on\n"
                f"tmpfs           {quota:.0f}M  {used:.1f}M  {max(0.0, quota - used):.1f}M {pct}% /var/log/pulseinfra"
            ), ""
        if exe == "du":
            used, _ = self.get_disk_usage()
            return 0, f"{used:.1f}M\t/var/log/pulseinfra", ""
        if exe in ("ss", "netstat"):
            lines = ["Netid State  Local Address:Port"]
            if self.ports.get(80, False):
                lines.append("tcp   LISTEN 0.0.0.0:80")
            if self.ports.get(5432, False):
                lines.append("tcp   LISTEN 127.0.0.1:5432")
            return (0, "\n".join(lines), "") if len(lines) > 1 else (1, "", "")
        if exe == "lsof":
            lines = []
            if self.ports.get(80, False):
                lines.append("nginx 101 root IPv4 TCP *:80 (LISTEN)")
            if self.ports.get(5432, False):
                lines.append("python3 412 root IPv4 TCP 127.0.0.1:5432 (LISTEN)")
            return (0, "\n".join(lines), "") if lines else (1, "", "")
        if exe == "stat":
            positional = [a for a in args if not a.startswith("-")]
            if not positional:
                return 1, "", "stat: missing operand"
            norm = posixpath.normpath(positional[0])
            if norm not in self.files:
                return 1, "", f"stat: cannot stat '{norm}': No such file or directory"
            return 0, f"File: {norm}  Size: {len(self.files[norm].encode('utf-8'))}", ""
        if exe == "pg_isready":
            return (0, "127.0.0.1:5432 - accepting connections", "") if self.ports.get(5432, False) else (2, "", "127.0.0.1:5432 - no response")
        if exe == "ls":
            positional = [a for a in args if not a.startswith("-")]
            prefix = posixpath.normpath(positional[0]) if positional else "/var/log/pulseinfra"
            hits = sorted(k for k in self.files if k == prefix or k.startswith(prefix.rstrip("/") + "/"))
            if not hits:
                return 2, "", f"ls: cannot access '{prefix}': No such file or directory"
            return 0, "\n".join(hits), ""
        if exe == "ps":
            procs = ["PID CMD"]
            if self.services.get("nginx"):
                procs.append("101 nginx: master process")
            if self.services.get("postgresql"):
                procs.append("412 python3 /usr/local/bin/mock_pg_daemon.py")
            return 0, "\n".join(procs), ""
        return 127, "", f"sandbox: command not implemented in simulated runtime: {exe}"

    def _reload_nginx(self) -> tuple[int, str, str]:
        ok, msg = validate_nginx_syntax(self.files["/etc/nginx/nginx.conf"])
        if not ok:
            return 1, "", msg
        self.services["nginx"] = True
        self.ports[80] = True
        return 0, "nginx reloaded successfully", ""

    def _exec_sed(self, args: list[str]) -> tuple[int, str, str]:
        in_place = any(a.startswith("-i") or a.startswith("--in-place") for a in args if a.startswith("-"))
        quiet = any(a in ("-n", "--quiet", "--silent") for a in args if a.startswith("-"))
        positional = [a for a in args if not a.startswith("-")]
        if len(positional) < 2:
            return 1, "", "sed: missing script or target file"
        script, target = positional[0], positional[1]
        m = re.match(
            r"^(?:(\d+)(?:,(\d+))?)?s(.)((?:\\.|(?!\3)[^\\\n])*)\3((?:\\.|(?!\3)[^\\\n])*)\3([gpIi]*)$",
            script,
        )
        if not m:
            return 1, "", f"sed: unsupported expression: {script}"
        start_s, end_s, _delim, pat, repl, flags = m.groups()
        if len(pat) > 200 or len(repl) > 200:
            return 1, "", "sed: pattern or replacement too long"
        try:
            content = self.read_file(target)
        except FileNotFoundError:
            return 1, "", f"sed: can't read {target}: No such file or directory"

        count = 0 if "g" in flags else 1
        re_flags = re.IGNORECASE if ("I" in flags or "i" in flags) else 0
        try:
            if start_s is not None:
                start_idx = int(start_s) - 1
                end_idx = (int(end_s) - 1) if end_s is not None else start_idx
                lines = content.splitlines(keepends=True)
                for idx in range(max(0, start_idx), min(len(lines), end_idx + 1)):
                    eol = "\n" if lines[idx].endswith("\n") else ""
                    body = lines[idx].rstrip("\n")
                    lines[idx] = re.sub(pat, repl, body, count=count, flags=re_flags) + eol
                new_content = "".join(lines)
            else:
                new_content = re.sub(pat, repl, content, count=count, flags=re.MULTILINE | re_flags)
        except re.error as exc:
            return 1, "", f"sed: invalid expression: {exc}"

        if in_place:
            try:
                self.write_file(target, new_content)
            except OSError as exc:
                return 1, "", f"sed: write failed: {exc}"
            return 0, f"updated {target}", ""
        return 0, "" if quiet else new_content, ""

    def capture_snapshot(self, snapshot_id: str, node_id: NodeId) -> ConfigSnapshot:
        used, _ = self.get_disk_usage()
        return ConfigSnapshot(
            snapshot_id=snapshot_id,
            node_id=node_id,
            created_at_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            files=dict(self.files),
            services=dict(self.services),
            ports=dict(self.ports),
            disk_used_mb=used,
        )

    def restore_snapshot(self, snapshot: ConfigSnapshot) -> None:
        self.files = dict(snapshot.files)
        self.services = dict(snapshot.services)
        self.ports = dict(snapshot.ports)


class DockerSandbox:
    """Air-gapped hardened local Linux container backend (--network none)."""

    mode_name = "Air-Gapped Docker (--network none)"

    def __init__(self, client: Any, container_name: str = "pulseinfra_sandbox") -> None:
        self.client = client
        self.container_name = container_name
        self.container = self.client.containers.get(container_name)
        self.disk_quota_mb: float = 16.0

    @classmethod
    def ensure_container(
        cls,
        client: Any,
        image: str = "pulseinfra-sandbox:latest",
        name: str = "pulseinfra_sandbox",
    ) -> "DockerSandbox":
        existing = {c.name: c for c in client.containers.list(all=True)}
        if name in existing:
            c = existing[name]
            net_mode = (c.attrs.get("HostConfig") or {}).get("NetworkMode")
            if net_mode != "none":
                raise RuntimeError(f"Container '{name}' network_mode={net_mode!r}; expected 'none'.")
            if c.status != "running":
                c.start()
        else:
            client.containers.run(
                image=image,
                name=name,
                detach=True,
                network_mode="none",
                cap_drop=["ALL"],
                cap_add=["NET_BIND_SERVICE", "SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE"],
                security_opt=["no-new-privileges:true"],
                mem_limit="256m",
                nano_cpus=500_000_000,
                pids_limit=64,
                tmpfs={"/var/log/pulseinfra": "rw,noexec,nosuid,size=16m"},
            )
        sb = cls(client, name)
        for _ in range(10):
            if sb.check_service("nginx") and sb.check_service("postgresql"):
                break
            time.sleep(0.2)
        return sb

    def exec_command(self, node_id: NodeId, command: str, *, enforce_ast: bool = True) -> CommandExecResult:
        del node_id
        if enforce_ast:
            audit = validate_command_ast(command)
            if not audit.allowed:
                msg = "; ".join(f"{f.rule_id}: {f.message}" for f in audit.findings)
                return CommandExecResult(command, 126, "", f"AST policy rejected: {msg}", 0.0)
        t0 = time.perf_counter()
        res = self.container.exec_run(["/bin/sh", "-c", command], demux=True)
        out_b, err_b = res.output if isinstance(res.output, tuple) else (res.output, b"")
        stdout = (out_b or b"").decode("utf-8", errors="replace").strip()
        stderr = (err_b or b"").decode("utf-8", errors="replace").strip()
        exit_code = -1 if res.exit_code is None else int(res.exit_code)
        return CommandExecResult(
            command=command,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    def _exec_argv(self, argv: list[str]) -> CommandExecResult:
        t0 = time.perf_counter()
        res = self.container.exec_run(argv, demux=True)
        out_b, err_b = res.output if isinstance(res.output, tuple) else (res.output, b"")
        stdout = (out_b or b"").decode("utf-8", errors="replace").strip()
        stderr = (err_b or b"").decode("utf-8", errors="replace").strip()
        exit_code = -1 if res.exit_code is None else int(res.exit_code)
        return CommandExecResult(" ".join(argv), exit_code, stdout, stderr, round((time.perf_counter() - t0) * 1000, 2))

    def read_file(self, path: str) -> str:
        norm = posixpath.normpath(path)
        if not _is_restore_path_allowed(norm):
            raise PermissionError(f"Path outside sandbox read allowlist: {norm}")
        stream, _ = self.container.get_archive(norm)
        buf = io.BytesIO()
        total = 0
        for chunk in stream:
            total += len(chunk)
            if total > MAX_ARCHIVE_BYTES:
                raise ValueError(f"Archive exceeds {MAX_ARCHIVE_BYTES} byte cap")
            buf.write(chunk)
        buf.seek(0)
        with tarfile.open(fileobj=buf, mode="r:*") as tf:
            members = [m for m in tf.getmembers() if m.isfile() and not m.issym() and not m.islnk()]
            if not members:
                raise FileNotFoundError(f"No regular file found in archive for {norm}")
            extracted = tf.extractfile(members[0])
            if extracted is None:
                raise FileNotFoundError(norm)
            return extracted.read(MAX_SNAPSHOT_FILE_BYTES).decode("utf-8", errors="replace")

    def write_file(self, path: str, content: str) -> None:
        norm = posixpath.normpath(path)
        if not _is_restore_path_allowed(norm):
            raise PermissionError(f"Path outside sandbox write allowlist: {norm}")
        parent, filename = posixpath.split(norm)
        data = content.encode("utf-8")
        if len(data) > MAX_SNAPSHOT_FILE_BYTES:
            raise ValueError(f"Content exceeds {MAX_SNAPSHOT_FILE_BYTES} byte limit")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo(name=filename)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
        buf.seek(0)
        ok = self.container.put_archive(parent, buf.getvalue())
        if not ok:
            raise OSError(f"Docker put_archive failed for {norm}")

    def get_disk_usage(self) -> tuple[float, float]:
        res = self._exec_argv(["df", "-kP", "/var/log/pulseinfra"])
        lines = res.stdout.splitlines()
        if res.exit_code != 0 or len(lines) < 2:
            raise RuntimeError(f"Failed to query Docker disk usage: {res.stderr or res.stdout}")
        parts = lines[-1].split()
        if len(parts) < 3 or not parts[1].isdigit() or not parts[2].isdigit():
            raise RuntimeError(f"Unexpected df output: {lines[-1]}")
        return round(int(parts[2]) / 1024.0, 2), round(int(parts[1]) / 1024.0, 2)

    def check_port(self, port: int) -> bool:
        port_num = int(port)
        if not (1 <= port_num <= 65535):
            raise ValueError(f"Invalid port: {port}")
        res = self._exec_argv(["ss", "-ltn"])
        if res.exit_code != 0:
            return False
        return bool(re.search(rf":{port_num}\b", res.stdout))

    def check_service(self, service: str) -> bool:
        canonical = SERVICE_ALIASES.get(service)
        if canonical is None:
            raise ValueError(f"Unmanaged service: {service}")
        return self._exec_argv(["systemctl", "status", canonical]).exit_code == 0

    def inject_syntax_crash(self) -> str:
        broken = DEFAULT_NGINX_CONF.replace(
            "proxy_pass http://127.0.0.1:8080;",
            "proxy_pass http://127.0.0.1:8080",
        )
        self.write_file("/etc/nginx/nginx.conf", broken)
        self._exec_argv(["systemctl", "stop", "nginx"])
        res = self._exec_argv(["nginx", "-t"])
        return res.stderr or res.stdout

    def inject_disk_full(self) -> str:
        self._exec_argv(["dd", "if=/dev/zero", "of=/var/log/pulseinfra/cache.tmp", "bs=1M", "count=15"])
        return (
            "systemd-journald: Failed to write entry: No space left on device\n"
            "rta-transit-worker: ENOSPC: cannot flush /var/log/pulseinfra/cache.tmp "
            "(100% /var/log/pulseinfra used)"
        )

    def inject_dead_port(self) -> str:
        self._exec_argv(["systemctl", "stop", "postgresql"])
        return (
            'salik-payment-api: psycopg2.OperationalError: connection to server at "127.0.0.1", '
            "port 5432 failed: Connection refused\n"
            "Is the server running on that host and accepting TCP/IP connections?"
        )

    def capture_snapshot(self, snapshot_id: str, node_id: NodeId) -> ConfigSnapshot:
        from docker.errors import NotFound as DockerNotFound  # type: ignore

        used, _ = self.get_disk_usage()
        files: dict[str, str] = {}
        for p in ("/etc/nginx/nginx.conf", "/var/log/pulseinfra/app.log", "/var/log/pulseinfra/cache.tmp"):
            try:
                files[p] = self.read_file(p)
            except (FileNotFoundError, DockerNotFound):
                LOGGER.debug("Snapshot path not present: %s", p)
            except Exception as exc:
                LOGGER.warning("Snapshot read error for %s: %s", p, exc)
                raise
        return ConfigSnapshot(
            snapshot_id=snapshot_id,
            node_id=node_id,
            created_at_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            files=files,
            services={"nginx": self.check_service("nginx"), "postgresql": self.check_service("postgresql")},
            ports={80: self.check_port(80), 5432: self.check_port(5432)},
            disk_used_mb=used,
        )

    def restore_snapshot(self, snapshot: ConfigSnapshot) -> None:
        for path, content in snapshot.files.items():
            if not _is_restore_path_allowed(path):
                raise PermissionError(f"Refusing to restore disallowed path: {path}")
            self.write_file(path, content)
        for svc, active in snapshot.services.items():
            if svc not in ALLOWED_SERVICES:
                raise PermissionError(f"Refusing to control unmanaged service: {svc}")
            res = self._exec_argv(["systemctl", "start" if active else "stop", svc])
            if res.exit_code != 0:
                raise RuntimeError(f"Failed restoring service {svc}: {res.stderr or res.stdout}")


def create_sandbox(mode: str = "auto") -> SandboxBackend:
    """Select DockerSandbox or SimulatedSandbox based on mode ('auto' | 'docker' | 'simulated')."""
    if mode not in ("auto", "docker", "simulated"):
        raise ValueError(f"Invalid sandbox mode '{mode}'; expected auto, docker, or simulated.")
    if mode == "simulated":
        return SimulatedSandbox()
    try:
        import docker  # type: ignore

        client = docker.from_env(timeout=2)
        client.ping()
        containers = [c.name for c in client.containers.list(all=True)]
        if "pulseinfra_sandbox" in containers or mode == "docker":
            return DockerSandbox.ensure_container(client, name="pulseinfra_sandbox")
    except Exception as exc:
        if mode == "docker":
            raise RuntimeError(f"Docker sandbox explicitly requested but unavailable: {exc}") from exc
        LOGGER.info("Docker unavailable (%s); using SimulatedSandbox.", exc)
    return SimulatedSandbox()
