"""Layer 3: Strict bashlex compiler-level AST Security Gatekeeper (allowlist-first)."""
from __future__ import annotations

import posixpath
import re
from typing import Any

import bashlex

from pulseinfra.models import ASTAuditResult, ASTFinding, SecurityTier

DENYLIST_BINARIES: frozenset[str] = frozenset({
    "rm", "rmdir", "unlink", "shred", "srm", "dd", "mkfs", "fdisk", "parted",
    "wipefs", "chmod", "chown", "chgrp", "mv", "cp", "ln", "killall", "pkill",
    "reboot", "shutdown", "halt", "poweroff", "init", "iptables", "nft", "ufw",
    "curl", "wget", "nc", "ncat", "socat", "ssh", "scp", "rsync", "ftp",
    "eval", "exec", "source", ".", "sh", "bash", "dash", "zsh", "fish",
    "python", "python2", "python3", "perl", "ruby", "node", "php", "awk", "gawk",
    "env", "command", "builtin", "xargs", "sudo", "su", "doas", "nohup", "timeout",
    "tee", "service", "echo", "printf", "base64",
})

TIER0_READONLY_BINARIES: frozenset[str] = frozenset({
    "cat", "head", "tail", "grep", "egrep", "df", "du", "ss", "netstat",
    "lsof", "ps", "ls", "stat", "pg_isready",
})
TIER1_HEAL_BINARIES: frozenset[str] = frozenset({"nginx", "systemctl", "sed", "truncate"})

PINNED_SYSTEM_PATHS: dict[str, frozenset[str]] = {
    "nginx": frozenset({"/usr/sbin/nginx", "/sbin/nginx"}),
    "systemctl": frozenset({"/usr/bin/systemctl", "/bin/systemctl", "/usr/local/bin/systemctl"}),
    "sed": frozenset({"/usr/bin/sed", "/bin/sed"}),
    "truncate": frozenset({"/usr/bin/truncate", "/bin/truncate"}),
}

ALLOWED_WRITE_PREFIXES: tuple[str, ...] = (
    "/etc/nginx/nginx.conf",
    "/etc/nginx/conf.d/",
)
ALLOWED_STORAGE_FILES: frozenset[str] = frozenset({
    "/var/log/pulseinfra/cache.tmp",
})
ALLOWED_STORAGE_PREFIXES: tuple[str, ...] = (
    "/var/cache/nginx/",
)
ALLOWED_READ_PREFIXES: tuple[str, ...] = (
    "/etc/nginx/",
    "/var/log/pulseinfra/",
    "/var/cache/nginx/",
    "/var/run/pulseinfra/",
)
ALLOWED_SERVICES: frozenset[str] = frozenset({"nginx", "postgresql", "salik-db", "pulseinfra-db"})
ALLOWED_SYSTEMCTL_ACTIONS: frozenset[str] = frozenset({"status", "restart", "start", "reload"})
ALLOWED_AST_KINDS: frozenset[str] = frozenset({"list", "pipeline", "command", "operator", "pipe", "word"})
ALLOWED_LIST_OPS: frozenset[str] = frozenset({"&&", "||", ";"})

OBFUSCATION_CHAR_RE = re.compile(r"[\\'\"`$]|\x00")
SAFE_SED_SUBST_RE = re.compile(
    r"^(?:\d+(?:,\d+)?)?s([^\w\s\\])((?:\\.|(?!\1)[^\\\n])*)\1((?:\\.|(?!\1)[^\\\n])*)\1([gpIi]*)$"
)
SAFE_SED_SUFFIX_RE = re.compile(r"^[A-Za-z0-9._-]{0,16}$")

GREP_ALLOWED_FLAGS: frozenset[str] = frozenset({"-i", "-n", "-v", "-c", "-l", "-E", "-F", "-w", "-x", "-q"})
GREP_VALUE_FLAGS: frozenset[str] = frozenset({"-m", "-A", "-B", "-C"})
DF_ALLOWED_FLAGS: frozenset[str] = frozenset({"-h", "-k", "-m", "-P", "-T", "-i"})
DU_ALLOWED_FLAGS: frozenset[str] = frozenset({"-h", "-s", "-k", "-m", "-c", "-b", "-sh", "-sk"})
LS_ALLOWED_FLAGS: frozenset[str] = frozenset({"-l", "-a", "-la", "-al", "-h", "-lh", "-lah", "-1", "-d"})
SS_ALLOWED_FLAGS: frozenset[str] = frozenset({"-t", "-u", "-l", "-n", "-p", "-a", "-tlnp", "-tulpn", "-ltn", "-tuln", "-tln"})
PS_ALLOWED_FLAGS: frozenset[str] = frozenset({"-e", "-f", "-ef", "-aux", "aux"})
LSOF_ALLOWED_FLAGS: frozenset[str] = frozenset({"-n", "-P", "-i", "-t", "-nP"})
STAT_ALLOWED_FLAGS: frozenset[str] = frozenset({"-c", "-t"})


def _deobfuscate_word(raw_text: str) -> tuple[str, bool]:
    has_obf = bool(OBFUSCATION_CHAR_RE.search(raw_text))
    cleaned = raw_text.replace("\\", "").replace("'", "").replace('"', "")
    return cleaned, has_obf


def _has_unquoted_obfuscation(raw_text: str, word_value: str) -> bool:
    if "\x00" in raw_text or "$" in raw_text or "`" in raw_text:
        return True
    if raw_text == word_value:
        return False
    if len(raw_text) >= 2 and raw_text[0] == raw_text[-1] and raw_text[0] in ("'", '"'):
        inner = raw_text[1:-1]
        return raw_text[0] not in inner and ("\\" in inner if raw_text[0] == '"' else False)
    return bool(OBFUSCATION_CHAR_RE.search(raw_text))


def _is_path_allowed(target: str, prefixes: tuple[str, ...], exact_files: frozenset[str] = frozenset(), allow_dir_root: bool = True) -> bool:
    if not target or not target.startswith("/") or "\x00" in target:
        return False
    raw_segments = [seg for seg in target.split("/") if seg]
    if ".." in raw_segments or "." in raw_segments:
        return False
    norm = posixpath.normpath(target)
    if norm in exact_files:
        return True
    for prefix in prefixes:
        if prefix.endswith("/"):
            root = prefix.rstrip("/")
            if norm.startswith(prefix):
                return True
            if allow_dir_root and norm == root:
                return True
        elif norm == prefix:
            return True
    return False


def _raw_slice(source: str, node: Any) -> str:
    pos = getattr(node, "pos", None)
    if isinstance(pos, (tuple, list)) and len(pos) == 2:
        return source[pos[0] : pos[1]]
    return getattr(node, "word", "")


def _is_valid_exe_path(deobf_exe: str, base_cmd: str) -> bool:
    if "/" not in deobf_exe:
        return True
    allowed_paths = PINNED_SYSTEM_PATHS.get(base_cmd, frozenset())
    return deobf_exe in allowed_paths


class _SecurityASTAuditor:
    """Allowlist-first recursive Bash AST visitor."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.findings: list[ASTFinding] = []
        self.binaries: list[str] = []
        self.max_tier: SecurityTier = SecurityTier.TIER_0_READONLY
        self.overridable: bool = True

    def _escalate_tier(self, tier: SecurityTier) -> None:
        order = {
            SecurityTier.TIER_0_READONLY: 0,
            SecurityTier.TIER_1_BOUNDED_HEAL: 1,
            SecurityTier.TIER_2_BLOCKED: 2,
        }
        if order[tier] > order[self.max_tier]:
            self.max_tier = tier

    def _block(self, rule_id: str, message: str, token: str, *, overridable: bool = True) -> None:
        self.findings.append(ASTFinding(rule_id=rule_id, severity="BLOCK", message=message, offending_token=token))
        self._escalate_tier(SecurityTier.TIER_2_BLOCKED)
        if not overridable:
            self.overridable = False

    def walk(self, node: Any, *, piped_in: bool = False) -> None:
        kind = getattr(node, "kind", "")
        if kind not in ALLOWED_AST_KINDS:
            self._block("AST-005", f"Disallowed shell AST construct '{kind}'.", _raw_slice(self.source, node), overridable=False)
            return
        if kind == "operator":
            op = getattr(node, "op", "")
            if op not in ALLOWED_LIST_OPS:
                self._block("AST-005", f"Operator '{op}' is prohibited.", op, overridable=False)
            return
        if kind == "pipe":
            pipe_sym = getattr(node, "pipe", "|")
            if pipe_sym != "|":
                self._block("AST-005", f"Pipe variant '{pipe_sym}' is prohibited.", pipe_sym, overridable=False)
            return
        if kind == "command":
            self._inspect_command(node, piped_in=piped_in)
            return
        if kind == "pipeline":
            cmd_idx = 0
            for part in getattr(node, "parts", []):
                pk = getattr(part, "kind", "")
                if pk == "pipe":
                    self.walk(part)
                else:
                    self.walk(part, piped_in=cmd_idx > 0)
                    cmd_idx += 1
            return
        for part in getattr(node, "parts", []):
            self.walk(part, piped_in=piped_in)

    def _inspect_command(self, cmd_node: Any, *, piped_in: bool) -> None:
        parts = getattr(cmd_node, "parts", [])
        for part in parts:
            pk = getattr(part, "kind", "")
            if pk != "word":
                self._block("AST-006", f"Disallowed command part '{pk}'.", _raw_slice(self.source, part), overridable=False)
                return

        words = [p for p in parts if getattr(p, "kind", "") == "word"]
        if not words:
            return
        exe_node = words[0]
        if getattr(exe_node, "parts", None):
            self._block("AST-005", "Dynamic expansion inside executable token.", _raw_slice(self.source, exe_node), overridable=False)
            return

        raw_exe = _raw_slice(self.source, exe_node)
        deobf_exe, was_obfuscated = _deobfuscate_word(raw_exe)
        base_cmd = posixpath.basename(deobf_exe)
        self.binaries.append(base_cmd)

        if was_obfuscated:
            self._block("AST-002", f"Obfuscated executable token '{raw_exe}' resolves to '{base_cmd}'.", raw_exe, overridable=False)

        for arg_node in words[1:]:
            if getattr(arg_node, "parts", None):
                self._block("AST-005", "Dynamic expansion inside argument.", _raw_slice(self.source, arg_node), overridable=False)
                return

        args = [getattr(w, "word", "") for w in words[1:]]
        raw_args = [_raw_slice(self.source, w) for w in words[1:]]

        if base_cmd in DENYLIST_BINARIES:
            self._block("AST-004", f"Prohibited or high-risk binary '{base_cmd}' blocked.", raw_exe, overridable=False)
            return
        if not _is_valid_exe_path(deobf_exe, base_cmd):
            self._block("AST-004", f"Unpinned executable path '{deobf_exe}' blocked.", raw_exe, overridable=False)
            return
        if base_cmd in TIER0_READONLY_BINARIES:
            self._validate_tier0_args(base_cmd, args, raw_args, piped_in=piped_in)
            return
        if base_cmd in TIER1_HEAL_BINARIES:
            self._validate_tier1_args(base_cmd, args, raw_args)
            return
        self._block("AST-007", f"Command '{base_cmd}' is not in Capability-Scoped Allowlist.", raw_exe)

    def _validate_tier0_args(self, cmd: str, args: list[str], raw_args: list[str], *, piped_in: bool) -> None:
        if cmd in ("grep", "egrep"):
            self._validate_grep(cmd, args, raw_args, piped_in=piped_in)
            return
        if cmd in ("head", "tail"):
            self._validate_head_tail(cmd, args, piped_in=piped_in)
            return
        if cmd in ("cat", "stat", "ls", "du", "df"):
            self._validate_path_diag(cmd, args, raw_args, piped_in=piped_in)
            return
        if cmd in ("ss", "netstat"):
            self._validate_flag_only(cmd, args, SS_ALLOWED_FLAGS)
            return
        if cmd == "ps":
            self._validate_flag_only(cmd, args, PS_ALLOWED_FLAGS)
            return
        if cmd == "lsof":
            self._validate_lsof(args)
            return
        if cmd == "pg_isready":
            self._validate_pg_isready(args)

    def _validate_grep(self, cmd: str, args: list[str], raw_args: list[str], *, piped_in: bool) -> None:
        positional: list[str] = []
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg.startswith("-"):
                if arg in GREP_VALUE_FLAGS:
                    if idx + 1 >= len(args) or not args[idx + 1].isdigit():
                        self._block("AST-006", f"Flag '{arg}' requires a numeric count.", arg)
                        return
                    idx += 2
                    continue
                if arg not in GREP_ALLOWED_FLAGS:
                    self._block("AST-006", f"Disallowed {cmd} flag '{arg}'.", arg, overridable=False)
                    return
                idx += 1
                continue
            if _has_unquoted_obfuscation(raw_args[idx], arg):
                self._block("AST-002", "Obfuscated token inside grep argument.", raw_args[idx], overridable=False)
                return
            positional.append(arg)
            idx += 1

        if not positional:
            self._block("AST-007", f"'{cmd}' requires a pattern.", cmd)
            return
        if len(positional) < 2 and not piped_in:
            self._block("AST-007", f"'{cmd}' requires an allowlisted file path when not piped.", cmd)
            return
        for target in positional[1:]:
            if not _is_path_allowed(target, ALLOWED_READ_PREFIXES):
                self._block("AST-007", f"grep target outside allowlisted directories: '{target}'.", target, overridable=False)

    def _validate_head_tail(self, cmd: str, args: list[str], *, piped_in: bool) -> None:
        positional: list[str] = []
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg in ("-n", "-c"):
                if idx + 1 >= len(args) or not args[idx + 1].isdigit():
                    self._block("AST-006", f"Flag '{arg}' requires a non-negative integer.", arg)
                    return
                idx += 2
                continue
            if arg.startswith("-n") and arg[2:].isdigit():
                idx += 1
                continue
            if arg.startswith("-"):
                self._block("AST-006", f"Disallowed {cmd} flag '{arg}'.", arg, overridable=False)
                return
            positional.append(arg)
            idx += 1

        if not positional and not piped_in:
            self._block("AST-007", f"'{cmd}' requires an allowlisted file path when not piped.", cmd)
            return
        for target in positional:
            if not _is_path_allowed(target, ALLOWED_READ_PREFIXES):
                self._block("AST-007", f"Read path outside allowlisted directories: '{target}'.", target, overridable=False)

    def _validate_path_diag(self, cmd: str, args: list[str], raw_args: list[str], *, piped_in: bool) -> None:
        allowed_flags = {"df": DF_ALLOWED_FLAGS, "du": DU_ALLOWED_FLAGS, "ls": LS_ALLOWED_FLAGS, "stat": STAT_ALLOWED_FLAGS}.get(cmd, frozenset())
        positional: list[str] = []
        for idx, arg in enumerate(args):
            if arg.startswith("-"):
                if arg not in allowed_flags:
                    self._block("AST-006", f"Disallowed {cmd} flag '{arg}'.", arg, overridable=False)
                    return
                continue
            if _has_unquoted_obfuscation(raw_args[idx], arg):
                self._block("AST-002", f"Obfuscated argument inside '{cmd}'.", raw_args[idx], overridable=False)
                return
            positional.append(arg)

        if cmd in ("cat", "stat") and not positional and not (cmd == "cat" and piped_in):
            self._block("AST-007", f"'{cmd}' requires an explicit allowlisted file path.", cmd)
            return
        for target in positional:
            if not _is_path_allowed(target, ALLOWED_READ_PREFIXES):
                self._block("AST-007", f"Read path outside allowlisted directories: '{target}'.", target, overridable=False)

    def _validate_flag_only(self, cmd: str, args: list[str], allowed_flags: frozenset[str]) -> None:
        for arg in args:
            if arg not in allowed_flags:
                self._block("AST-006", f"Disallowed {cmd} argument '{arg}'.", arg, overridable=False)
                return

    def _validate_lsof(self, args: list[str]) -> None:
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg in LSOF_ALLOWED_FLAGS:
                if arg == "-i" and idx + 1 < len(args) and re.fullmatch(r":\d{1,5}", args[idx + 1]):
                    idx += 2
                    continue
                idx += 1
                continue
            if arg.startswith("-i:") and re.fullmatch(r"-i:\d{1,5}", arg):
                idx += 1
                continue
            self._block("AST-006", f"Disallowed lsof argument '{arg}'.", arg, overridable=False)
            return

    def _validate_pg_isready(self, args: list[str]) -> None:
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg in ("-h", "-p") and idx + 1 < len(args):
                val = args[idx + 1]
                if (arg == "-h" and val in ("127.0.0.1", "localhost")) or (arg == "-p" and val.isdigit()):
                    idx += 2
                    continue
            if arg == "-q":
                idx += 1
                continue
            self._block("AST-006", f"Disallowed pg_isready argument '{arg}'.", arg)
            return

    def _validate_tier1_args(self, cmd: str, args: list[str], raw_args: list[str]) -> None:
        if cmd == "systemctl":
            self._validate_systemctl(args, raw_args)
            return
        if cmd == "nginx":
            self._validate_nginx(args, raw_args)
            return
        self._escalate_tier(SecurityTier.TIER_1_BOUNDED_HEAL)
        if cmd == "sed":
            self._validate_sed(args, raw_args)
        elif cmd == "truncate":
            self._validate_truncate(args, raw_args)

    def _validate_systemctl(self, args: list[str], raw_args: list[str]) -> None:
        if any(_has_unquoted_obfuscation(r, a) for r, a in zip(raw_args, args)):
            self._block("AST-002", "Obfuscated token in systemctl argument.", " ".join(raw_args), overridable=False)
            return
        if len(args) != 2 or args[0] not in ALLOWED_SYSTEMCTL_ACTIONS or args[1] not in ALLOWED_SERVICES:
            self._block("AST-007", "systemctl requires exact '<action> <managed_service>' form.", " ".join(args))
            return
        if args[0] != "status":
            self._escalate_tier(SecurityTier.TIER_1_BOUNDED_HEAL)

    def _validate_nginx(self, args: list[str], raw_args: list[str]) -> None:
        if any(_has_unquoted_obfuscation(r, a) for r, a in zip(raw_args, args)):
            self._block("AST-002", "Obfuscated token in nginx argument.", " ".join(raw_args), overridable=False)
            return
        if args == ["-t"]:
            return
        if args == ["-s", "reload"]:
            self._escalate_tier(SecurityTier.TIER_1_BOUNDED_HEAL)
            return
        self._block("AST-007", "Only 'nginx -t' or 'nginx -s reload' is permitted.", " ".join(args))

    def _validate_sed(self, args: list[str], raw_args: list[str]) -> None:
        positional: list[tuple[str, str]] = []
        for arg, raw_a in zip(args, raw_args):
            if arg.startswith("--"):
                if arg == "--in-place" or arg in ("--quiet", "--silent", "--regexp-extended"):
                    continue
                if arg.startswith("--in-place=") and SAFE_SED_SUFFIX_RE.match(arg.split("=", 1)[1]):
                    continue
                self._block("AST-006", f"Disallowed sed long flag '{arg}'.", arg, overridable=False)
                return
            if arg.startswith("-") and len(arg) > 1:
                if arg.startswith("-i") and SAFE_SED_SUFFIX_RE.match(arg[2:]):
                    continue
                if all(ch in {"n", "E", "r", "i"} for ch in arg[1:]):
                    continue
                self._block("AST-006", f"Disallowed sed short flag '{arg}'.", arg, overridable=False)
                return
            positional.append((arg, raw_a))

        if len(positional) < 2:
            self._block("AST-006", "sed requires an explicit safe substitution script and target path.", " ".join(args))
            return

        script, targets = positional[0][0], positional[1:]
        m = SAFE_SED_SUBST_RE.match(script)
        if not m:
            self._block("AST-006", f"Unsafe or non-substitution sed script rejected: '{script}'.", script, overridable=False)
            return
        replacement = m.group(3)
        if "\\n" in replacement or "\n" in replacement or "\r" in replacement:
            self._block("AST-006", "Newline injection inside sed replacement is prohibited.", script, overridable=False)
            return

        for target, raw_t in targets:
            if _has_unquoted_obfuscation(raw_t, target):
                self._block("AST-002", "Obfuscated sed target path rejected.", raw_t, overridable=False)
                return
            if not _is_path_allowed(target, ALLOWED_WRITE_PREFIXES, allow_dir_root=False):
                self._block("AST-006", f"sed target outside allowlisted remediation paths: '{target}'.", target, overridable=False)
                return

    def _validate_truncate(self, args: list[str], raw_args: list[str]) -> None:
        if any(_has_unquoted_obfuscation(r, a) for r, a in zip(raw_args, args)):
            self._block("AST-002", "Obfuscated token in truncate argument.", " ".join(raw_args), overridable=False)
            return
        has_zero_size = False
        targets: list[str] = []
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg in ("-s", "--size"):
                if idx + 1 >= len(args) or args[idx + 1] != "0":
                    self._block("AST-006", "truncate size flag must explicitly specify 0.", " ".join(args))
                    return
                has_zero_size = True
                idx += 2
                continue
            if arg in ("-s0", "--size=0"):
                has_zero_size = True
                idx += 1
                continue
            if arg.startswith("-"):
                self._block("AST-006", f"Disallowed truncate flag '{arg}'.", arg, overridable=False)
                return
            targets.append(arg)
            idx += 1

        if not has_zero_size or not targets:
            self._block("AST-006", "truncate requires zero-size flag and an allowlisted cache path.", " ".join(args))
            return
        for target in targets:
            if not _is_path_allowed(target, ALLOWED_STORAGE_PREFIXES, exact_files=ALLOWED_STORAGE_FILES, allow_dir_root=False):
                self._block("AST-006", f"truncate target outside bounded cache files: '{target}'.", target, overridable=False)
                return


def validate_command_ast(command: str) -> ASTAuditResult:
    """Parse shell command into Bash AST and enforce fail-closed allowlist policy."""
    stripped = command.strip()
    if not stripped or "\x00" in stripped:
        return ASTAuditResult(
            command=command,
            allowed=False,
            tier=SecurityTier.TIER_2_BLOCKED,
            normalized_binaries=[],
            findings=[ASTFinding("AST-001", "BLOCK", "Empty or NUL-byte command rejected.", command)],
            requires_hitl=True,
            overridable=False,
        )

    try:
        trees = bashlex.parse(stripped)
    except Exception as exc:
        return ASTAuditResult(
            command=command,
            allowed=False,
            tier=SecurityTier.TIER_2_BLOCKED,
            normalized_binaries=[],
            findings=[ASTFinding("AST-001", "BLOCK", f"Fail-closed AST parse failure: {exc}", stripped)],
            requires_hitl=True,
            overridable=False,
        )

    auditor = _SecurityASTAuditor(stripped)
    for tree in trees:
        auditor.walk(tree)

    allowed = auditor.max_tier != SecurityTier.TIER_2_BLOCKED
    return ASTAuditResult(
        command=command,
        allowed=allowed,
        tier=auditor.max_tier,
        normalized_binaries=auditor.binaries,
        findings=auditor.findings,
        requires_hitl=not allowed,
        overridable=auditor.overridable if not allowed else True,
    )
