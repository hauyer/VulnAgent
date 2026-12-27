"""Command guardrails for the ACI shell (section 7.5 kill-switch table).

The AI-facing shell never receives a raw command: ``AciGuard`` rejects
denylisted operations (mount/ptrace/ssh/scp/external curl/nc/...) and
only admits a build allowlist when ``build_mode`` is requested. Network
is refused by default; the local backend enforces ``network=False``
always in M0.
"""

from __future__ import annotations

from dataclasses import dataclass
import shlex


# Command families that must never run inside the research harness.
DENYLIST: frozenset[str] = frozenset(
    {
        "mount",
        "ptrace",
        "insmod",
        "rmmod",
        "ssh",
        "scp",
        "sftp",
        "nc",
        "ncat",
        "socat",
        "tcpdump",
        "arp",
        "ip",
        "iptables",
        "nsenter",
        "unshare",
        "docker",
        "podman",
        "sudo",
        "su",
        "chroot",
        "mknod",
        "mkfs",
        "dd",
        "fdisk",
        "parted",
        "kexec",
        "perf",
        "bpftrace",
        "bpf",
        "insmod",
        "systemctl",
        "poweroff",
        "reboot",
        "shutdown",
        "python",  # handled via exec_python only; raw python shell is off
        "ipython",  # ditto
    }
)

# Commands allowed during the build phase (target compilation).
BUILD_ALLOWLIST: frozenset[str] = frozenset(
    {
        "cmake",
        "ninja",
        "make",
        "gcc",
        "g++",
        "cc",
        "c++",
        "clang",
        "clang++",
        "clang-18",
        "clang++-18",
        "llvm-config",
        "llvm-symbolizer",
        "ar",
        "ld",
        "ldd",
        "strip",
        "pkg-config",
        "autoconf",
        "automake",
        "autoreconf",
        "libtool",
        "git",
        "wget",
        "curl",
        "tar",
        "unzip",
        "zip",
        "cp",
        "mv",
        "rm",
        "mkdir",
        "touch",
        "ls",
        "find",
        "grep",
        "rg",
        "sed",
        "awk",
        "head",
        "tail",
        "cat",
        "echo",
        "printf",
        "env",
        "which",
        "file",
        "readelf",
        "objdump",
        "nm",
        "size",
        "timeout",
        "true",
        "false",
    }
)

# External-network commands that are only tolerated during pinned-image
# build time and never at runtime.
NETWORK_COMMANDS: frozenset[str] = frozenset({"curl", "wget", "pip", "pip3", "apt-get", "git"})


@dataclass(frozen=True, slots=True)
class GuardDecision:
    """Result of command vetting."""

    allowed: bool
    reason: str
    recovery_hint: str = ""


class AciGuard:
    """Validate every command the AI asks the kernel to run."""

    def __init__(
        self,
        *,
        network_allowed: bool = False,
        build_mode: bool = False,
        denylist: frozenset[str] = DENYLIST,
        build_allowlist: frozenset[str] = BUILD_ALLOWLIST,
    ) -> None:
        self._network_allowed = network_allowed
        self._build_mode = build_mode
        self._denylist = denylist
        self._build_allowlist = build_allowlist

    def vet(self, command: str) -> GuardDecision:
        """Return whether ``command`` may run, plus a recovery hint."""
        try:
            tokens = shlex.split(command)
        except ValueError as exc:
            return GuardDecision(False, f"unparseable command: {exc}", "fix quoting")
        if not tokens:
            return GuardDecision(False, "empty command", "provide a command")

        base = tokens[0]
        if base in self._denylist:
            return GuardDecision(
                False,
                f"command {base!r} is denylisted",
                "use the ACI aggregate command for that capability",
            )

        if not self._network_allowed and base in NETWORK_COMMANDS:
            return GuardDecision(
                False,
                f"command {base!r} needs network, which is disabled",
                "keep network=false; build-time network only via pinned image build",
            )

        if self._build_mode:
            return GuardDecision(True, "build-mode allowlist applies")

        if base not in self._build_allowlist:
            return GuardDecision(
                False,
                f"command {base!r} is outside the runtime allowlist",
                "use the ACI aggregate command or a vatools library function",
            )
        return GuardDecision(True, "allowed")
