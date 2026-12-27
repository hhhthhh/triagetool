"""Base interface for triagetool external CLI & custom plugins."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set

from ..config import RuntimeConfig
from ..models.signals import ArtifactBundle


@dataclass
class PluginContext:
    """Data passed to a plugin during artifact triage."""

    bundle: ArtifactBundle
    data: bytes
    filename: str
    indicator: str
    cfg: RuntimeConfig
    extracted_text: str = ""
    extra: Dict[str, object] = field(default_factory=dict)


class ToolPlugin:
    """Subclass this to add a custom CLI or Python inspection plugin.

    Custom plugins placed in `~/.config/triagetool/plugins/*.py` (or
    `TRIAGETOOL_PLUGINS_DIR`) that subclass `ToolPlugin` are loaded automatically.
    """

    name: str = "unnamed_plugin"
    description: str = ""
    binary: Optional[str] = None           # External CLI binary name, if any
    artifact_types: Set[str] = set()       # Empty set = runs on all artifact types
    requires_online: bool = False
    install_hint: str = ""
    timeout_seconds: int = 12

    def is_available(self) -> bool:
        if self.binary is None:
            return True
        return shutil.which(self.binary) is not None

    def supports(self, artifact_type: str, online: bool) -> bool:
        if self.requires_online and not online:
            return False
        if self.artifact_types and artifact_type not in self.artifact_types:
            return False
        return self.is_available()

    def run_cmd(self, args: List[str], *, timeout: Optional[int] = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout or self.timeout_seconds,
            check=False,
        )

    def with_tempfile(self, data: bytes, suffix: str = ".bin"):
        tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=True)
        tmp.write(data)
        tmp.flush()
        return tmp

    def run(self, ctx: PluginContext) -> None:  # pragma: no cover
        raise NotImplementedError

    def status_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "description": self.description,
            "binary": self.binary,
            "available": self.is_available(),
            "artifact_types": sorted(self.artifact_types) if self.artifact_types else ["all"],
            "requires_online": self.requires_online,
            "install_hint": self.install_hint,
        }
