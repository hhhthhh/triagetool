"""Plugin discovery, loading, and safe execution."""

from __future__ import annotations

import importlib.util
import inspect
import os
from pathlib import Path
from typing import Dict, List, Optional

from .base import PluginContext, ToolPlugin
from .builtin_cli import BUILTIN_PLUGINS


class PluginManager:
    """Manages built-in CLI plugins and user-supplied custom plugins."""

    def __init__(self, extra_dir: Optional[str] = None) -> None:
        self.plugins: List[ToolPlugin] = [cls() for cls in BUILTIN_PLUGINS]
        plugins_dir = extra_dir or os.environ.get("TRIAGETOOL_PLUGINS_DIR") or str(
            Path.home() / ".config" / "triagetool" / "plugins"
        )
        self._load_user_plugins(Path(plugins_dir))

    def _load_user_plugins(self, directory: Path) -> None:
        if not directory.is_dir():
            return
        for py_file in sorted(directory.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            try:
                spec = importlib.util.spec_from_file_location(f"triagetool_user_plugin_{py_file.stem}", py_file)
                if spec is None or spec.loader is None:
                    continue
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                for _name, obj in inspect.getmembers(mod, inspect.isclass):
                    if issubclass(obj, ToolPlugin) and obj is not ToolPlugin and obj not in BUILTIN_PLUGINS:
                        self.plugins.append(obj())
            except Exception:
                # Never crash triage because of a broken third-party plugin
                continue

    def status(self) -> List[Dict[str, object]]:
        return [p.status_dict() for p in self.plugins]

    def run_for(self, ctx: PluginContext) -> None:
        for plugin in self.plugins:
            if not plugin.supports(ctx.bundle.artifact_type, ctx.cfg.online):
                continue
            try:
                plugin.run(ctx)
            except Exception as exc:
                ctx.bundle.mark_failed(plugin.name, str(exc))
