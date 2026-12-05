"""Explicit, static component registry for build integrations, languages, plugins, and platforms.

No dynamic arbitrary code loading is performed: components are registered explicitly
in code (or injected in tests) and filtered by user configuration (`enabled_plugins`,
`disabled_plugins`).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from hermitcore.config import AuditConfig
from hermitcore.core.contracts import (
    BuildIntegration,
    LanguageModule,
    PlatformAnalyzer,
    TechnologyPlugin,
)


@dataclass
class ComponentRegistry:
    """Explicit registry holding active platform dimensions."""

    build_integrations: list[BuildIntegration] = field(default_factory=list)
    language_modules: list[LanguageModule] = field(default_factory=list)
    technology_plugins: list[TechnologyPlugin] = field(default_factory=list)
    platform_analyzers: list[PlatformAnalyzer] = field(default_factory=list)

    def register_build_integration(self, integration: BuildIntegration) -> None:
        if all(b.component_id != integration.component_id for b in self.build_integrations):
            self.build_integrations.append(integration)

    def register_language_module(self, module: LanguageModule) -> None:
        if all(m.component_id != module.component_id for m in self.language_modules):
            self.language_modules.append(module)

    def register_technology_plugin(self, plugin: TechnologyPlugin) -> None:
        if all(p.component_id != plugin.component_id for p in self.technology_plugins):
            self.technology_plugins.append(plugin)

    def register_platform_analyzer(self, analyzer: PlatformAnalyzer) -> None:
        if all(a.component_id != analyzer.component_id for a in self.platform_analyzers):
            self.platform_analyzers.append(analyzer)

    def active_language_modules(self, config: AuditConfig) -> list[LanguageModule]:
        """Filter registered language modules according to config enable/disable lists."""
        enabled_filter = {l.lower() for l in config.enabled_languages} if config.enabled_languages else set()
        disabled_filter = {l.lower() for l in config.disabled_languages}
        selected: list[LanguageModule] = []
        for mod in self.language_modules:
            lid = mod.language_id.lower()
            cid = mod.component_id.lower()
            if enabled_filter and lid not in enabled_filter and cid not in enabled_filter:
                continue
            if lid in disabled_filter or cid in disabled_filter:
                continue
            selected.append(mod)
        return selected

    def active_technology_plugins(self, config: AuditConfig) -> list[TechnologyPlugin]:
        """Filter registered technology plugins according to config enable/disable lists."""
        enabled_filter = {p.lower() for p in config.enabled_plugins} if config.enabled_plugins else set()
        disabled_filter = {p.lower() for p in config.disabled_plugins}
        selected: list[TechnologyPlugin] = []
        for plugin in self.technology_plugins:
            pid = plugin.component_id.lower()
            if enabled_filter and pid not in enabled_filter:
                continue
            if pid in disabled_filter:
                continue
            selected.append(plugin)
        return selected

    def active_summary(self, config: AuditConfig) -> dict[str, list[str]]:
        return {
            "build_systems": [b.component_id for b in self.build_integrations],
            "languages": [m.component_id for m in self.active_language_modules(config)],
            "technology_plugins": [p.component_id for p in self.active_technology_plugins(config)],
            "platforms": [a.component_id for a in self.platform_analyzers],
        }


def build_default_registry() -> ComponentRegistry:
    """Create the default explicit registry of supported build, language, plugin, and platform components."""
    from hermitcore.build_systems import (
        CMakeBuildIntegration,
        GnatGprBuildIntegration,
        MakefileBuildIntegration,
        VisualStudioBuildIntegration,
    )
    from hermitcore.languages import AdaLanguageModule, CLanguageModule, CppLanguageModule
    from hermitcore.platform.windows.analyzer import WindowsPlatformAnalyzer
    from hermitcore.plugins import BoostPlugin, CodejockPlugin, MisraIsoPlugin, QtPlugin

    reg = ComponentRegistry()
    reg.register_build_integration(VisualStudioBuildIntegration())
    reg.register_build_integration(CMakeBuildIntegration())
    reg.register_build_integration(MakefileBuildIntegration())
    reg.register_build_integration(GnatGprBuildIntegration())
    reg.register_language_module(CLanguageModule())
    reg.register_language_module(CppLanguageModule())
    reg.register_language_module(AdaLanguageModule())
    reg.register_platform_analyzer(WindowsPlatformAnalyzer())
    reg.register_technology_plugin(BoostPlugin())
    reg.register_technology_plugin(CodejockPlugin())
    reg.register_technology_plugin(QtPlugin())
    reg.register_technology_plugin(MisraIsoPlugin())
    return reg
