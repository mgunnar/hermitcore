"""Build system integrations package (Visual Studio/MSBuild, CMake, Makefile, GNAT GPR)."""

from hermitcore.build_systems.cmake import CMakeBuildIntegration
from hermitcore.build_systems.gnat_gpr import GnatGprBuildIntegration
from hermitcore.build_systems.makefile import MakefileBuildIntegration
from hermitcore.build_systems.visual_studio.integration import VisualStudioBuildIntegration

__all__ = [
    "CMakeBuildIntegration",
    "GnatGprBuildIntegration",
    "MakefileBuildIntegration",
    "VisualStudioBuildIntegration",
]
