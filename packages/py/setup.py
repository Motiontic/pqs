"""Keep test modules out of the built wheel.

Metadata lives in pyproject.toml. Tests sit next to the code they test (pqlock/<module>/test_*.py),
and pqlock/seal/_testing.py holds the deterministic, fixed-nonce seal used to generate spec
vectors. None of these belong in a published package, so build_py drops them. The sdist keeps
them, so the tests still run from a source checkout.
"""

from setuptools import setup
from setuptools.command.build_py import build_py


class BuildPyWithoutTests(build_py):
    def find_package_modules(self, package, package_dir):
        modules = super().find_package_modules(package, package_dir)
        return [(pkg, mod, path) for (pkg, mod, path) in modules if not (mod.startswith("test_") or mod == "_testing")]


setup(cmdclass={"build_py": BuildPyWithoutTests})
