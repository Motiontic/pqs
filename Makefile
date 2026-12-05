# PQL. `make ci` is the Witness build step for the harness service (witness/pql.config.json).
# Each step skips languages whose toolchain is missing; see scripts/ci/.
.PHONY: ci toolchain lint unit vectors conformance timing fuzz build clean release-dry-run

ci: toolchain lint unit vectors conformance timing fuzz build
	@echo "make ci: ok"

toolchain:
	@bash scripts/toolchain.sh

lint:
	@bash scripts/ci/lint.sh

unit:
	@bash scripts/ci/unit.sh

vectors:
	@bash scripts/ci/vectors.sh

conformance:
	@bash conformance/run.sh

timing:
	@bash scripts/ci/timing.sh

fuzz:
	@bash scripts/ci/fuzz.sh

build:
	@bash scripts/ci/build.sh

# Not part of make ci (GitHub CI runs it): npm pack + install smoke test, PyPI sdist/wheel + install
# smoke test, local Go tag (deleted again). Never publishes.
release-dry-run:
	@bash scripts/ci/release.sh

clean:
	rm -rf usecases/*/bin
