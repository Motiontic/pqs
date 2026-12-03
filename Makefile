# PQS. `make ci` is the Witness build step for the harness service (witness/pqs.config.json).
# Each step skips languages whose toolchain is missing; see scripts/ci/.
.PHONY: ci lint unit vectors conformance build clean

ci: lint unit vectors conformance build
	@echo "make ci: ok"

lint:
	@bash scripts/ci/lint.sh

unit:
	@bash scripts/ci/unit.sh

vectors:
	@bash scripts/ci/vectors.sh

conformance:
	@bash conformance/run.sh

build:
	@bash scripts/ci/build.sh

clean:
	rm -rf usecases/*/bin
