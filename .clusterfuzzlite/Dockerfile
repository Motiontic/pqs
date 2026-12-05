# ClusterFuzzLite build image for the Go fuzz targets (fuzz/go). The base image is pinned by digest
# (gcr.io/oss-fuzz-base/base-builder-go:latest as of 2026-12-05, which ships Go 1.27.1 and
# go-118-fuzz-build); bump it deliberately, never float it.
FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:d7f52f1bdb58aafce18d09c68c4eaf07586fe14cfe24ae6596ebcf0392c3b03f
# The whole repo: fuzz/go uses a replace directive to ../../packages/go and reads spec/vectors.
COPY . $SRC/pqs
WORKDIR $SRC/pqs
COPY .clusterfuzzlite/build.sh $SRC/
