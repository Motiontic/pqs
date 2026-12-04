module github.com/Motiontic/pql/usecases/uc4-release-signing

go 1.27

require (
	github.com/Motiontic/pql/cli v0.0.0
	github.com/Motiontic/pql/packages/go v0.0.0
)

replace (
	github.com/Motiontic/pql/cli => ../../cli
	github.com/Motiontic/pql/packages/go => ../../packages/go
)
