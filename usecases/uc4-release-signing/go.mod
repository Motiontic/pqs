module github.com/Motiontic/pqs/usecases/uc4-release-signing

go 1.27

require (
	github.com/Motiontic/pqs/cli v0.0.0
	github.com/Motiontic/pqs/packages/go v0.0.0
)

replace (
	github.com/Motiontic/pqs/cli => ../../cli
	github.com/Motiontic/pqs/packages/go => ../../packages/go
)
