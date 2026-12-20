package main

import (
	"errors"

	"go.opentelemetry.io/collector/otelcol"
)

// components is replaced by build/ocb/components.go through the build overlay.
// A plain `go build` therefore fails closed instead of running without OCB.
func components() (otelcol.Factories, error) {
	return otelcol.Factories{}, errors.New("collector factories unavailable; build with make")
}
