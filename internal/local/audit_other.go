//go:build !linux && !windows

package local

import (
	"context"
	"runtime"

	"netvigil/internal/rules"
)

func collectPlatform(ctx context.Context, hasher *HashCache, skipHash bool, report func(int, string)) ([]rules.Process, []rules.Socket, []rules.Persistence, []string, error) {
	return nil, nil, nil, []string{"Local audit is currently implemented for Linux and Windows (running on " + runtime.GOOS + ")"}, nil
}
