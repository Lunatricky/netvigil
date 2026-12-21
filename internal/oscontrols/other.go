//go:build !windows && !linux

package oscontrols

import (
	"context"
	"errors"
)

func ListControls(ctx context.Context) ([]Control, error) {
	return []Control{}, nil
}

func togglePlatform(ctx context.Context, id string, enable bool) error {
	return errors.New("OS controls are not supported on this platform")
}

func openSettingsPlatform(uri string) error {
	return errors.New("Open OS Settings is only supported on Windows desktop")
}

func revertFirewallBlockPlatform(ctx context.Context, targetID string) error {
	return errors.New("firewall revert is not supported on this platform")
}
