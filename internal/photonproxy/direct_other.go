//go:build !linux

package photonproxy

import (
	"context"
	"errors"
	"net"
)

var errDirectRequiresLinux = errors.New("direct Photon links require Linux")

func listenDirectInNamespace(context.Context, string, string) (net.Listener, error) {
	return nil, errDirectRequiresLinux
}

func inLinkNamespace[T any](_ string, _ func() (T, error)) (T, error) {
	var zero T
	return zero, errDirectRequiresLinux
}
