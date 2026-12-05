package photonproxy

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

func listenDirectInNamespace(ctx context.Context, namespace, address string) (net.Listener, error) {
	return inLinkNamespace(namespace, func() (net.Listener, error) {
		if namespace != "" {
			// The direct listener verifies TLS/HTTP2 by dialing ::1 inside
			// this namespace. A freshly created namespace has lo down.
			if err := enableLinkLoopback(); err != nil {
				return nil, fmt.Errorf("enable loopback in link namespace %q: %w", namespace, err)
			}
		}
		return (&net.ListenConfig{}).Listen(ctx, "tcp6", address)
	})
}

func enableLinkLoopback() error {
	request, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, request); err != nil {
		return err
	}
	flags := request.Uint16()
	if flags&unix.IFF_UP != 0 {
		return nil
	}
	request.SetUint16(flags | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, request)
}

// The socket retains its namespace after the creating thread returns.
func inLinkNamespace[T any](name string, operation func() (T, error)) (T, error) {
	if name == "" {
		return operation()
	}
	var zero T
	if !filepath.IsAbs(name) {
		name = filepath.Join("/run/netns", name)
	}
	target, err := unix.Open(name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return zero, err
	}
	defer unix.Close(target)

	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		// A locked thread exits if restoring its original namespace fails.
		restore, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			done <- result{err: err}
			return
		}
		defer unix.Close(restore)
		var from, to unix.Stat_t
		if unix.Fstat(restore, &from) == nil && unix.Fstat(target, &to) == nil && from.Dev == to.Dev && from.Ino == to.Ino {
			runtime.UnlockOSThread()
			value, err := operation()
			done <- result{value: value, err: err}
			return
		}
		if err := unix.Setns(target, unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			done <- result{err: fmt.Errorf("enter link namespace: %w", err)}
			return
		}
		value, err := operation()
		if unix.Setns(restore, unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}
		done <- result{value: value, err: err}
	}()
	out := <-done
	return out.value, out.err
}
