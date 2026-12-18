//go:build windows

package main

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/sys/windows/svc"
)

func TestServiceStopsOnRequestAndReportsFailures(t *testing.T) {
	requests, changes := make(chan svc.ChangeRequest), make(chan svc.Status, 10)
	result := make(chan uint32, 1)
	go func() {
		_, code := forwarderService{run: func(ctx context.Context) error { <-ctx.Done(); return nil }}.Execute(nil, requests, changes)
		result <- code
	}()
	requests <- svc.ChangeRequest{Cmd: svc.Shutdown}
	if code := <-result; code != 0 {
		t.Fatalf("clean stop returned %d", code)
	}

	failing := forwarderService{run: func(context.Context) error { return errors.New("boom") }}
	if _, code := failing.Execute(nil, requests, changes); code == 0 {
		t.Fatal("a failed run must return an error code so Windows restarts the service")
	}
}
