// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows
// +build windows

package internal

import (
	"fmt"
	"strings"
	"time"

	"github.com/shayne/go-wsl2-host/cmd/wsl2host/pkg/service"
	"github.com/shayne/go-wsl2-host/pkg/wslcli"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/debug"
	"golang.org/x/sys/windows/svc/eventlog"
)

var elog debug.Log

type windowserver struct{}

func (m *windowserver) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (ssec bool, errno uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPauseAndContinue
	changes <- svc.Status{State: svc.StartPending}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	// On consecutive failures the retry interval backs off so a persistent
	// problem (for example WSL returning 0xffffffff) does not flood the event
	// log with an entry every few seconds. Errors are only written when a run
	// transitions between succeeding and failing.
	retryIntervals := []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 5 * time.Minute}
	failCount := 0
	failing := false

	timer := time.NewTimer(retryIntervals[0])
	defer timer.Stop()

loop:
	for {
		select {
		case <-timer.C:
			err := service.Run(elog)
			if err != nil {
				if !failing {
					elog.Error(1, describeRunError(err))
				}
				failing = true
				if failCount < len(retryIntervals) {
					failCount++
				}
				timer.Reset(retryIntervals[failCount-1])
			} else {
				if failing {
					elog.Info(1, "wsl2host recovered, resumed normal operation")
				}
				failing = false
				failCount = 0
				timer.Reset(retryIntervals[0])
			}
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
				// Testing deadlock from https://code.google.com/p/winsvc/issues/detail?id=4
				time.Sleep(100 * time.Millisecond)
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				// golang.org/x/sys/windows/svc.TestExample is verifying this output.
				testOutput := strings.Join(args, "-")
				testOutput += fmt.Sprintf("-%d", c.Context)
				elog.Info(1, testOutput)
				break loop
			case svc.Pause:
				changes <- svc.Status{State: svc.Paused, Accepts: cmdsAccepted}
			case svc.Continue:
				changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}
			default:
				elog.Error(1, fmt.Sprintf("unexpected control request #%d", c))
			}
		}
	}
	changes <- svc.Status{State: svc.StopPending}
	return
}

// describeRunError adds an actionable hint when WSL reports the well known
// 0xffffffff exit code, which for this service means no WSL distribution was
// reachable for the account wsl.exe ran as.
func describeRunError(err error) string {
	msg := err.Error()
	if code, ok := wslcli.ExitCode(err); ok && uint32(code) == 0xffffffff {
		msg += " (exit code 0xffffffff: WSL has no accessible distribution for the service account. " +
			"Ensure WSL is installed and that a user is logged in; wsl2host must run as LocalSystem to impersonate that user.)"
	}
	return msg
}

// RunService runs the service logic
func RunService(name string, isDebug bool) {
	var err error
	if isDebug {
		elog = debug.New(name)
	} else {
		elog, err = eventlog.Open(name)
		if err != nil {
			return
		}
	}
	defer elog.Close()

	elog.Info(1, fmt.Sprintf("starting %s service", name))
	run := svc.Run
	if isDebug {
		run = debug.Run
	}
	err = run(name, &windowserver{})
	if err != nil {
		elog.Error(1, fmt.Sprintf("%s service failed: %v", name, err))
		return
	}
	elog.Info(1, fmt.Sprintf("%s service stopped", name))
}
