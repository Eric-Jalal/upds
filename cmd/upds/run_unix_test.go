//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func init() { trapMode = trap }

// trap is the command of the signal test. Like terraform it waits to be told to stop, takes its
// time to stop, and would quit at once if it were told a second time. It writes down the process
// group it runs in and how often it was told.
func trap() {
	marker := os.Getenv("UPDS_TEST_TRAP")
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	_ = os.WriteFile(marker+".ready", []byte(strconv.Itoa(syscall.Getpgrp())), 0o600)
	<-signals
	told := 1
	soon := time.After(400 * time.Millisecond)
counting:
	for {
		select {
		case <-signals:
			told++
		case <-soon:
			break counting
		}
	}
	// Still finishing what it began: longer than an impatient parent would wait.
	time.Sleep(600 * time.Millisecond)
	_ = os.WriteFile(marker, []byte(strconv.Itoa(told)), 0o600)
	os.Exit(0)
}

// A runner tells upds to stop while the command runs. The command is told once, is given the
// time it needs, and only then is the grant ended. Terraform quits at once with its lock held
// when it is told twice, and it is told twice when a wrapper repeats what the runner already
// sent to the whole process group.
func TestRunHandsOneSignalToTheCommand(t *testing.T) {
	b := newTestBroker(t, "granted")
	marker := filepath.Join(t.TempDir(), "trap")
	t.Setenv("UPDS_TEST_TRAP", marker)
	args := runArgs(t, b)
	done := make(chan error, 1)
	go func() { done <- cmdRun(args, &bytes.Buffer{}) }()

	group := ""
	for deadline := time.Now().Add(30 * time.Second); group == "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if raw, err := os.ReadFile(marker + ".ready"); err == nil {
			group = string(raw)
		}
	}
	if group == "" {
		t.Fatal("the command did not start")
	}
	// With no terminal the command has a process group of its own, so what a runner sends to
	// upds's group does not reach it a second time.
	if !isTerminal(os.Stdin) && group == strconv.Itoa(syscall.Getpgrp()) {
		t.Error("the command runs in upds's own process group")
	}
	b.mu.Lock()
	ended := b.done
	b.mu.Unlock()
	if ended != 0 {
		t.Fatal("the grant was ended while the command ran")
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("a command that stopped cleanly: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("upds run did not end")
	}
	// The command wrote this after it had taken its time. Had it been killed, there would be
	// no file.
	told, err := os.ReadFile(marker)
	if err != nil || string(told) != "1" {
		t.Errorf("the command was told to stop %q time(s), %v", told, err)
	}
	if b.done != 1 {
		t.Errorf("the grant was ended %d time(s)", b.done)
	}
}

// A stop signal that came before the command was started: the command is not started.
func TestRunDoesNotStartACommandItWasToldToStop(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	t.Setenv("UPDS_TEST_COMMAND_EXIT", "0")
	t.Setenv("UPDS_TEST_MARKER", marker)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	released := false
	err := runChild(exec.Command(os.Args[0]), ctx, func() { released = true })
	if !errors.Is(err, errToldToStop) || released {
		t.Errorf("a command after a stop signal: %v, the caller's listening was ended: %v", err, released)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Error("the command was started although upds had been told to stop")
	}
}

// The command is over and upds is telling the broker. A second stop signal in that moment must
// not take upds away: the grant would stay until its own end.
func TestRunEndsTheGrantThroughASecondSignal(t *testing.T) {
	b := newTestBroker(t, "granted")
	b.onDone = func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		// The signal is on its way when the call returns, and on a loaded machine it can take a
		// moment to arrive. The answer waits for it: this test is about a signal that comes
		// while upds is telling the broker. One that arrives after upds has returned finds
		// nobody listening and ends the test run itself, which says nothing about upds.
		time.Sleep(300 * time.Millisecond)
	}
	t.Setenv("UPDS_TEST_COMMAND_EXIT", "0")
	if err := cmdRun(runArgs(t, b), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if b.done != 1 {
		t.Errorf("the grant was ended %d time(s)", b.done)
	}
}
