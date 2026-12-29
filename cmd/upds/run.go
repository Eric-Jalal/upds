package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

// cmdRun asks the broker, runs a command once the grant is in effect, and ends the grant when
// the command is over: whether it succeeded, failed or was stopped. It is for runners that have
// no step of their own that always runs last, such as Atlantis, where a failed apply skips every
// step after it.
func cmdRun(args []string, stdout io.Writer) error {
	split := -1
	for i, a := range args {
		if a == "--" {
			split = i
			break
		}
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var f requestFlags
	// The record is kept while the command runs and removed when the grant was ended. One that
	// is still there was left by a run that was killed: the next request in this directory
	// hands it to the broker, which ends that grant too.
	f.register(fs, ".upds-request.json")
	own := args
	if split >= 0 {
		own = args[:split]
	}
	pos, err := parseArgs(fs, own)
	if err != nil {
		return exitCode{exitUsage, ""}
	}
	if split < 0 || split == len(args)-1 {
		return exitCode{exitUsage, "run: give the command after --, as in: upds run plan.json --plan-file tf.plan -- terraform apply tf.plan"}
	}
	command := args[split+1:]

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rec, err := f.ask(ctx, pos, stdout)
	if rec.ID != "" {
		// From here on there is a request at the broker, and maybe a grant. Whatever happens
		// next, it is ended: also when the grant never came into effect, and when this process
		// is told to stop.
		defer func() {
			status, derr := endRequest(rec)
			if derr != nil {
				// Said where the run's output goes, because nobody reads another place. The
				// record stays, so the next request here, or upds done, ends the grant.
				fmt.Fprintf(stdout, "upds: WARNING: the grant of request %s could not be ended (%v). It lasts until its own end, or until the next upds request in this directory\n", rec.ID, derr)
				return
			}
			fmt.Fprintf(stdout, "upds: request %s is %s\n", rec.ID, status)
			forgetRecord(*f.out, rec)
		}()
	}
	if err != nil {
		return err
	}
	code, err := runCommand(ctx, command)
	if err != nil {
		return fmt.Errorf("run: %w", err)
	}
	if code != 0 {
		return exitCode{code, ""}
	}
	return nil
}

// forgetRecord removes the record of a request that is over, if the file still holds that one.
func forgetRecord(path string, rec requestRecord) {
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	var kept requestRecord
	if err == nil && json.Unmarshal(raw, &kept) == nil && kept.ID == rec.ID {
		_ = os.Remove(path)
	}
}

// runCommand runs the command with this process's input and output and returns its exit status.
// When this process is told to stop, the command is told too, and is given half a minute.
func runCommand(ctx context.Context, command []string) (int, error) {
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		if cmd.Process.Signal(syscall.SIGTERM) != nil {
			_ = cmd.Process.Kill() // a platform with no such signal
		}
		select {
		case err = <-done:
		case <-time.After(30 * time.Second):
			_ = cmd.Process.Kill()
			err = <-done
		}
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exit):
		if code := exit.ExitCode(); code > 0 {
			return code, nil
		}
		return 1, nil // ended by a signal
	}
	return 0, err
}

// endRequest tells the broker that the run is over: its grant is taken away, and a request
// nobody decided is withdrawn. It tries a few times, with a context of its own, because it runs
// when the one before was cancelled.
func endRequest(rec requestRecord) (status string, err error) {
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 2 * time.Second)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		var doc map[string]any
		err = call(ctx, http.MethodPost, rec.Broker+"/api/v1/requests/"+rec.ID+"/done", rec.PollToken, nil, &doc)
		cancel()
		if err == nil {
			return str(doc["status"]), nil
		}
	}
	return "", err
}
