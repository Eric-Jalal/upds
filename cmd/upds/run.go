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
	f.register(fs)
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
	if *f.gate {
		return exitCode{exitUsage, "run: --gate asks and returns, so there is nothing to run. Ask with upds request --gate in the job that plans, and run with upds run --claim in the job that applies"}
	}
	command := args[split+1:]

	// The two stop signals are held for as long as this command lives, also while the grant is
	// being ended at the very end: a second Ctrl-C then must not take upds away before the
	// broker was told. (Deferred first, so it is released last.)
	hold := make(chan os.Signal, 8)
	signal.Notify(hold, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(hold)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rec, err := f.ask(ctx, pos, stdout)
	if rec.ID != "" {
		// From here on there is a request at the broker, and maybe a grant. Whatever happens
		// next, it is ended: also when the grant never came into effect, and when this process
		// is told to stop. The record is kept while the command runs and removed when the
		// grant was ended. One that is still there afterwards was left by a run that was killed,
		// or by this one if the broker could not be told: the next request under the same
		// record hands it to the broker, which ends that grant too.
		defer func() {
			status, derr := endRequest(rec)
			if derr != nil {
				// Said where the run's output goes, because nobody reads another place.
				fmt.Fprintf(stdout, "upds: WARNING: the grant of request %s could not be ended (%v). It lasts until its own end, or until the next upds request of this project\n", rec.ID, derr)
				return
			}
			fmt.Fprintf(stdout, "upds: request %s is %s\n", rec.ID, status)
			forgetRecord(f.record(), rec)
		}()
	}
	if err != nil {
		return err
	}
	// The approval may have taken half an hour. What is run now has to be what was approved.
	if err := f.planUnchanged(); err != nil {
		return exitCode{1, err.Error()}
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// From here the signals go to the command, and the grant is ended only when the command
	// itself is over, however long it takes to stop. A signal that came before this line is in
	// ctx, and the command is then not started at all.
	err = runChild(cmd, ctx, stop)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errToldToStop):
		return exitCode{exitDenied, "told to stop before the command was started"}
	case errors.As(err, &exit):
		if code := exit.ExitCode(); code > 0 {
			return exitCode{code, ""}
		}
		return exitCode{1, ""} // ended by a signal
	}
	return fmt.Errorf("run: %w", err)
}

// errToldToStop is what runChild answers when a stop signal came before the command was started.
var errToldToStop = errors.New("told to stop")

// runChild starts a prepared command and waits until it is over. Signals are handed to it the
// way terraform needs them: terraform stops cleanly on one interrupt, and on a second one it
// quits at once with its lock held. At a terminal Ctrl-C reaches the command already, because it
// is in the same process group, so it is not repeated. Without a terminal, as in CI, the command
// gets a process group of its own and each signal is passed on once. The command is never
// killed for being slow to stop: terraform may be waiting for the cloud to finish what it began.
//
// A caller that listened for signals until now gives its context and the function that ends its
// listening. This function takes the signals over first and looks at the context after that, so
// a signal is either seen there, and the command is not started, or handed to the command. None
// falls between the two.
func runChild(cmd *exec.Cmd, until context.Context, release func()) error {
	interactive := isTerminal(os.Stdin)
	if !interactive {
		ownProcessGroup(cmd)
	}
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	if until != nil && until.Err() != nil {
		return errToldToStop
	}
	if release != nil {
		release()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	over := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-signals:
				if interactive && s == os.Interrupt {
					continue
				}
				_ = cmd.Process.Signal(s)
			case <-over:
				return
			}
		}
	}()
	err := cmd.Wait()
	close(over)
	return err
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
