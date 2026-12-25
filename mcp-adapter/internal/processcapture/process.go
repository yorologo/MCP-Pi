package processcapture

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// Run owns the capture pipes so that the command context also
// bounds draining them. CommandContext alone kills only the direct process;
// descendants can keep inherited descriptors open even after it exits. The
// caller must construct cmd with exec.CommandContext using the same context.
func Run(ctx context.Context, cmd *exec.Cmd, input []byte, stdout, stderr io.Writer) error {
	type pipe struct {
		local, child *os.File
	}
	var pipes []pipe
	defer func() {
		for _, p := range pipes {
			_ = p.local.Close()
			_ = p.child.Close()
		}
	}()
	open := func(forInput bool) (pipe, error) {
		r, w, err := os.Pipe()
		if err != nil {
			return pipe{}, err
		}
		p := pipe{local: r, child: w}
		if forInput {
			p = pipe{local: w, child: r}
		}
		pipes = append(pipes, p)
		return p, nil
	}
	out, err := open(false)
	if err != nil {
		return err
	}
	errOut, err := open(false)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = out.child, errOut.child
	var in pipe
	if len(input) > 0 {
		in, err = open(true)
		if err != nil {
			return err
		}
		cmd.Stdin = in.child
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	for _, p := range pipes {
		_ = p.child.Close()
	}
	stop := context.AfterFunc(ctx, func() {
		for _, p := range pipes {
			_ = p.local.Close()
		}
	})
	defer stop()

	copyOutput := func(p pipe, dst io.Writer) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := io.Copy(dst, p.local)
			_ = p.local.Close()
			done <- err
		}()
		return done
	}
	outDone, errDone := copyOutput(out, stdout), copyOutput(errOut, stderr)
	var inputDone chan error
	if in.local != nil {
		inputDone = make(chan error, 1)
		go func() {
			_, err := in.local.Write(input)
			_ = in.local.Close()
			inputDone <- err
		}()
	}
	// Direct file descriptors mean Wait has no implicit copying goroutines.
	// Still join all local copies before the caller can examine its buffers.
	waitErr := cmd.Wait()
	outErr, stderrErr := <-outDone, <-errDone
	var inputErr error
	if inputDone != nil {
		inputErr = <-inputDone
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// Do not let a nonzero exit hide incomplete output (or authorize recovery).
	if err := errors.Join(outErr, stderrErr); err != nil {
		return err
	}
	if waitErr != nil {
		return waitErr
	}
	// Preserve os/exec's handling of a command which closes stdin early.
	const windowsBrokenPipe, windowsNoData = syscall.Errno(109), syscall.Errno(232)
	if errors.Is(inputErr, syscall.EPIPE) ||
		(runtime.GOOS == "windows" && (errors.Is(inputErr, windowsBrokenPipe) || errors.Is(inputErr, windowsNoData))) {
		return nil
	}
	return inputErr
}
