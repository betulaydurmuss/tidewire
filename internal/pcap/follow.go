package pcap

import (
	"context"
	"errors"
	"io"
	"time"
)

// Follow wraps a file that another program is still writing, such as the
// output of tcpdump -w. At the end of the file it waits and reads again
// instead of reporting io.EOF, until ctx is done.
func Follow(ctx context.Context, r io.Reader, poll time.Duration) io.Reader {
	if poll <= 0 {
		poll = 250 * time.Millisecond
	}
	return &follower{ctx: ctx, r: r, poll: poll}
}

type follower struct {
	ctx  context.Context
	r    io.Reader
	poll time.Duration
}

func (f *follower) Read(p []byte) (int, error) {
	for {
		n, err := f.r.Read(p)
		if n > 0 {
			return n, nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		t := time.NewTimer(f.poll)
		select {
		case <-f.ctx.Done():
			t.Stop()
			return 0, io.EOF
		case <-t.C:
		}
	}
}
