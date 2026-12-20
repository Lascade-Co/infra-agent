// Package proc bounds input records independently of Docker and the Collector.
package proc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
)

const (
	MaxRecord = 64 << 10
	MaxTasks  = 128
)

var ErrOversize = errors.New("input record too large")

type Lines struct{ reader *bufio.Reader }

func NewLines(r io.Reader) *Lines { return &Lines{bufio.NewReaderSize(r, MaxRecord)} }

// Next borrows a single fixed buffer; skip an overlong record in chunks.
func (l *Lines) Next() ([]byte, error) {
	line, err := l.reader.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		for err == bufio.ErrBufferFull {
			_, err = l.reader.ReadSlice('\n')
		}
		return nil, ErrOversize
	}
	if err == io.EOF && len(line) > 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return bytes.TrimSuffix(line, []byte("\n")), err
}

// Pump never spools behind a slow consumer. Cancellation also requires closing
// the reader (the HTTP request context does that for the event stream).
func Pump(ctx context.Context, r io.Reader, out chan<- []byte) error {
	lines := NewLines(r)
	for {
		line, err := lines.Next()
		if errors.Is(err, ErrOversize) {
			line = nil
		} else if err != nil {
			return err
		}
		select {
		case out <- bytes.Clone(line):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
