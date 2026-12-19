package setup

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEachFileReportsInFileOrder(t *testing.T) {
	var files []string
	for i := range 40 {
		files = append(files, fmt.Sprintf("f%02d", i))
	}
	var running, most atomic.Int32
	var reads atomic.Int32
	staged := func(string) ([]byte, error) {
		if reads.Add(1) > 1 {
			t.Error("staged must be called by one goroutine at a time")
		}
		time.Sleep(time.Millisecond)
		reads.Add(-1)
		return nil, nil
	}
	var gate sync.WaitGroup // the first two files wait for each other: they must run side by side
	gate.Add(2)
	fn := func(staged func(string) ([]byte, error), path string, r *sealReport) error {
		now := running.Add(1)
		for m := most.Load(); now > m && !most.CompareAndSwap(m, now); m = most.Load() {
		}
		defer running.Add(-1)
		if path == "f00" || path == "f01" {
			gate.Done()
			gate.Wait()
		}
		staged(":" + path)
		n, _ := strconv.Atoi(path[1:])
		time.Sleep(time.Duration(n%4) * time.Millisecond) // finish out of order
		r.changed = append(r.changed, path)
		return nil
	}

	var r sealReport
	if err := eachFile(files, 8, staged, &r, fn); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.changed, files) {
		t.Fatalf("reports must follow the file order:\n%v", r.changed)
	}
	if most.Load() < 2 || most.Load() > 8 {
		t.Fatalf("expected between 2 and 8 files at once, saw %d", most.Load())
	}
}

func TestEachFileOneJobStopsAtTheFirstFailure(t *testing.T) {
	files := []string{"a", "b", "c", "d"}
	var seen []string
	fail := errors.New("b failed")
	fn := func(_ func(string) ([]byte, error), path string, r *sealReport) error {
		seen = append(seen, path)
		if path == "b" {
			return fail
		}
		r.changed = append(r.changed, path)
		return nil
	}
	var r sealReport
	if err := eachFile(files, 1, nil, &r, fn); !errors.Is(err, fail) {
		t.Fatalf("err = %v, want %v", err, fail)
	}
	if !slices.Equal(seen, []string{"a", "b"}) {
		t.Fatalf("one job must stop where a sequential loop stops, worked on %v", seen)
	}
}

func TestEachFileReturnsTheFirstFailureInFileOrder(t *testing.T) {
	files := []string{"a", "b", "c", "d", "e", "f"}
	fn := func(_ func(string) ([]byte, error), path string, r *sealReport) error {
		switch path {
		case "b":
			time.Sleep(20 * time.Millisecond) // fails last in time, first in order
			return errors.New("b failed")
		case "c":
			return errors.New("c failed")
		}
		return nil
	}
	var r sealReport
	if err := eachFile(files, 4, nil, &r, fn); err == nil || err.Error() != "b failed" {
		t.Fatalf("err = %v, want the failure of b", err)
	}
}
