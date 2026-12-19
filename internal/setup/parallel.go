package setup

import (
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/lalibi/git-sops/internal/agekey"
)

// JobsEnv sets how many files seal and unseal work on at once; "1" works through them in turn.
const JobsEnv = "GIT_SOPS_JOBS"

// decryptJobs is how many files seal and unseal work on at once. Starting a SOPS process costs
// far more than its decryption, and starts scale with the cores, up to about eight. An identity
// that may ask a person or a device for each decryption goes one file at a time, so prompts
// never overlap.
func decryptJobs() int {
	if n, err := strconv.Atoi(os.Getenv(JobsEnv)); err == nil && n > 0 {
		return n
	}
	if agekey.AsksPerDecryption() {
		return 1
	}
	return max(1, min(runtime.NumCPU(), 8))
}

// eachFile calls fn for every file on up to jobs goroutines, each file with a report of its own,
// and adds the reports to r in file order, so the result reads as if the files went in turn.
// staged is called by one goroutine at a time. After a failure no further file starts, and the
// error of the first failing file in order is returned.
func eachFile(files []string, jobs int, staged func(string) ([]byte, error), r *sealReport,
	fn func(staged func(string) ([]byte, error), path string, r *sealReport) error) error {
	var mu sync.Mutex
	serialized := func(spec string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		return staged(spec)
	}

	reports := make([]sealReport, len(files))
	errs := make([]error, len(files))
	// Files are taken in order and a taken file always runs, so every file before a failing one
	// has run and the first error in file order is the real first failure.
	var next atomic.Int64
	var failed atomic.Bool
	var wg sync.WaitGroup
	for range min(jobs, len(files)) {
		wg.Go(func() {
			for !failed.Load() {
				i := int(next.Add(1) - 1)
				if i >= len(files) {
					return
				}
				if errs[i] = fn(serialized, files[i], &reports[i]); errs[i] != nil {
					failed.Store(true)
				}
			}
		})
	}
	wg.Wait()

	for i := range files {
		if errs[i] != nil {
			return errs[i]
		}
		r.merge(&reports[i])
	}
	return nil
}
