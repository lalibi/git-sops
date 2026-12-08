package sopsx

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestTypesFor(t *testing.T) {
	cases := map[string]Types{
		"a/b.json":      {"json", "json"},
		"A.YAML":        {"yaml", "yaml"},
		"x.yml":         {"yaml", "yaml"},
		"prod.env":      {"dotenv", "dotenv"},
		"c.ini":         {"ini", "ini"},
		"secrets/a.txt": {"binary", "json"},
		"noext":         {"binary", "json"},
	}
	for path, want := range cases {
		if got := TypesFor(path); got != want {
			t.Errorf("TypesFor(%q) = %+v, want %+v", path, got, want)
		}
	}
}

// TestMain lets the test binary stand in for a SOPS that never finishes.
func TestMain(m *testing.M) {
	if os.Getenv("GIT_SOPS_FAKE_SOPS") == "hang" {
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRunStopsAHungSops(t *testing.T) {
	t.Setenv("GIT_SOPS_FAKE_SOPS", "hang")
	t.Setenv(TimeoutEnv, "300ms")
	started := time.Now()
	_, err := (&Client{Exe: os.Args[0]}).run(nil, "decrypt")
	if err == nil || !strings.Contains(err.Error(), "did not finish within 300ms") || !strings.Contains(err.Error(), TimeoutEnv) {
		t.Fatalf("err = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 20*time.Second {
		t.Fatalf("the hung process was not stopped in time (%s)", elapsed)
	}
}

func TestTimeoutSetting(t *testing.T) {
	for value, want := range map[string]time.Duration{"": DefaultTimeout, "0": 0, "90s": 90 * time.Second, "nonsense": DefaultTimeout, "-1m": DefaultTimeout} {
		t.Setenv(TimeoutEnv, value)
		if got := timeout(); got != want {
			t.Errorf("%s=%q: timeout %s, want %s", TimeoutEnv, value, got, want)
		}
	}
}
