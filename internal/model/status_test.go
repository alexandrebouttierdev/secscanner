package model

import "testing"

func TestAggregateScanStatus(t *testing.T) {
	cases := []struct {
		name      string
		statuses  []RunStatus
		cancelled bool
		want      RunStatus
	}{
		{"all completed", []RunStatus{RunCompleted, RunCompleted}, false, RunCompleted},
		{"one missing", []RunStatus{RunCompleted, RunUnavailable}, false, RunCompletedWithWarnings},
		{"one failed keeps others", []RunStatus{RunCompleted, RunFailed}, false, RunCompletedWithWarnings},
		{"none usable", []RunStatus{RunUnavailable, RunFailed}, false, RunFailed},
		{"cancel wins", []RunStatus{RunCompleted, RunCancelled}, true, RunCancelled},
		{"empty selection", nil, false, RunFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AggregateScanStatus(tc.statuses, tc.cancelled)
			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestSeverityRank(t *testing.T) {
	if _, ok := SeverityUnknown.Rank(); ok {
		t.Fatal("unknown severity must not have a business rank")
	}
	hi, ok := SeverityHigh.Rank()
	if !ok {
		t.Fatal("high should rank")
	}
	med, _ := SeverityMedium.Rank()
	if hi <= med {
		t.Fatal("high should outrank medium")
	}
}

func TestReliable(t *testing.T) {
	if !RunCompleted.Reliable() {
		t.Fatal("completed is reliable")
	}
	for _, s := range []RunStatus{RunFailed, RunCancelled, RunSkipped, RunUnavailable, RunCompletedWithWarnings, RunPending} {
		if s.Reliable() {
			t.Fatalf("%s must not be a reliable engine result", s)
		}
	}
}
