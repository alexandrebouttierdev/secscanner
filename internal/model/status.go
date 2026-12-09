package model

// AggregateScanStatus computes the scan-level status from engine results.
//
// A cancellation wins. Otherwise at least one completed engine with any
// other selected engine missing or failed yields completed_with_warnings.
// No usable result yields failed. Callers must not present that outcome
// as an exhaustive analysis.
func AggregateScanStatus(statuses []RunStatus, cancelled bool) RunStatus {
	if cancelled {
		return RunCancelled
	}
	completed := 0
	problems := 0
	for _, s := range statuses {
		switch s {
		case RunCompleted:
			completed++
		case RunFailed, RunUnavailable, RunSkipped, RunCancelled:
			problems++
		}
	}
	if completed == 0 {
		return RunFailed
	}
	if problems > 0 {
		return RunCompletedWithWarnings
	}
	return RunCompleted
}
