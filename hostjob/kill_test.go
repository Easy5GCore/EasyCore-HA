package hostjob_test

import "runtime"

// killNow ends the calling goroutine without returning, as a crash ends the process:
// no state transition is written after this point. Deferred unlocks run, which models the
// kernel releasing a dead process's file locks.
func killNow() { runtime.Goexit() }
