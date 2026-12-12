//go:build unix

package db

import (
	"os"
	"runtime"
	"syscall"
)

// extractProcessMaxRSSMiB quy đổi đỉnh RSS của tiến trình con từ syscall.Rusage sang MiB theo HĐH.
func extractProcessMaxRSSMiB(ps *os.ProcessState) (float64, bool) {
	if ps == nil {
		return 0, false
	}
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok || ru == nil || ru.Maxrss <= 0 {
		return 0, false
	}
	if runtime.GOOS == "darwin" {
		return float64(ru.Maxrss) / (1024 * 1024), true
	}
	return float64(ru.Maxrss) / 1024, true
}
