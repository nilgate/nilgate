//go:build !unix

package db

import "os"

func extractProcessMaxRSSMiB(_ *os.ProcessState) (float64, bool) {
	return 0, false
}
