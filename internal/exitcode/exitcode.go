package exitcode

// Exit codes follow Architecture Decision D6 with strict multi-group precedence:
//
//	2 (ToolError) > 1 (Fail / blocking finding) > 3 (Incomplete) > 0 (Pass / advisory-only)
const (
	Pass       = 0
	Fail       = 1
	ToolError  = 2
	Incomplete = 3
)

func rank(code int) int {
	switch code {
	case ToolError:
		return 4
	case Fail:
		return 3
	case Incomplete:
		return 2
	case Pass:
		return 1
	default:
		// Any unexpected non-zero code is treated as ToolError (fail-closed).
		return 4
	}
}

// Merge combines multiple exit codes using D6 precedence (2 > 1 > 3 > 0).
func Merge(codes ...int) int {
	result := Pass
	for _, c := range codes {
		normalized := c
		if c != Pass && c != Fail && c != ToolError && c != Incomplete {
			normalized = ToolError
		}
		if rank(normalized) > rank(result) {
			result = normalized
		}
	}
	return result
}
