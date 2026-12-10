package exitcode

import "testing"

func TestMergePrecedence(t *testing.T) {
	cases := []struct {
		name  string
		codes []int
		want  int
	}{
		{"empty defaults to pass", nil, Pass},
		{"pass only", []int{Pass, Pass}, Pass},
		{"incomplete overrides pass", []int{Pass, Incomplete}, Incomplete},
		{"fail overrides incomplete and pass", []int{Pass, Incomplete, Fail}, Fail},
		{"tool error overrides everything", []int{Pass, Incomplete, Fail, ToolError}, ToolError},
		{"order independent", []int{ToolError, Pass, Fail, Incomplete}, ToolError},
		{"unknown code fails closed to tool error", []int{Pass, 99}, ToolError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Merge(tc.codes...)
			if got != tc.want {
				t.Fatalf("Merge(%v) = %d, want %d", tc.codes, got, tc.want)
			}
		})
	}
}
