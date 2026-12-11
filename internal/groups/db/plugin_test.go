package db

import (
	"context"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
)

func TestPluginScaffoldFailClosed(t *testing.T) {
	t.Run("khung plugin db trả tên 'db' và fail-closed sang INCOMPLETE ở mốc E0", func(t *testing.T) {
		p := New()
		if got := p.Name(); got != "db" {
			t.Fatalf("tên plugin sai: got=%q want=db", got)
		}
		res := p.Run(context.Background(), engine.RunRequest{WorkDir: t.TempDir()})
		if res.Group != "db" || !res.Incomplete || strings.TrimSpace(res.IncompleteReason) == "" {
			t.Fatalf("plugin E0 phải fail-closed Incomplete=true kèm lý do: %+v", res)
		}
	})

	t.Run("trả về INCOMPLETE rõ ràng khi context bị hủy", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res := New().Run(ctx, engine.RunRequest{WorkDir: t.TempDir()})
		if !res.Incomplete || !strings.Contains(res.IncompleteReason, "cancelled") {
			t.Fatalf("kỳ vọng Incomplete báo hủy context, nhận: %+v", res)
		}
	})

	t.Run("tích hợp vào Engine.Execute trả mã thoát 3 (INCOMPLETE) không bao giờ thành PASS", func(t *testing.T) {
		eng := engine.New()
		eng.Register(New())
		rep, err := eng.Execute(context.Background(), engine.Options{
			WorkDir:     t.TempDir(),
			Groups:      []string{"db"},
			DisableDiff: true,
		})
		if err != nil {
			t.Fatalf("Engine.Execute trả lỗi ngoài ý muốn: %v", err)
		}
		if rep.ExitCode != exitcode.Incomplete {
			t.Fatalf("kỳ vọng exitCode=%d (INCOMPLETE), nhận %d", exitcode.Incomplete, rep.ExitCode)
		}
	})
}
