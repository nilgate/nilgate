// Package db là điểm lắp ráp mỏng (Composition Adapter) cho phân hệ dlatch (nilgate db).
// Kiến trúc bên trong tuân thủ nghiêm Clean Architecture 4 tầng theo feature:
//
//	internal/groups/db/
//	├── plugin.go               # Triển khai engine.GroupPlugin mỏng
//	├── shared/                 # Kiểu giá trị & cổng thuần dùng chung (>= 2 feature)
//	└── features/<tên>/         # Mỗi tính năng chia đúng 4 tầng:
//	    ├── domain/             # Nghiệp vụ thuần (0 IO, 0 exec, 0 driver)
//	    ├── application/        # Use case & định nghĩa Port
//	    ├── infrastructure/     # Hiện thực hóa Port (FS, Git, pgparse, pgx, OCI)
//	    └── presentation/       # Lắp ráp phụ thuộc & ánh xạ DTO Finding
package db

import (
	"context"

	"github.com/nilgate/nilgate/internal/engine"
)

// Plugin kết nối phân hệ kiểm chứng CSDL (dlatch) vào Core Gate Engine.
type Plugin struct{}

var _ engine.GroupPlugin = (*Plugin)(nil)

// New khởi tạo khung plugin db mặc định.
func New() *Plugin {
	return &Plugin{}
}

// Name trả về mã định danh nhóm kiểm chứng theo hợp đồng m1-kernel-db-v0.
func (p *Plugin) Name() string {
	return "db"
}

// Run thực thi chuỗi kiểm chứng của nhóm db; ở mốc khung E0 luôn fail-closed sang INCOMPLETE.
func (p *Plugin) Run(ctx context.Context, _ engine.RunRequest) engine.GroupResult {
	if err := ctx.Err(); err != nil {
		return engine.GroupResult{
			Group:            p.Name(),
			Incomplete:       true,
			IncompleteReason: "db verification cancelled before completion: " + err.Error(),
		}
	}
	return engine.GroupResult{
		Group:            p.Name(),
		Incomplete:       true,
		IncompleteReason: "db plugin checks are not wired yet (E0 scaffold)",
	}
}
