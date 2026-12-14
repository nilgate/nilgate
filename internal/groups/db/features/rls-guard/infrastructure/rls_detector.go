package infrastructure

import (
	"context"
	"errors"
	"os"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/pgparse"
)

const (
	// ReasonPolicyOff đánh dấu hồ sơ RLS bị tắt tường minh bởi chính sách.
	ReasonPolicyOff = "policy_off"
	// ReasonPolicyOn đánh dấu hồ sơ RLS được bật tường minh bởi chính sách.
	ReasonPolicyOn = "policy_on"
	// ReasonSupabaseConfig đánh dấu hồ sơ RLS kích hoạt tự động do tồn tại supabase/config.toml.
	ReasonSupabaseConfig = "supabase_config"
	// ReasonHistorySQL đánh dấu hồ sơ RLS kích hoạt tự động do AST lịch sử SQL chứa RLS/Policy.
	ReasonHistorySQL = "history_sql"
	// ReasonInactive đánh dấu hồ sơ RLS không kích hoạt ở chế độ auto.
	ReasonInactive = "inactive"

	supabaseDirName       = "supabase"
	supabaseConfigRelPath = "supabase/config.toml"
)

// maxRLSFileBytes là trần kích thước an toàn (16 MiB) khi đọc tệp SQL lịch sử để nhận diện RLS.
var maxRLSFileBytes int64 = 16 << 20

var (
	errInvalidRLSMode    = errors.New("chế độ rls.mode không hợp lệ; chỉ hỗ trợ auto, on hoặc off")
	errEmptyWorkDir      = errors.New("thư mục làm việc không được để trống khi nhận diện hồ sơ RLS")
	errInvalidRepoPath   = errors.New("đường dẫn tệp SQL không hợp lệ hoặc vượt khỏi gốc kho")
	errUnsafeSQLFile     = errors.New("từ chối đọc symlink hoặc tệp SQL không phải tệp thường")
	errSQLFileTooLarge   = errors.New("kích thước tệp SQL lịch sử vượt giới hạn an toàn 16 MiB")
	errGitTreeReadFailed = errors.New("không thể đọc cây Git của nhánh chuẩn để nhận diện hồ sơ RLS")
)

// DetectRequest mô tả đầu vào kiểm tra kích hoạt có điều kiện hồ sơ RLS (SPEC-012 S-012.1 / BR-027).
type DetectRequest struct {
	Mode             string
	WorkDir          string
	BaseRef          string
	BaselineSQLPaths []string
	HistorySQLPaths  []string
}

// DetectResult biểu diễn kết quả quyết định kích hoạt hồ sơ RLS và lý do cấu trúc.
type DetectResult struct {
	Enabled bool
	Reason  string
}

// DetectRLSActivation đánh giá chế độ auto|on|off để quyết định có kích hoạt nhóm kiểm tra RLS hay không.
func DetectRLSActivation(ctx context.Context, req DetectRequest) (DetectResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "off":
		return DetectResult{Enabled: false, Reason: ReasonPolicyOff}, nil
	case "on":
		return DetectResult{Enabled: true, Reason: ReasonPolicyOn}, nil
	case "", "auto":
		if err := ctx.Err(); err != nil {
			return DetectResult{}, err
		}
		return detectAutoRLS(ctx, req)
	default:
		return DetectResult{}, errInvalidRLSMode
	}
}

func detectAutoRLS(ctx context.Context, req DetectRequest) (DetectResult, error) {
	workDir := strings.TrimSpace(req.WorkDir)
	if workDir == "" {
		return DetectResult{}, errEmptyWorkDir
	}
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return DetectResult{}, err
	}
	defer func() { _ = root.Close() }()

	hasWorkDirCfg, err := hasSupabaseConfigInWorkDir(root)
	if err != nil {
		return DetectResult{}, err
	}
	if hasWorkDirCfg {
		return DetectResult{Enabled: true, Reason: ReasonSupabaseConfig}, nil
	}

	if baseRef := strings.TrimSpace(req.BaseRef); baseRef != "" {
		return detectAutoFromGitBase(ctx, workDir, baseRef, req.BaselineSQLPaths)
	}
	foundSQL, err := scanWorkDirSQLHistory(ctx, root, req.HistorySQLPaths)
	if err != nil {
		return DetectResult{}, err
	}
	if foundSQL {
		return DetectResult{Enabled: true, Reason: ReasonHistorySQL}, nil
	}
	return DetectResult{Enabled: false, Reason: ReasonInactive}, nil
}

func detectAutoFromGitBase(ctx context.Context, workDir, baseRef string, baselinePaths []string) (DetectResult, error) {
	baseSHA, err := config.ResolveCommitSHA(workDir, baseRef)
	if err != nil {
		return DetectResult{}, err
	}
	hasGitCfg, err := hasSupabaseConfigInGit(ctx, workDir, baseSHA)
	if err != nil {
		return DetectResult{}, err
	}
	if hasGitCfg {
		return DetectResult{Enabled: true, Reason: ReasonSupabaseConfig}, nil
	}
	foundSQL, err := scanGitSQLHistory(ctx, workDir, baseSHA, baselinePaths)
	if err != nil {
		return DetectResult{}, err
	}
	if foundSQL {
		return DetectResult{Enabled: true, Reason: ReasonHistorySQL}, nil
	}
	return DetectResult{Enabled: false, Reason: ReasonInactive}, nil
}

// SQLContainsRLSActivationAST kiểm tra AST PostgreSQL có chứa ENABLE/FORCE ROW LEVEL SECURITY hoặc CREATE POLICY hay không.
func SQLContainsRLSActivationAST(sqlText string) (bool, error) {
	return sqlContainsRLSActivation("", sqlText)
}

func sqlContainsRLSActivation(relPath, sqlText string) (bool, error) {
	parsed, err := pgparse.ParseSQL(sqlText)
	if err != nil {
		return false, pgparse.SanitizeParseError(relPath, err)
	}
	for _, st := range parsed.Statements {
		if isRLSActivationNode(st.Stmt) {
			return true, nil
		}
	}
	return false, nil
}

func isRLSActivationNode(node *pg_query.Node) bool {
	if node == nil {
		return false
	}
	switch n := node.Node.(type) {
	case *pg_query.Node_CreatePolicyStmt:
		return n.CreatePolicyStmt != nil
	case *pg_query.Node_AlterTableStmt:
		for _, cmdNode := range n.AlterTableStmt.GetCmds() {
			cmd := cmdNode.GetAlterTableCmd()
			if cmd == nil {
				continue
			}
			sub := cmd.GetSubtype()
			if sub == pg_query.AlterTableType_AT_EnableRowSecurity || sub == pg_query.AlterTableType_AT_ForceRowSecurity {
				return true
			}
		}
	}
	return false
}
