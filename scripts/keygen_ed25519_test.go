package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type keygenMetaDoc struct {
	Env       string `json:"env"`
	KeyID     string `json:"keyId"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"publicKey"`
}

func TestKeygenEd25519DistinctSITAndProdKeys(t *testing.T) {
	t.Run("sinh cặp khóa SIT và Prod tách biệt 100%, đúng định dạng ed25519:<b64>, tự ký/xác minh và 0 rò khóa riêng ra stdout", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "secrets", "dlatch")
		sitKey, sitPub, sitMeta := runAndVerifyKeygenEnv(t, outDir, "sit")
		prodKey, prodPub, prodMeta := runAndVerifyKeygenEnv(t, outDir, "prod")

		if bytes.Equal(sitKey, prodKey) || bytes.Equal(sitPub, prodPub) {
			t.Fatalf("khóa SIT và Prod phải hoàn toàn tách biệt")
		}
		if sitMeta.KeyID == prodMeta.KeyID || !strings.HasPrefix(sitMeta.KeyID, "sit-") || !strings.HasPrefix(prodMeta.KeyID, "prod-") {
			t.Fatalf("keyId SIT/Prod sai định dạng: sit=%q prod=%q", sitMeta.KeyID, prodMeta.KeyID)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(outDir)
			if err != nil || info.Mode().Perm() != 0o700 {
				t.Fatalf("thư mục khóa phải có quyền 0700: err=%v mode=%o", err, info.Mode().Perm())
			}
		}
	})
}

func runAndVerifyKeygenEnv(t *testing.T, outDir, envName string) (ed25519.PrivateKey, ed25519.PublicKey, keygenMetaDoc) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := runKeygenCLI([]string{"--env", envName, "--out-dir", outDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("runKeygenCLI(--env %s) thất bại: code=%d stderr=%s", envName, code, stderr.String())
	}
	keyPath := filepath.Join(outDir, "ed25519_"+envName+".key")
	pubPath := filepath.Join(outDir, "ed25519_"+envName+".pub")
	metaPath := filepath.Join(outDir, "ed25519_"+envName+".meta.json")

	rawKey := strings.TrimSpace(readTestTextFile(t, keyPath))
	rawPub := strings.TrimSpace(readTestTextFile(t, pubPath))
	priv, pubBytes, seedB64 := decodeAndVerifyKeypair(t, rawKey, rawPub)
	if strings.Contains(stdout.String(), seedB64) || strings.Contains(stderr.String(), seedB64) {
		t.Fatalf("PHÁT HIỆN RÒ RỈ KHÓA RIÊNG RA STDOUT/STDERR")
	}

	var meta keygenMetaDoc
	if err := json.Unmarshal([]byte(readTestTextFile(t, metaPath)), &meta); err != nil {
		t.Fatalf("meta JSON không hợp lệ: %v", err)
	}
	pubHash := sha256.Sum256(pubBytes)
	wantKeyID := envName + "-" + hex.EncodeToString(pubHash[:])[:16]
	if meta.Env != envName || meta.Algorithm != "ed25519" || meta.PublicKey != rawPub || meta.KeyID != wantKeyID {
		t.Fatalf("metadata khóa sai: got=%+v wantKeyID=%s", meta, wantKeyID)
	}
	if !strings.Contains(stdout.String(), meta.KeyID) || !strings.Contains(stdout.String(), rawPub) {
		t.Fatalf("stdout phải in keyId và publicKey: %s", stdout.String())
	}
	assertKeygenFilePerms(t, keyPath, pubPath, metaPath)
	return priv, pubBytes, meta
}

func decodeAndVerifyKeypair(t *testing.T, rawKey, rawPub string) (ed25519.PrivateKey, ed25519.PublicKey, string) {
	t.Helper()
	seedB64, ok := strings.CutPrefix(rawKey, "ed25519:")
	if !ok {
		t.Fatalf("khóa riêng thiếu tiền tố ed25519:: %q", rawKey)
	}
	pubB64, ok := strings.CutPrefix(rawPub, "ed25519:")
	if !ok {
		t.Fatalf("khóa công khai thiếu tiền tố ed25519:: %q", rawPub)
	}
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("seed Ed25519 không hợp lệ: len=%d err=%v", len(seed), err)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		t.Fatalf("public key Ed25519 không hợp lệ: len=%d err=%v", len(pubBytes), err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), pubBytes) {
		t.Fatalf("public key trong .pub không khớp khóa suy ra từ .key")
	}
	msg := []byte("nilgate-catalog-snapshot-test")
	if !ed25519.Verify(pubBytes, msg, ed25519.Sign(priv, msg)) {
		t.Fatalf("xác minh chữ ký Ed25519 thất bại")
	}
	return priv, pubBytes, seedB64
}

func assertKeygenFilePerms(t *testing.T, keyPath, pubPath, metaPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	check := func(p string, want os.FileMode) {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("quyền tệp %s sai: err=%v got=%o want=%o", p, err, info.Mode().Perm(), want)
		}
	}
	check(keyPath, 0o600)
	check(pubPath, 0o644)
	check(metaPath, 0o644)
}

func TestKeygenEd25519OverwriteGuard(t *testing.T) {
	t.Run("từ chối ghi đè khi không truyền --force, cho phép xoay khóa khi có --force", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "keys")
		var out, errBuf bytes.Buffer
		if code := runKeygenCLI([]string{"--env", "prod", "--out-dir", outDir}, &out, &errBuf); code != 0 {
			t.Fatalf("sinh khóa lần 1 thất bại: %s", errBuf.String())
		}
		keyPath := filepath.Join(outDir, "ed25519_prod.key")
		firstKey := readTestTextFile(t, keyPath)

		out.Reset()
		errBuf.Reset()
		if code := runKeygenCLI([]string{"--env", "prod", "--out-dir", outDir}, &out, &errBuf); code != 2 {
			t.Fatalf("không truyền --force phải từ chối ghi đè với mã 2, nhận %d", code)
		}
		if readTestTextFile(t, keyPath) != firstKey {
			t.Fatalf("khóa cũ bị sửa dù chưa truyền --force")
		}

		out.Reset()
		errBuf.Reset()
		if code := runKeygenCLI([]string{"--env", "prod", "--out-dir", outDir, "--force"}, &out, &errBuf); code != 0 {
			t.Fatalf("xoay khóa với --force thất bại: code=%d err=%s", code, errBuf.String())
		}
		if readTestTextFile(t, keyPath) == firstKey {
			t.Fatalf("xoay khóa với --force phải sinh khóa mới khác khóa cũ")
		}
	})
}

func TestKeygenEd25519SymlinkAndInputGuards(t *testing.T) {
	t.Run("từ chối --env lạ, đường dẫn chứa NUL, symlink thư mục cha và symlink tệp đích kể cả khi --force", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := runKeygenCLI([]string{"--env", "staging", "--out-dir", t.TempDir()}, &out, &errBuf); code != 2 {
			t.Fatalf("--env lạ phải trả mã 2, nhận %d", code)
		}
		if code := runKeygenCLI([]string{"--env", "sit", "--out-dir", "/tmp/bad\x00dir"}, &out, &errBuf); code != 2 {
			t.Fatalf("đường dẫn chứa NUL phải trả mã 2, nhận %d", code)
		}

		root := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside")
		_ = os.MkdirAll(outside, 0o700)
		symParent := filepath.Join(root, "sym_parent")
		if err := os.Symlink(outside, symParent); err != nil {
			t.Fatalf("tạo symlink cha: %v", err)
		}
		if code := runKeygenCLI([]string{"--env", "sit", "--out-dir", filepath.Join(symParent, "sub")}, &out, &errBuf); code != 2 {
			t.Fatalf("symlink thư mục cha phải bị chặn mã 2, nhận %d", code)
		}

		leafDir := filepath.Join(t.TempDir(), "leaf")
		_ = os.MkdirAll(leafDir, 0o700)
		victim := filepath.Join(t.TempDir(), "victim.key")
		_ = os.WriteFile(victim, []byte("KEEP"), 0o600)
		_ = os.Symlink(victim, filepath.Join(leafDir, "ed25519_sit.key"))
		if code := runKeygenCLI([]string{"--env", "sit", "--out-dir", leafDir, "--force"}, &out, &errBuf); code != 2 {
			t.Fatalf("symlink tệp đích kể cả khi --force phải bị chặn mã 2, nhận %d", code)
		}
		if readTestTextFile(t, victim) != "KEEP" {
			t.Fatalf("tệp gốc qua symlink bị ghi đè")
		}
	})
}

func readTestTextFile(t *testing.T, p string) string {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("đọc %s thất bại: %v", p, err)
	}
	return string(raw)
}
