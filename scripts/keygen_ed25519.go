package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type ed25519KeyMeta struct {
	Env       string `json:"env"`
	KeyID     string `json:"keyId"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"publicKey"`
}

func runKeygenCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	envName := fs.String("env", "", "Môi trường đích của cặp khóa ngoại tuyến (sit | prod)")
	outDir := fs.String("out-dir", "", "Thư mục lưu khóa ngoại tuyến (quyền 0700)")
	force := fs.Bool("force", false, "Cho phép xoay và ghi đè cặp khóa đã tồn tại")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	meta, keyPath, pubPath, err := generateOfflineEd25519(*envName, *outDir, *force)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "keygen: %v\n", err)
		return 2
	}
	_, _ = fmt.Fprintf(stdout, "env=%s keyId=%s publicKey=%s keyFile=%s pubFile=%s\n",
		meta.Env, meta.KeyID, meta.PublicKey, keyPath, pubPath)
	return 0
}

func generateOfflineEd25519(envName, outDir string, force bool) (ed25519KeyMeta, string, string, error) {
	if envName != "sit" && envName != "prod" {
		return ed25519KeyMeta{}, "", "", fmt.Errorf("--env chỉ chấp nhận 'sit' hoặc 'prod', nhận %q", envName)
	}
	if strings.TrimSpace(outDir) == "" || strings.ContainsRune(outDir, 0) {
		return ed25519KeyMeta{}, "", "", errors.New("--out-dir bắt buộc khác rỗng và không chứa ký tự NUL")
	}
	if err := ensureSafeDirWithMode(outDir, 0o700); err != nil {
		return ed25519KeyMeta{}, "", "", err
	}
	absDir, err := filepath.Abs(outDir)
	if err != nil {
		return ed25519KeyMeta{}, "", "", err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(absDir, 0o700); err != nil { // #nosec G302 -- thư mục bí mật bắt buộc quyền 0700 (chủ sở hữu rwx)
			return ed25519KeyMeta{}, "", "", err
		}
	}

	keyPath := filepath.Join(absDir, "ed25519_"+envName+".key")
	pubPath := filepath.Join(absDir, "ed25519_"+envName+".pub")
	metaPath := filepath.Join(absDir, "ed25519_"+envName+".meta.json")
	if err := preflightKeygenTargets([]string{keyPath, pubPath, metaPath}, force); err != nil {
		return ed25519KeyMeta{}, "", "", err
	}
	return createAndWriteKeypair(absDir, envName, keyPath, pubPath, metaPath)
}

func preflightKeygenTargets(paths []string, force bool) error {
	for _, p := range paths {
		if err := verifyTargetNotSymlink(p); err != nil {
			return err
		}
		if !force {
			if _, err := os.Lstat(p); err == nil {
				return fmt.Errorf("tệp khóa đã tồn tại (%s); truyền --force nếu muốn xoay khóa", p)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

func createAndWriteKeypair(absDir, envName, keyPath, pubPath, metaPath string) (ed25519KeyMeta, string, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return ed25519KeyMeta{}, "", "", fmt.Errorf("sinh cặp khóa Ed25519 thất bại: %w", err)
	}
	defer clear(priv)

	seed := append([]byte(nil), priv.Seed()...)
	defer clear(seed)

	if err := selfVerifyEd25519(pub, priv, seed); err != nil {
		return ed25519KeyMeta{}, "", "", err
	}
	pubEncoded := "ed25519:" + base64.StdEncoding.EncodeToString(pub)
	privEncoded := []byte("ed25519:" + base64.StdEncoding.EncodeToString(seed) + "\n")
	defer clear(privEncoded)

	pubHash := sha256.Sum256(pub)
	meta := ed25519KeyMeta{
		Env:       envName,
		KeyID:     envName + "-" + hex.EncodeToString(pubHash[:])[:16],
		Algorithm: "ed25519",
		PublicKey: pubEncoded,
	}
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return ed25519KeyMeta{}, "", "", err
	}
	metaJSON = append(metaJSON, '\n')

	if err := writeKeyFileAtomically(absDir, keyPath, privEncoded, 0o600); err != nil {
		return ed25519KeyMeta{}, "", "", err
	}
	if err := writeKeyFileAtomically(absDir, pubPath, []byte(pubEncoded+"\n"), 0o644); err != nil {
		return ed25519KeyMeta{}, "", "", err
	}
	if err := writeKeyFileAtomically(absDir, metaPath, metaJSON, 0o644); err != nil {
		return ed25519KeyMeta{}, "", "", err
	}
	return meta, keyPath, pubPath, nil
}

func selfVerifyEd25519(pub ed25519.PublicKey, priv ed25519.PrivateKey, seed []byte) error {
	rebuilt := ed25519.NewKeyFromSeed(seed)
	defer clear(rebuilt)
	rebuiltPub, ok := rebuilt.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(rebuiltPub, pub) {
		return errors.New("tự kiểm tái tạo seed Ed25519 không khớp public key")
	}
	probe := []byte("nilgate-ed25519-self-test")
	sig := ed25519.Sign(priv, probe)
	if !ed25519.Verify(pub, probe, sig) {
		return errors.New("tự kiểm chữ ký Ed25519 thất bại")
	}
	return nil
}

func writeKeyFileAtomically(dir, targetPath string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(dir, ".keygen-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := verifyTargetNotSymlink(targetPath); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
