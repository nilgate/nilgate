package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestImageReproducibleBuildAndNoShell(t *testing.T) {
	if os.Getenv("DLATCH_RUN_IMAGE_BUILD_TEST") != "1" {
		t.Skip("bỏ qua test buildx tái lập image; đặt DLATCH_RUN_IMAGE_BUILD_TEST=1 để chạy")
	}
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("không phân giải được gốc kho: %v", err)
	}
	tmpDir := t.TempDir()
	ctxDir := stageCleanBuildContext(t, repoRoot)
	oci1 := filepath.Join(tmpDir, "oci1.tar")
	oci2 := filepath.Join(tmpDir, "oci2.tar")

	t.Run("build 2 lần liên tiếp xóa builder cục bộ cho ra đúng 1 @sha256 bất biến, uid 10001, 0 shell và chạy được version", func(t *testing.T) {
		buildOnceFreshBuilder(t, ctxDir, "dlatch-repro-b1", oci1)
		buildOnceFreshBuilder(t, ctxDir, "dlatch-repro-b2", oci2)

		digest1, cfg1, shells1 := inspectOCIArchive(t, oci1)
		digest2, _, _ := inspectOCIArchive(t, oci2)
		t.Logf("OCI manifest digest lần 1=%s | lần 2=%s", digest1, digest2)
		if digest1 == "" || digest1 != digest2 {
			t.Fatalf("build không tái lập được cùng @sha256: lần 1=%q, lần 2=%q", digest1, digest2)
		}
		if cfg1.Config.User != "10001:10001" {
			t.Fatalf("User phải là 10001:10001, nhận %q", cfg1.Config.User)
		}
		if !slices.Contains(cfg1.Config.Env, "TZ=Asia/Ho_Chi_Minh") {
			t.Fatalf("Env phải chứa TZ=Asia/Ho_Chi_Minh, nhận %v", cfg1.Config.Env)
		}
		if len(cfg1.Config.ExposedPorts) != 0 {
			t.Fatalf("image không được mở ExposedPorts, nhận %v", cfg1.Config.ExposedPorts)
		}
		if len(shells1) != 0 {
			t.Fatalf("image phải có 0 shell thừa, phát hiện: %v", shells1)
		}
		verifyIsolatedContainerRun(t, ctxDir)
	})
}

func stageCleanBuildContext(t *testing.T, repoRoot string) string {
	t.Helper()
	dst := t.TempDir()
	for _, rel := range []string{"Dockerfile", ".dockerignore", "go.mod", "go.sum", "cmd", "internal"} {
		srcPath := filepath.Join(repoRoot, rel)
		err := filepath.WalkDir(srcPath, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || strings.HasPrefix(d.Name(), "._") {
				return walkErr
			}
			relPath, err := filepath.Rel(repoRoot, p)
			if err != nil {
				return err
			}
			target := filepath.Join(dst, relPath)
			if d.IsDir() {
				return os.MkdirAll(target, 0o750)
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, 0o600)
		})
		if err != nil {
			t.Fatalf("sao chép context sạch %s thất bại: %v", rel, err)
		}
	}
	return dst
}

func buildOnceFreshBuilder(t *testing.T, repoRoot, builderName, destTar string) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = runDockerTimeout(repoRoot, 30*time.Second, "buildx", "rm", "-f", builderName)
	})
	_, _ = runDockerTimeout(repoRoot, 30*time.Second, "buildx", "rm", "-f", builderName)
	if out, err := runDockerTimeout(repoRoot, 2*time.Minute, "buildx", "create", "--name", builderName, "--driver", "docker-container", "--bootstrap"); err != nil {
		t.Fatalf("tạo builder tạm %s thất bại: %v\n%s", builderName, err, out)
	}
	outSpec := fmt.Sprintf("type=oci,dest=%s,rewrite-timestamp=true", destTar)
	if out, err := runDockerTimeout(repoRoot, 5*time.Minute,
		"buildx", "build", "--builder", builderName,
		"--platform", "linux/amd64", "--no-cache",
		"--provenance=false", "--sbom=false",
		"--build-arg", "SOURCE_DATE_EPOCH=1700000000",
		"--build-arg", "VERSION=0.0.0-repro",
		"--build-arg", "COMMIT=0000000",
		"--output", outSpec, ".",
	); err != nil {
		t.Fatalf("docker buildx build (%s) thất bại: %v\n%s", builderName, err, out)
	}
	if out, err := runDockerTimeout(repoRoot, 30*time.Second, "buildx", "rm", "-f", builderName); err != nil {
		t.Fatalf("xóa builder %s thất bại: %v\n%s", builderName, err, out)
	}
}

func verifyIsolatedContainerRun(t *testing.T, repoRoot string) {
	t.Helper()
	tag := "nilgate-repro-smoke:test"
	t.Cleanup(func() {
		_, _ = runDockerTimeout(repoRoot, 30*time.Second, "rmi", "-f", tag)
	})
	if out, err := runDockerTimeout(repoRoot, 3*time.Minute,
		"buildx", "build", "--load",
		"--provenance=false", "--sbom=false",
		"--build-arg", "SOURCE_DATE_EPOCH=1700000000",
		"--build-arg", "VERSION=0.0.0-repro",
		"--build-arg", "COMMIT=0000000",
		"-t", tag, ".",
	); err != nil {
		t.Fatalf("build --load image smoke thất bại: %v\n%s", err, out)
	}
	out, err := runDockerTimeout(repoRoot, 30*time.Second,
		"run", "--rm", "--network=none", "--read-only",
		"--cap-drop=ALL", "--security-opt=no-new-privileges:true",
		tag, "version",
	)
	if err != nil || !strings.Contains(out, "0.0.0-repro") {
		t.Fatalf("chạy container cô lập 'version' thất bại: err=%v out=%q", err, out)
	}
}

func inspectOCIArchive(t *testing.T, tarPath string) (string, ociImageConfig, []string) {
	t.Helper()
	blobs := readTarEntries(t, tarPath)
	var idx ociIndex
	if err := json.Unmarshal(blobs["index.json"], &idx); err != nil || len(idx.Manifests) == 0 {
		t.Fatalf("không đọc được index.json trong %s: %v", tarPath, err)
	}
	manifestDigest := idx.Manifests[0].Digest
	var man ociManifest
	if err := json.Unmarshal(blobs[blobKey(manifestDigest)], &man); err != nil {
		t.Fatalf("không đọc được manifest %s: %v", manifestDigest, err)
	}
	var cfg ociImageConfig
	if err := json.Unmarshal(blobs[blobKey(man.Config.Digest)], &cfg); err != nil {
		t.Fatalf("không đọc được image config %s: %v", man.Config.Digest, err)
	}
	var shells []string
	for _, layer := range man.Layers {
		shells = append(shells, findShellsInLayer(t, blobs[blobKey(layer.Digest)])...)
	}
	return manifestDigest, cfg, shells
}

func blobKey(digest string) string {
	return "blobs/sha256/" + strings.TrimPrefix(digest, "sha256:")
}

func readTarEntries(t *testing.T, tarPath string) map[string][]byte {
	t.Helper()
	f, err := os.Open(tarPath)
	if err != nil {
		t.Fatalf("mở %s: %v", tarPath, err)
	}
	defer func() { _ = f.Close() }()
	tr := tar.NewReader(f)
	out := make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("đọc tar %s: %v", tarPath, err)
		}
		if hdr.Typeflag == tar.TypeReg {
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatalf("đọc entry %s: %v", hdr.Name, err)
			}
			out[strings.TrimPrefix(hdr.Name, "./")] = data
		}
	}
}

func findShellsInLayer(t *testing.T, raw []byte) []string {
	t.Helper()
	var r io.Reader = strings.NewReader(string(raw))
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatalf("giải nén gzip layer: %v", err)
		}
		defer func() { _ = gz.Close() }()
		r = gz
	}
	tr := tar.NewReader(r)
	var found []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return found
		}
		if err != nil {
			t.Fatalf("đọc tar layer: %v", err)
		}
		base := path.Base(hdr.Name)
		if slices.Contains([]string{"sh", "bash", "ash", "dash", "zsh", "busybox"}, base) {
			found = append(found, hdr.Name)
		}
	}
}
