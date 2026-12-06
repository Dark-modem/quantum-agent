package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Dark-modem/quantum-agent/internal/engine"
)

const (
	frpSelectiveMaxPack = 32 << 20
	frpSelectiveMaxExec = 64 << 20
)

type frpSelectivePack struct {
	archive, executable, dir string
}

func frpSelectiveRoot() string { return filepath.Join(frpEngineDir(), "selective-packs") }

type frpContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r frpContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func frpSelectivePrivateDir(dir string) bool {
	info, err := os.Lstat(dir)
	return err == nil && info.IsDir() && info.Mode().Perm()&0o077 == 0
}

func frpSelectiveFile(ctx context.Context, name string, cap int64, perm os.FileMode) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != perm || info.Size() <= 0 || info.Size() > cap {
		return nil, errors.New("FRP stage is missing or not private")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if current, err := f.Stat(); err != nil || !os.SameFile(info, current) {
		return nil, errors.New("FRP stage changed")
	}
	b, err := io.ReadAll(io.LimitReader(frpContextReader{ctx, f}, cap+1))
	if err != nil || int64(len(b)) != info.Size() {
		return nil, errors.New("FRP stage read failed")
	}
	return b, nil
}

// Inspect the archive only after verification. Fixed output names, no
// links, no duplicate roles, and independent compressed/expanded limits.
// An empty dir means derive the expected digests without extracting.
func frpSelectiveRoles(ctx context.Context, body []byte, dir string) (map[string]string, error) {
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: frpContextReader{ctx, gz}, N: (2 * frpSelectiveMaxExec) + (1 << 20)}
	tr := tar.NewReader(limited)
	roles := make(map[string]string, 2)
	machine := elf.EM_X86_64
	if runtime.GOARCH == "arm64" {
		machine = elf.EM_AARCH64
	}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > frpSelectiveMaxExec {
			return nil, errors.New("unsupported FRP pack entry")
		}
		role := path.Base(h.Name)
		if role != "frps" && role != "frpc" {
			continue
		}
		if roles[role] != "" {
			return nil, errors.New("duplicate FRP executable role")
		}
		var hdr [64]byte
		if _, err := io.ReadFull(tr, hdr[:]); err != nil {
			return nil, err
		}
		kind := elf.Type(binary.LittleEndian.Uint16(hdr[16:]))
		if string(hdr[:7]) != "\x7fELF\x02\x01\x01" || (kind != elf.ET_EXEC && kind != elf.ET_DYN) ||
			elf.Machine(binary.LittleEndian.Uint16(hdr[18:])) != machine {
			return nil, errors.New("wrong FRP executable format or architecture")
		}
		digest := sha256.New()
		src := io.MultiReader(bytes.NewReader(hdr[:]), tr)
		var dst io.Writer = digest
		var f *os.File
		if dir != "" {
			f, err = os.OpenFile(filepath.Join(dir, role), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o500)
			if err != nil {
				return nil, err
			}
			dst = io.MultiWriter(digest, f)
		}
		_, err = io.Copy(dst, src)
		if f != nil {
			if err == nil {
				err = f.Sync()
			}
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
		}
		if err != nil {
			return nil, err
		}
		roles[role] = hex.EncodeToString(digest.Sum(nil))
	}
	if _, err := io.Copy(io.Discard, limited); err != nil || limited.N == 0 || len(roles) != 2 {
		return nil, errors.New("invalid, oversized or incomplete FRP pack")
	}
	return roles, nil
}

func frpSelectiveVerify(body []byte, sha, sig string) error {
	if len(body) == 0 || len(body) > frpSelectiveMaxPack || !frpSelectiveSHA.MatchString(sha) || !frpSelectiveSignatureOK(sig) {
		return errors.New("invalid FRP pack pin or size")
	}
	return engine.VerifyArtifact(body, sha, sig, engineArtifactPubKeyB64)
}

func frpSelectiveReadPack(ctx context.Context, sha, sig string) (frpSelectivePack, error) {
	if !frpSelectiveSHA.MatchString(sha) || !frpSelectivePrivateDir(frpSelectiveRoot()) {
		return frpSelectivePack{}, errors.New("verified FRP rollback stage is unavailable")
	}
	dir := filepath.Join(frpSelectiveRoot(), sha)
	if !frpSelectivePrivateDir(dir) {
		return frpSelectivePack{}, errors.New("verified FRP rollback stage is unavailable")
	}
	storedSig, err := frpSelectiveFile(ctx, filepath.Join(dir, "artifact.sig"), 128, 0o400)
	if err != nil || sig != "" && sig != string(storedSig) {
		return frpSelectivePack{}, errors.New("FRP stage signature pin does not match")
	}
	body, err := frpSelectiveFile(ctx, filepath.Join(dir, "artifact.tar.gz"), frpSelectiveMaxPack, 0o400)
	if err != nil {
		return frpSelectivePack{}, err
	}
	if err := frpSelectiveVerify(body, sha, string(storedSig)); err != nil {
		return frpSelectivePack{}, err
	}
	roles, err := frpSelectiveRoles(ctx, body, "")
	if err != nil {
		return frpSelectivePack{}, err
	}
	for name, expected := range roles {
		file, err := frpSelectiveFile(ctx, filepath.Join(dir, name), frpSelectiveMaxExec, 0o500)
		if err != nil || frpSelectiveDigest(file) != expected {
			return frpSelectivePack{}, errors.New("FRP staged executable has changed")
		}
	}
	return frpSelectivePack{archive: sha, executable: roles["frps"], dir: dir}, nil
}

func frpSelectiveDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// A complete SHA-addressed directory is published once, never repaired in
// place. The supervisor can keep using the previous immutable executable.
func frpSelectiveStage(ctx context.Context, body []byte, sha, sig string) (frpSelectivePack, error) {
	if err := frpSelectiveVerify(body, sha, sig); err != nil {
		return frpSelectivePack{}, err
	}
	root := frpSelectiveRoot()
	if err := os.MkdirAll(root, 0o700); err != nil || !frpSelectivePrivateDir(root) {
		return frpSelectivePack{}, errors.New("FRP stage directory is not private")
	}
	dest := filepath.Join(root, sha)
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		return frpSelectiveReadPack(ctx, sha, sig)
	}
	tmp, err := os.MkdirTemp(root, ".stage-")
	if err != nil {
		return frpSelectivePack{}, err
	}
	defer os.RemoveAll(tmp)
	roles, err := frpSelectiveRoles(ctx, body, tmp)
	if err != nil {
		return frpSelectivePack{}, err
	}
	for name, data := range map[string][]byte{"artifact.tar.gz": body, "artifact.sig": []byte(sig)} {
		f, err := os.OpenFile(filepath.Join(tmp, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
		if err != nil {
			return frpSelectivePack{}, err
		}
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return frpSelectivePack{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return frpSelectivePack{}, err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return frpSelectiveReadPack(ctx, sha, sig)
	}
	return frpSelectivePack{archive: sha, executable: roles["frps"], dir: dest}, nil
}

// Capture only exact desired pins during a normal verified FRP download.
// Legacy behavior stays unchanged if the optional rollback cache cannot be
// made. Selective activation never resolves a previous pack from a manifest.
func frpRememberSelectivePack(ctx context.Context, p frpParams, body []byte, downloadedSHA string) {
	if !frpSelectivePlatform() {
		return
	}
	_, sha, sig, err := p.frpArtifactPin()
	if err == nil && strings.EqualFold(sha, downloadedSHA) {
		_, _ = frpSelectiveStage(ctx, body, strings.ToLower(sha), sig)
	}
}
