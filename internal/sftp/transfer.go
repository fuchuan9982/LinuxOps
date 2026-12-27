package sftptransfer

import (
	"context"
	"fmt"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"
)

type Progress func(done, total int64)

// Upload keeps the original API and delegates to UploadContext.
func Upload(c *ssh.Client, local, remote string, progress Progress) error {
	return UploadContext(context.Background(), c, local, remote, progress)
}

// UploadContext writes to a unique remote temporary file and renames it only
// after the full transfer has been synced. Failed transfers are cleaned up.
func UploadContext(ctx context.Context, c *ssh.Client, local, remote string, progress Progress) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cl, err := sftp.NewClient(c)
	if err != nil {
		return err
	}
	defer cl.Close()
	src, err := os.Open(local)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	remote = path.Clean(remote)
	if err = cl.MkdirAll(path.Dir(remote)); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.linuxops-%d.part", remote, time.Now().UnixNano())
	dst, err := cl.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		_ = dst.Close()
		if !committed {
			_ = cl.Remove(tmp)
		}
	}()
	if err = copyWithContext(ctx, dst, src, st.Size(), progress); err != nil {
		return err
	}
	if err = dst.Sync(); err != nil {
		return err
	}
	if err = dst.Close(); err != nil {
		return err
	}
	if err = cl.PosixRename(tmp, remote); err != nil {
		return err
	}
	committed = true
	return nil
}

// Download keeps the original API and delegates to DownloadContext.
func Download(c *ssh.Client, remote, local string, progress Progress) error {
	return DownloadContext(context.Background(), c, remote, local, progress)
}

// DownloadContext writes to a private temporary file and replaces the target
// only after the complete transfer has been synced.
func DownloadContext(ctx context.Context, c *ssh.Client, remote, local string, progress Progress) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cl, err := sftp.NewClient(c)
	if err != nil {
		return err
	}
	defer cl.Close()
	src, err := cl.Open(remote)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	dir := filepath.Dir(local)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	dst, err := os.CreateTemp(dir, ".linuxops-transfer-*.part")
	if err != nil {
		return err
	}
	tmp := dst.Name()
	committed := false
	defer func() {
		_ = dst.Close()
		if !committed {
			_ = os.Remove(tmp)
		}
	}()
	if err = dst.Chmod(0600); err != nil {
		return err
	}
	if err = copyWithContext(ctx, dst, src, st.Size(), progress); err != nil {
		return err
	}
	if err = dst.Sync(); err != nil {
		return err
	}
	if err = dst.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, local); err != nil {
		return err
	}
	committed = true
	return nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader, total int64, progress Progress) error {
	buf := make([]byte, 128*1024)
	var done int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			written, writeErr := dst.Write(buf[:n])
			done += int64(written)
			if progress != nil {
				progress(done, total)
			}
			if writeErr != nil {
				return writeErr
			}
			if written != n {
				return io.ErrShortWrite
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}
