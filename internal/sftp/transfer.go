package sftptransfer

import (
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"io"
	"os"
	"path/filepath"
)

type Progress func(done, total int64)

func Upload(c *ssh.Client, local, remote string, progress Progress) error {
	cl, e := sftp.NewClient(c)
	if e != nil {
		return e
	}
	defer cl.Close()
	src, e := os.Open(local)
	if e != nil {
		return e
	}
	defer src.Close()
	st, e := src.Stat()
	if e != nil {
		return e
	}
	if e = cl.MkdirAll(filepath.ToSlash(filepath.Dir(remote))); e != nil {
		return e
	}
	dst, e := cl.Create(remote)
	if e != nil {
		return e
	}
	defer dst.Close()
	buf := make([]byte, 128*1024)
	var done int64
	for {
		n, er := src.Read(buf)
		if n > 0 {
			w, we := dst.Write(buf[:n])
			done += int64(w)
			if progress != nil {
				progress(done, st.Size())
			}
			if we != nil {
				return we
			}
			if w != n {
				return io.ErrShortWrite
			}
		}
		if er == io.EOF {
			break
		}
		if er != nil {
			return er
		}
	}
	return dst.Sync()
}
func Download(c *ssh.Client, remote, local string, progress Progress) error {
	cl, e := sftp.NewClient(c)
	if e != nil {
		return e
	}
	defer cl.Close()
	src, e := cl.Open(remote)
	if e != nil {
		return e
	}
	defer src.Close()
	st, e := src.Stat()
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(local), 0700); e != nil {
		return e
	}
	dst, e := os.Create(local)
	if e != nil {
		return e
	}
	defer dst.Close()
	buf := make([]byte, 128*1024)
	var done int64
	for {
		n, er := src.Read(buf)
		if n > 0 {
			w, we := dst.Write(buf[:n])
			done += int64(w)
			if progress != nil {
				progress(done, st.Size())
			}
			if we != nil {
				return we
			}
			if w != n {
				return io.ErrShortWrite
			}
		}
		if er == io.EOF {
			break
		}
		if er != nil {
			return er
		}
	}
	return dst.Sync()
}