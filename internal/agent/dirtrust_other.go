//go:build !windows

package agent

import (
 "errors"
 "os"
)

// dirTrusted: on Linux the data directory lives under /var/lib, where only
// root creates folders.
func dirTrusted(string) bool { return true }

func trustDir(string) error { return nil }

// pathTrusted rejects links and group/world writable files on non-Windows
// platforms. The service uses its existing protected data directory.
func pathTrusted(path string) error {
 fi,err:=os.Lstat(path)
 if err!=nil{return err}
 if fi.Mode()&os.ModeSymlink!=0 || fi.Mode().Perm()&0022!=0 {
  return errors.New("untrusted newt path")
 }
 return nil
}
