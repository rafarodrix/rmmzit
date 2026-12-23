package agent

import (
 "crypto/ecdh"
 "errors"
 "fmt"
 "os"
 "path/filepath"

 "github.com/max-zit/rmmzit/internal/proto"
)

const newtRecipientKeyFile = "newt-recipient.key"

// LoadOrCreateNewtRecipientKey is only invoked by a future explicitly
// enabled enrollment capability. It does NOT advertise newt.enroll.v1.
// The private key is kept in the existing protected agent data directory,
// separately from the TLS identity key. Deleting/corrupting it must fail
// closed, never silently replace an existing corrupt key.
func LoadOrCreateNewtRecipientKey(dir string) (*ecdh.PrivateKey, error) {
 if err := EnsureDir(dir); err != nil { return nil, err }
 p:=filepath.Join(dir,newtRecipientKeyFile)
 b,err:=os.ReadFile(p)
 if err==nil {
  if len(b)!=32 {return nil,errors.New("newt recipient key damaged")}
  if err:=pathTrusted(p);err!=nil{return nil,fmt.Errorf("untrusted newt key: %w",err)}
  key,err:=ecdh.X25519().NewPrivateKey(b)
  clear(b)
  if err!=nil{return nil,errors.New("newt recipient key damaged")}
  return key,nil
 }
 if !errors.Is(err,os.ErrNotExist) {return nil,err}
 key,err:=proto.NewtGenerateRecipientKey()
 if err!=nil{return nil,err}
 // O_EXCL is essential: never overwrite a key concurrently created by
 // another process. A retry will read the winner instead.
 file,err:=os.OpenFile(p,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if errors.Is(err,os.ErrExist) {return LoadOrCreateNewtRecipientKey(dir)}
 if err!=nil{return nil,err}
 bytes:=key.Bytes()
 _,writeErr:=file.Write(bytes)
 clear(bytes)
 if writeErr==nil {writeErr=file.Sync()}
 closeErr:=file.Close()
 if writeErr!=nil || closeErr!=nil {
  // Key creation was uncertain. Do not delete an existing key and do not
  // use it: a later call must treat a damaged file as terminal.
  return nil,errors.New("newt recipient key write not confirmed")
 }
 if err:=pathTrusted(p);err!=nil{return nil,fmt.Errorf("untrusted newt key file: %w",err)}
 return key,nil
}
