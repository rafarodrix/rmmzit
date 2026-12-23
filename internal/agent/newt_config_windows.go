//go:build windows

package agent

import (
 "encoding/json"
 "errors"
 "os"
 "path/filepath"

 "github.com/max-zit/rmmzit/internal/proto"
)

// StageNewtServiceConfig is a NON-ACTIVATED primitive. The Newt Windows
// service officially reads %PROGRAMDATA%\newt\newt-client\config.json.
// This writes credentials only to an ACL-protected file, never to argv.
// A later native adapter must separately verify an allowlisted binary,
// install/start the Windows service, and return authenticated evidence.
// It intentionally does not modify an existing Newt installation.
func StageNewtServiceConfig(newtID, endpoint string, secret []byte) error {
 if len(secret)==0 || len(secret)>4096 {return errors.New("newt secret length invalid")}
 // Validation of name and endpoint is centralized in the protocol.
 // A dummy scope is never used as authorization here: the caller must
 // already have verified the signed command and durable one-time claim.
 if err:=proto.ValidateNewtConfigFields(newtID,endpoint);err!=nil{return err}
 programData:=os.Getenv("ProgramData")
 if programData=="" {return errors.New("ProgramData unavailable")}
 root:=filepath.Join(programData,"newt")
 dir:=filepath.Join(root,"newt-client")
 for _,p:=range []string{root,dir} {
  if fi,err:=os.Lstat(p);err==nil {
   if !fi.IsDir(){return errors.New("newt configuration directory invalid")}
   if err:=pathTrusted(p);err!=nil{return errors.New("newt configuration directory untrusted")}
  } else if !errors.Is(err,os.ErrNotExist) {return errors.New("newt configuration directory unavailable")}
  if err:=os.Mkdir(p,0700);err!=nil&&!errors.Is(err,os.ErrExist){return errors.New("cannot create newt configuration directory")}
  if err:=ProtectDir(p);err!=nil{return errors.New("cannot protect newt configuration directory")}
  if err:=pathTrusted(p);err!=nil{return errors.New("newt configuration directory untrusted")}
 }
 path:=filepath.Join(dir,"config.json")
 // Existing configuration must never be silently replaced or corrupted.
 fd,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil {return errors.New("newt configuration already exists or cannot be created")}
 body,err:=json.Marshal(struct {
  ID string `json:"id"`
  Secret string `json:"secret"`
  Endpoint string `json:"endpoint"`
 }{newtID,string(secret),endpoint})
 if err!=nil {_=fd.Close();return errors.New("newt configuration encode failed")}
 defer clear(body)
 n,writeErr:=fd.Write(body)
 if writeErr==nil && n!=len(body){writeErr=errors.New("short write")}
 if writeErr==nil{writeErr=fd.Sync()}
 closeErr:=fd.Close()
 if writeErr!=nil||closeErr!=nil{return errors.New("newt configuration write not confirmed")}
 if err:=pathTrusted(path);err!=nil{return errors.New("newt configuration file untrusted")}
 return nil
}
