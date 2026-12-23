package agent

import (
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "sync"
 "time"

 "github.com/max-zit/rmmzit/internal/proto"
)

var newtClaimMu sync.Mutex

const newtClaimDir = "newt-claims"

// ClaimNewtOperation keeps a durable one-time marker before the agent is
// allowed to decrypt or apply an enrollment envelope. It does not decrypt,
// invoke Pangolin CLI, or announce any new command capability.
//
// No automatic deletion: an already consumed operation must stay consumed
// even if the agent is restarted. Retention must be designed with the server
// before this is activated for production use.
func ClaimNewtOperation(dir string, scope proto.NewtSealScope, now time.Time) error {
 if scope.OperationID=="" || len(scope.OperationID)>128 ||
  scope.DeviceID<=0 || scope.SiteID<=0 || scope.AgentID=="" ||
  len(scope.AgentID)>128 || !now.Before(scope.ExpiresAt) ||
  scope.ExpiresAt.Sub(now)>10*time.Minute {
  return errors.New("invalid or expired newt enrollment scope")
 }
 newtClaimMu.Lock()
 defer newtClaimMu.Unlock()
 if err:=EnsureDir(dir);err!=nil{return err}
 claims:=filepath.Join(dir,newtClaimDir)
 if err:=os.MkdirAll(claims,0700);err!=nil{return err}
 if err:=ProtectDir(claims);err!=nil{return err}
 if err:=pathTrusted(claims);err!=nil{return fmt.Errorf("untrusted newt claim storage: %w",err)}
 // All identity dimensions contribute to the marker; a claim's operation
 // cannot accidentally be shared between unrelated sites or devices.
 digest:=sha256.Sum256([]byte(scope.OperationID+"\x00"+scope.AgentID+"\x00"+
  fmt.Sprint(scope.DeviceID)+"\x00"+fmt.Sprint(scope.SiteID)))
 filename:=filepath.Join(claims,hex.EncodeToString(digest[:])+".used")
 file,err:=os.OpenFile(filename,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if errors.Is(err,os.ErrExist) {return errors.New("newt enrollment already claimed")}
 if err!=nil{return err}
 // Nonempty marker helps detect interrupted creation. Once the file exists
 // it counts as consumed whether or not the write was confirmed.
 _,writeErr:=file.Write([]byte("claimed\n"))
 if writeErr==nil {writeErr=file.Sync()}
 closeErr:=file.Close()
 if writeErr!=nil||closeErr!=nil{return errors.New("newt enrollment claim persistence uncertain")}
 if err:=pathTrusted(filename);err!=nil{return fmt.Errorf("untrusted newt claim: %w",err)}
 return nil
}
