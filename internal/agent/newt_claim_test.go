package agent

import (
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/max-zit/rmmzit/internal/proto"
)

func TestNewtAgentKeyPersistsAndFailsClosed(t *testing.T) {
 dir:=t.TempDir()
 key,err:=LoadOrCreateNewtRecipientKey(dir)
 if err!=nil {t.Fatal(err)}
 again,err:=LoadOrCreateNewtRecipientKey(dir)
 if err!=nil {t.Fatal(err)}
 if !key.PublicKey().Equal(again.PublicKey()) {t.Fatal("recipient key rotated unexpectedly")}
 p:=filepath.Join(dir,newtRecipientKeyFile)
 if err:=os.WriteFile(p,[]byte("corrupt"),0600);err!=nil {t.Fatal(err)}
 if _,err:=LoadOrCreateNewtRecipientKey(dir);err==nil {t.Fatal("corrupt key must fail closed")}
}

func TestClaimNewtOperationDurableAndSingleUse(t *testing.T) {
 dir:=t.TempDir()
 now:=time.Now().UTC()
 scope:=proto.NewtSealScope{OperationID:"op-1",AgentID:"agent-1",DeviceID:7,SiteID:23,ExpiresAt:now.Add(time.Minute)}
 if err:=ClaimNewtOperation(dir,scope,now);err!=nil {t.Fatal(err)}
 if err:=ClaimNewtOperation(dir,scope,now);err==nil {t.Fatal("replay accepted")}
 other:=scope;other.DeviceID=8;other.SiteID=99
 if err:=ClaimNewtOperation(dir,other,now);err==nil {t.Fatal("same operation under different scope accepted")}
 future:=scope;future.OperationID="op-2"
 if err:=ClaimNewtOperation(dir,future,future.ExpiresAt);err==nil {t.Fatal("expired claim accepted")}
 if err:=ClaimNewtOperation(dir,future,now);err!=nil {t.Fatal(err)}
 // Reopening the persistent directory across calls models an agent restart.
 if err:=ClaimNewtOperation(dir,future,now);err==nil {t.Fatal("consumed operation became reusable")}
}
