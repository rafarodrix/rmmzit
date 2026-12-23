package agent

import (
 "bytes"
 "errors"
 "testing"
 "time"

 "github.com/max-zit/rmmzit/internal/proto"
)

func TestPrepareNewtEnrollmentFailClosed(t *testing.T) {
 dir:=t.TempDir()
 recipient,err:=LoadOrCreateNewtRecipientKey(dir)
 if err!=nil {t.Fatal(err)}
 now:=time.Now().UTC()
 scope:=proto.NewtSealScope{OperationID:"test-op-1",SiteID:55,DeviceID:21,AgentID:"agent-21",ExpiresAt:now.Add(time.Minute)}
 secret:=[]byte("secret-for-test")
 envelope,err:=proto.SealNewtSecret(recipient.PublicKey().Bytes(),scope,secret,now)
 if err!=nil {t.Fatal(err)}
 cmd:=proto.NewtEnrollCommand{Scope:scope,Envelope:envelope,NewtID:"newt-client-55",Endpoint:"https://pangolin.example.test"}
 calls:=0
 apply:=func(id,endpoint string,plain []byte)(proto.NewtServiceEvidence,error){
  calls++
  if id!=cmd.NewtID||endpoint!=cmd.Endpoint||!bytes.Equal(plain,secret){t.Fatal("wrong config")}
  return proto.NewtServiceEvidence{OperationID:scope.OperationID,SiteID:scope.SiteID,DeviceID:scope.DeviceID,AgentID:scope.AgentID,State:"APPLIED",ServiceInstalled:true,ServiceAutoStart:true,ServiceRunning:true},nil
 }
 if _,err:=PrepareNewtEnrollment(dir,scope.DeviceID,scope.AgentID,cmd,apply,now);err!=nil {t.Fatal(err)}
 if _,err:=PrepareNewtEnrollment(dir,scope.DeviceID,scope.AgentID,cmd,apply,now);err==nil {t.Fatal("replay accepted")}
 if calls!=1 {t.Fatalf("apply calls = %d",calls)}
}

func TestPrepareNewtEnrollmentRejectsWrongRecipientAndTamper(t *testing.T) {
 dir:=t.TempDir()
 recipient,err:=LoadOrCreateNewtRecipientKey(dir)
 if err!=nil {t.Fatal(err)}
 now:=time.Now().UTC()
 scope:=proto.NewtSealScope{OperationID:"bad-op-1",SiteID:6,DeviceID:7,AgentID:"agent-7",ExpiresAt:now.Add(time.Minute)}
 envelope,err:=proto.SealNewtSecret(recipient.PublicKey().Bytes(),scope,[]byte("secret"),now)
 if err!=nil {t.Fatal(err)}
 cmd:=proto.NewtEnrollCommand{Scope:scope,Envelope:envelope,NewtID:"valid-newt-id",Endpoint:"https://pangolin.example.test"}
 calls:=0
 apply:=func(string,string,[]byte)(proto.NewtServiceEvidence,error){calls++;return proto.NewtServiceEvidence{},errors.New("blocked")}
 if _,err:=PrepareNewtEnrollment(dir,99,scope.AgentID,cmd,apply,now);err==nil {t.Fatal("wrong device accepted")}
 cmd.Envelope.Ciphertext="AAAA"
 if _,err:=PrepareNewtEnrollment(dir,scope.DeviceID,scope.AgentID,cmd,apply,now);err==nil {t.Fatal("tampering accepted")}
 // Even failed authentication consumes the operation and prevents retry.
 cmd.Envelope=envelope
 if _,err:=PrepareNewtEnrollment(dir,scope.DeviceID,scope.AgentID,cmd,apply,now);err==nil {t.Fatal("failed operation replayed")}
 if calls!=0 {t.Fatal("adapter invoked on invalid credential")}
}
