package proto

import (
  "testing"
  "time"
)

func TestVerifyNewtServiceEvidence(t *testing.T) {
 now:=time.Date(2026,12,23,12,0,0,0,time.UTC)
 scope:=NewtEnrollmentScope{OperationID:"operation-1",SiteID:42,DeviceID:7,AgentID:"agent-7",ExpiresAt:now.Add(time.Minute)}
 good:=NewtServiceEvidence{OperationID:scope.OperationID,SiteID:scope.SiteID,DeviceID:scope.DeviceID,AgentID:scope.AgentID,State:"APPLIED",ServiceInstalled:true,ServiceAutoStart:true,ServiceRunning:true}
 if err:=VerifyNewtServiceEvidence(scope,good,now);err!=nil {t.Fatal(err)}
 tests:=[]struct{name string;scope NewtEnrollmentScope;proof NewtServiceEvidence;at time.Time}{
  {"expired",scope,good,scope.ExpiresAt},
  {"wrong-device",scope,func() NewtServiceEvidence {v:=good;v.DeviceID=8;return v}(),now},
  {"wrong-agent",scope,func() NewtServiceEvidence {v:=good;v.AgentID="other";return v}(),now},
  {"rejected",scope,func() NewtServiceEvidence {v:=good;v.State="REJECTED";return v}(),now},
  {"stopped",scope,func() NewtServiceEvidence {v:=good;v.ServiceRunning=false;return v}(),now},
  {"not-auto-start",scope,func() NewtServiceEvidence {v:=good;v.ServiceAutoStart=false;return v}(),now},
 }
 for _,tc:=range tests {t.Run(tc.name,func(t *testing.T){if VerifyNewtServiceEvidence(tc.scope,tc.proof,tc.at)==nil {t.Fatal("expected rejection")}})}
}
