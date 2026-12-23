package proto

import (
 "testing"
 "time"
)

func TestNewtCommandValidation(t *testing.T) {
 now:=time.Now().UTC()
 scope:=NewtSealScope{OperationID:"op-test",SiteID:6,DeviceID:7,AgentID:"agent-7",ExpiresAt:now.Add(time.Minute)}
 cmd:=NewtEnrollCommand{Scope:scope,NewtID:"newt-site-7",Endpoint:"https://pangolin.example.test",
  Envelope:NewtSealedEnvelope{Version:1,Ciphertext:"AQIDBA=="}}
 if err:=ValidateNewtEnrollCommand(cmd,7,"agent-7",now);err!=nil {t.Fatal(err)}
 cases:=[]struct{name string;cmd NewtEnrollCommand;deviceID int64;agentID string;at time.Time}{
  {"wrong-device",cmd,8,"agent-7",now},
  {"wrong-agent",cmd,7,"agent-8",now},
  {"expired",cmd,7,"agent-7",scope.ExpiresAt},
  {"missing-envelope",func()NewtEnrollCommand{v:=cmd;v.Envelope=NewtSealedEnvelope{};return v}(),7,"agent-7",now},
  {"http-endpoint",func()NewtEnrollCommand{v:=cmd;v.Endpoint="http://pangolin.example.test";return v}(),7,"agent-7",now},
  {"url-userinfo",func()NewtEnrollCommand{v:=cmd;v.Endpoint="https://user:pass@pangolin.example.test";return v}(),7,"agent-7",now},
  {"bad-id",func()NewtEnrollCommand{v:=cmd;v.NewtID="../secret";return v}(),7,"agent-7",now},
 }
 for _,tc:=range cases{t.Run(tc.name,func(t *testing.T){
  if ValidateNewtEnrollCommand(tc.cmd,tc.deviceID,tc.agentID,tc.at)==nil{t.Fatal("invalid command accepted")}
 })}
}
