package proto

import (
 "errors"
 "net/url"
 "strings"
 "time"
)

// NewtEnrollCommand is reserved for an agent-native, signed command.
// It MUST NOT be submitted through generic scripts or device_tasks.args.
// No server route dispatches this command until the whole path is homologated.
const KindNewtEnroll = "newt.enroll.v1"

type NewtEnrollCommand struct {
 Scope NewtSealScope `json:"scope"`
 Envelope NewtSealedEnvelope `json:"envelope"`
 NewtID string `json:"newtId"`
 Endpoint string `json:"endpoint"`
}

// ValidateNewtEnrollCommand rejects unsafe metadata before the agent
// attempts a one-use claim or opens the ciphertext.
func ValidateNewtEnrollCommand(c NewtEnrollCommand, deviceID int64, agentID string, now time.Time) error {
 if !c.Scope.valid(now) || c.Scope.DeviceID!=deviceID || c.Scope.AgentID!=agentID {
  return errors.New("newt command recipient or expiry mismatch")
 }
 if err:=ValidateNewtConfigFields(c.NewtID,c.Endpoint);err!=nil{return err}
 if c.Envelope.Version!=1 || len(c.Envelope.Ciphertext)==0 {
  return errors.New("newt envelope invalid")
 }
 return nil
}

// ValidateNewtConfigFields is shared with the Windows protected config-file
// adapter; it performs syntax validation only, never authorization.
func ValidateNewtConfigFields(id,endpoint string) error {
 if len(id)<8 || len(id)>128 || strings.ContainsAny(id," \\t\\n\\r\\x00\\\\/\\\"'") {
  return errors.New("newt identifier invalid")
 }
 u,err:=url.Parse(endpoint)
 if err!=nil || u.Scheme!="https" || u.Hostname()=="" || u.User!=nil ||
   u.RawQuery!="" || u.Fragment!="" || (u.Path!="" && u.Path!="/") {
  return errors.New("newt endpoint invalid")
 }
 return nil
}
