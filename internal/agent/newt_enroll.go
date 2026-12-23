package agent

import (
 "errors"
 "time"

 "github.com/max-zit/rmmzit/internal/proto"
)

// NewtApplyConfig receives plaintext only inside the local agent process.
// It must never write logs, launch shell commands, or put a secret in argv.
// The Windows implementation will use a protected config file and an
// approved, trusted Newt service binary. Not yet wired to live commands.
type NewtApplyConfig func(newtID, endpoint string, secret []byte) (proto.NewtServiceEvidence,error)

// PrepareNewtEnrollment is an agent-side native command boundary. The
// operation is marked consumed on disk BEFORE opening any secret, including
// if the decrypt or installer fails. No retry with the same operation ID.
func PrepareNewtEnrollment(dir string, deviceID int64, agentID string,
  c proto.NewtEnrollCommand, apply NewtApplyConfig, now time.Time) (proto.NewtServiceEvidence,error) {
 if err:=proto.ValidateNewtEnrollCommand(c,deviceID,agentID,now);err!=nil {
  return proto.NewtServiceEvidence{},err
 }
 if apply==nil {return proto.NewtServiceEvidence{},errors.New("Newt service adapter not configured")}
 if err:=ClaimNewtOperation(dir,c.Scope,now);err!=nil {
  return proto.NewtServiceEvidence{},err
 }
 key,err:=LoadOrCreateNewtRecipientKey(dir)
 if err!=nil {return proto.NewtServiceEvidence{},errors.New("Newt agent recipient key unavailable")}
 secret,err:=proto.OpenNewtSecret(key,c.Scope,c.Envelope,now)
 if err!=nil {return proto.NewtServiceEvidence{},errors.New("Newt credential authentication failed")}
 defer clear(secret)
 proof,err:=apply(c.NewtID,c.Endpoint,secret)
 if err!=nil {return proto.NewtServiceEvidence{},errors.New("Newt service installation not confirmed")}
 expected:=proto.NewtEnrollmentScope{
  OperationID:c.Scope.OperationID,SiteID:c.Scope.SiteID,
  DeviceID:c.Scope.DeviceID,AgentID:c.Scope.AgentID,ExpiresAt:c.Scope.ExpiresAt,
 }
 if err:=proto.VerifyNewtServiceEvidence(expected,proof,now);err!=nil {
  return proto.NewtServiceEvidence{},errors.New("Newt service evidence invalid")
 }
 return proof,nil
}

