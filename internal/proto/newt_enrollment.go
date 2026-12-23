package proto

import (
 "errors"
 "time"
)

// NewtEnrollmentCapability is a reserved, disabled capability identifier.
// Advertising it must be gated on an implementation that securely encrypts,
// transports and consumes credentials; no current agent should advertise it.
const NewtEnrollmentCapability = "newt.enroll.v1"

// NewtServiceEvidence carries no credentials or command-line content.
// This type is only a protocol contract; it does not enroll a Newt Site.
type NewtServiceEvidence struct {
 OperationID string `json:"operationId"`
 SiteID int64 `json:"siteId"`
 DeviceID int64 `json:"deviceId"`
 AgentID string `json:"agentId"`
 State string `json:"state"`
 ServiceInstalled bool `json:"serviceInstalled"`
 ServiceAutoStart bool `json:"serviceAutoStart"`
 ServiceRunning bool `json:"serviceRunning"`
}

// NewtEnrollmentScope must be established from authenticated server/agent
// identity, never from arbitrary client-supplied IDs.
type NewtEnrollmentScope struct {
 OperationID string
 SiteID int64
 DeviceID int64
 AgentID string
 ExpiresAt time.Time
}

// VerifyNewtServiceEvidence deliberately does not treat a job result as proof
// that a secret was safely delivered: callers must ALSO validate the
// authenticated sender, a durable one-time claim and current device linkage.
func VerifyNewtServiceEvidence(scope NewtEnrollmentScope, proof NewtServiceEvidence, now time.Time) error {
 if scope.OperationID=="" || scope.SiteID<=0 || scope.DeviceID<=0 || scope.AgentID=="" ||
    !now.Before(scope.ExpiresAt) { return errors.New("newt enrollment scope invalid or expired") }
 if proof.OperationID!=scope.OperationID || proof.SiteID!=scope.SiteID ||
    proof.DeviceID!=scope.DeviceID || proof.AgentID!=scope.AgentID {
   return errors.New("newt evidence identity mismatch")
 }
 if proof.State!="APPLIED" && proof.State!="ALREADY_CONFIGURED" {
   return errors.New("newt enrollment not applied")
 }
 if !proof.ServiceInstalled || !proof.ServiceAutoStart || !proof.ServiceRunning {
   return errors.New("newt Windows service not ready")
 }
 return nil
}
