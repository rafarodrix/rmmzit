package store

import (
 "context"
 "errors"
 "time"
)

var ErrNewtClaimUnavailable=errors.New("newt enrollment claim already used, expired or mismatched")

// NewtClaim stores only authorization metadata, never secrets/ciphertexts.
type NewtClaim struct {
 OperationID string
 DeviceID int64
 AgentID string
 PangolinSiteID int64
 RecipientKeyHash []byte
 ExpiresAt time.Time
}

// ReserveNewtClaim must be called only after authorizing the device, proving
// agent key ownership and validating the matching Pangolin site.
func (s *Store) ReserveNewtClaim(ctx context.Context,c NewtClaim) error {
 now:=s.now()
 if len(c.OperationID)<1||len(c.OperationID)>128||c.DeviceID<=0||
   len(c.AgentID)<1||len(c.AgentID)>128||c.PangolinSiteID<=0||
   len(c.RecipientKeyHash)!=32||!c.ExpiresAt.After(now)||
   c.ExpiresAt.Sub(now)>10*time.Minute {
  return ErrNewtClaimUnavailable
 }
 tag,err:=s.db.Exec(ctx,`INSERT INTO newt_enrollment_claims
  (operation_id,device_id,agent_id,pangolin_site_id,recipient_key_hash,expires_at)
  VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`,
  c.OperationID,c.DeviceID,c.AgentID,c.PangolinSiteID,c.RecipientKeyHash,c.ExpiresAt)
 if err!=nil{return err}
 if tag.RowsAffected()!=1{return ErrNewtClaimUnavailable}
 return nil
}

// ClaimNewtDelivery is atomic and single-use across server restarts.
// If sending or executing the enrolled command fails, do NOT reset CLAIMED
// back to READY; reconcile against independently authenticated agent evidence.
func (s *Store) ClaimNewtDelivery(ctx context.Context,c NewtClaim) error {
 tag,err:=s.db.Exec(ctx,`UPDATE newt_enrollment_claims
  SET state='CLAIMED',claimed_at=$7
  WHERE operation_id=$1 AND device_id=$2 AND agent_id=$3 AND
        pangolin_site_id=$4 AND recipient_key_hash=$5 AND
        expires_at=$6 AND expires_at>$7 AND state='READY'`,
  c.OperationID,c.DeviceID,c.AgentID,c.PangolinSiteID,c.RecipientKeyHash,c.ExpiresAt,s.now())
 if err!=nil{return err}
 if tag.RowsAffected()!=1{return ErrNewtClaimUnavailable}
 return nil
}

// FinalizeNewtClaim only updates an already claimed operation with
// independently authenticated evidence. It cannot make a claim reusable.
func (s *Store) FinalizeNewtClaim(ctx context.Context,c NewtClaim,applied bool) error {
 status:="REJECTED"
 if applied {status="APPLIED"}
 tag,err:=s.db.Exec(ctx,`UPDATE newt_enrollment_claims SET state=$7,finished_at=$8
  WHERE operation_id=$1 AND device_id=$2 AND agent_id=$3 AND
  pangolin_site_id=$4 AND recipient_key_hash=$5 AND expires_at=$6
  AND state='CLAIMED'`,
  c.OperationID,c.DeviceID,c.AgentID,c.PangolinSiteID,c.RecipientKeyHash,c.ExpiresAt,status,s.now())
 if err!=nil{return err}
 if tag.RowsAffected()!=1{return ErrNewtClaimUnavailable}
 return nil
}
