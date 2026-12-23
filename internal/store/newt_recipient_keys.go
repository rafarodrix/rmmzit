package store

import (
 "bytes"
 "context"
 "crypto/ecdh"
 "crypto/sha256"
 "errors"
)

var ErrNewtRecipientKeyConflict=errors.New("newt encryption key changed; explicit re-enrollment required")

// RegisterNewtRecipientKey records only an X25519 PUBLIC key. Identity must
// come from the already authenticated mTLS agent connection, not a user form.
// Automatic key replacement is forbidden: rotation requires a separate,
// explicitly authorized operation after all outstanding claims are revoked.
func (s *Store) RegisterNewtRecipientKey(ctx context.Context, deviceID int64, agentID string, public []byte) error {
 if deviceID<=0||agentID==""||len(agentID)>128||len(public)!=32 {
  return ErrNewtRecipientKeyConflict
 }
 if _,err:=ecdh.X25519().NewPublicKey(public);err!=nil{return ErrNewtRecipientKeyConflict}
 hash:=sha256.Sum256(public)
 now:=s.now()
 // First registration must match the enrolled RMM agent identity.
 tag,err:=s.db.Exec(ctx,`INSERT INTO newt_agent_recipient_keys
   (device_id,agent_id,recipient_public_key,recipient_key_hash,registered_at,last_confirmed_at)
   SELECT d.id,d.agent_id::text,$3,$4,$5,$5 FROM devices d
   WHERE d.id=$1 AND d.agent_id::text=$2
   ON CONFLICT(device_id) DO NOTHING`,deviceID,agentID,public,hash[:],now)
 if err!=nil{return err}
 if tag.RowsAffected()==1{return nil}
 var storedKey []byte
 var storedAgent string
 var revoked bool
 err=s.db.QueryRow(ctx,`SELECT agent_id,recipient_public_key,(revoked_at IS NOT NULL)
   FROM newt_agent_recipient_keys WHERE device_id=$1`,deviceID).Scan(&storedAgent,&storedKey,&revoked)
 if err!=nil{return ErrNewtRecipientKeyConflict}
 if revoked||storedAgent!=agentID||!bytes.Equal(storedKey,public) {return ErrNewtRecipientKeyConflict}
 tag,err=s.db.Exec(ctx,`UPDATE newt_agent_recipient_keys SET last_confirmed_at=$4
  WHERE device_id=$1 AND agent_id=$2 AND recipient_public_key=$3 AND revoked_at IS NULL
  AND EXISTS (SELECT 1 FROM devices d WHERE d.id=$1 AND d.agent_id::text=$2)`,
  deviceID,agentID,public,now)
 if err!=nil{return err}
 if tag.RowsAffected()!=1{return ErrNewtRecipientKeyConflict}
 return nil
}
