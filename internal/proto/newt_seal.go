package proto

import (
 "crypto/aes"
 "crypto/cipher"
 "crypto/ecdh"
 "crypto/rand"
 "crypto/sha256"
 "encoding/base64"
 "encoding/json"
 "errors"
 "io"
 "time"

 "golang.org/x/crypto/hkdf"
)

const newtKeyInfo = "rmmzit/newt-enroll/v1"
const maxNewtSecretBytes = 4096

// NewtSealedEnvelope contains ciphertext only. Never log this structure, even
// though its fields are encrypted, since it is replayable without a claim gate.
type NewtSealedEnvelope struct {
 Version int `json:"version"`
 EphemeralKey string `json:"ephemeralKey"`
 Nonce string `json:"nonce"`
 Ciphertext string `json:"ciphertext"`
}

// NewtSealScope is authenticated additional data: it binds the envelope to
// an operation, site, recipient and expiry independently of the command.
type NewtSealScope struct {
 OperationID string `json:"operationId"`
 SiteID int64 `json:"siteId"`
 DeviceID int64 `json:"deviceId"`
 AgentID string `json:"agentId"`
 ExpiresAt time.Time `json:"expiresAt"`
}

func (s NewtSealScope) valid(now time.Time) bool {
 return s.OperationID!="" && s.SiteID>0 && s.DeviceID>0 && s.AgentID!="" &&
  !s.ExpiresAt.IsZero() && now.Before(s.ExpiresAt) &&
  s.ExpiresAt.Sub(now)<=10*time.Minute
}

func newtAEAD(shared, ephemeralPublic, recipientPublic []byte) (cipher.AEAD,error) {
 // Bind both public keys and protocol/version to the derived AES key.
 salt := sha256.Sum256(append(append([]byte(newtKeyInfo),ephemeralPublic...),recipientPublic...))
 key:=make([]byte,32)
 if _,err:=io.ReadFull(hkdf.New(sha256.New,shared,salt[:],[]byte(newtKeyInfo)),key);err!=nil{return nil,err}
 defer clear(key)
 block,err:=aes.NewCipher(key)
 if err!=nil{return nil,err}
 return cipher.NewGCM(block)
}

func NewtGenerateRecipientKey() (*ecdh.PrivateKey,error) {
 return ecdh.X25519().GenerateKey(rand.Reader)
}

// SealNewtSecret encrypts the secret to an authenticated agent public key.
// The caller must obtain that key from the enrolled device identity, never
// from user-supplied input. It must not persist plaintext in queues or logs.
func SealNewtSecret(recipientPublic []byte,scope NewtSealScope,secret []byte,now time.Time)(NewtSealedEnvelope,error){
 if !scope.valid(now)||len(secret)==0||len(secret)>maxNewtSecretBytes {
  return NewtSealedEnvelope{},errors.New("newt scope or secret invalid")
 }
 recipient,err:=ecdh.X25519().NewPublicKey(recipientPublic)
 if err!=nil{return NewtSealedEnvelope{},errors.New("invalid agent encryption key")}
 ephemeral,err:=ecdh.X25519().GenerateKey(rand.Reader)
 if err!=nil{return NewtSealedEnvelope{},err}
 shared,err:=ephemeral.ECDH(recipient)
 if err!=nil{return NewtSealedEnvelope{},errors.New("newt key agreement failed")}
 defer clear(shared)
 aead,err:=newtAEAD(shared,ephemeral.PublicKey().Bytes(),recipientPublic)
 if err!=nil{return NewtSealedEnvelope{},err}
 nonce:=make([]byte,aead.NonceSize())
 if _,err=rand.Read(nonce);err!=nil{return NewtSealedEnvelope{},err}
 aad,err:=json.Marshal(scope)
 if err!=nil{return NewtSealedEnvelope{},err}
 ciphertext:=aead.Seal(nil,nonce,secret,aad)
 return NewtSealedEnvelope{Version:1,EphemeralKey:base64.StdEncoding.EncodeToString(ephemeral.PublicKey().Bytes()),
  Nonce:base64.StdEncoding.EncodeToString(nonce),Ciphertext:base64.StdEncoding.EncodeToString(ciphertext)},nil
}

// OpenNewtSecret verifies recipient identity and scope by AEAD authentication.
// A caller MUST atomically claim the one-use operation in durable storage
// before invoking this function, and clear returned plaintext immediately.
func OpenNewtSecret(recipient *ecdh.PrivateKey,scope NewtSealScope,envelope NewtSealedEnvelope,now time.Time)([]byte,error){
 if recipient==nil||!scope.valid(now)||envelope.Version!=1 {return nil,errors.New("newt envelope rejected")}
 ephemeralBytes,err:=base64.StdEncoding.DecodeString(envelope.EphemeralKey)
 if err!=nil||len(ephemeralBytes)!=32{return nil,errors.New("newt ephemeral key invalid")}
 nonce,err:=base64.StdEncoding.DecodeString(envelope.Nonce)
 if err!=nil||len(nonce)!=12{return nil,errors.New("newt nonce invalid")}
 ciphertext,err:=base64.StdEncoding.DecodeString(envelope.Ciphertext)
 if err!=nil||len(ciphertext)<16||len(ciphertext)>maxNewtSecretBytes+16{return nil,errors.New("newt payload invalid")}
 ephemeral,err:=ecdh.X25519().NewPublicKey(ephemeralBytes)
 if err!=nil{return nil,errors.New("newt ephemeral key invalid")}
 shared,err:=recipient.ECDH(ephemeral)
 if err!=nil{return nil,errors.New("newt key agreement failed")}
 defer clear(shared)
 aead,err:=newtAEAD(shared,ephemeralBytes,recipient.PublicKey().Bytes())
 if err!=nil{return nil,err}
 aad,err:=json.Marshal(scope)
 if err!=nil{return nil,err}
 plain,err:=aead.Open(nil,nonce,ciphertext,aad)
 if err!=nil{return nil,errors.New("newt envelope authentication failed")}
 return plain,nil
}
