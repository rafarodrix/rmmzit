package proto

import (
 "bytes"
 "crypto/ecdh"
 "testing"
 "time"
)

func TestNewtSealedEnvelope(t *testing.T) {
 now:=time.Date(2026,12,23,12,0,0,0,time.UTC)
 recipient,err:=NewtGenerateRecipientKey()
 if err!=nil {t.Fatal(err)}
 other,err:=NewtGenerateRecipientKey()
 if err!=nil {t.Fatal(err)}
 scope:=NewtSealScope{OperationID:"op-1",SiteID:4,DeviceID:7,AgentID:"agent-7",ExpiresAt:now.Add(2*time.Minute)}
 secret:=[]byte("newt-secret-test-private")
 envelope,err:=SealNewtSecret(recipient.PublicKey().Bytes(),scope,secret,now)
 if err!=nil {t.Fatal(err)}
 if bytes.Contains([]byte(envelope.Ciphertext),secret) {t.Fatal("ciphertext exposed plaintext")}
 opened,err:=OpenNewtSecret(recipient,scope,envelope,now.Add(time.Second))
 if err!=nil {t.Fatal(err)}
 if !bytes.Equal(opened,secret) {t.Fatal("plaintext mismatch")}
 clear(opened)
 tests:=[]struct{name string;recipient *ecdh.PrivateKey;scope NewtSealScope;env NewtSealedEnvelope;now time.Time}{
  {"wrong-recipient",other,scope,envelope,now},
  {"wrong-device",recipient,func()NewtSealScope{s:=scope;s.DeviceID++;return s}(),envelope,now},
  {"wrong-site",recipient,func()NewtSealScope{s:=scope;s.SiteID++;return s}(),envelope,now},
  {"wrong-operation",recipient,func()NewtSealScope{s:=scope;s.OperationID="another";return s}(),envelope,now},
  {"wrong-agent",recipient,func()NewtSealScope{s:=scope;s.AgentID="different";return s}(),envelope,now},
  {"expired",recipient,scope,envelope,scope.ExpiresAt},
  {"bad-version",recipient,scope,func()NewtSealedEnvelope{e:=envelope;e.Version=2;return e}(),now},
  {"bad-nonce",recipient,scope,func()NewtSealedEnvelope{e:=envelope;e.Nonce="AAAA";return e}(),now},
  {"tampered-ciphertext",recipient,scope,func()NewtSealedEnvelope{e:=envelope;e.Ciphertext="AAAA";return e}(),now},
 }
 for _,tt:=range tests {t.Run(tt.name,func(t *testing.T){
  output,err:=OpenNewtSecret(tt.recipient,tt.scope,tt.env,tt.now)
  if err==nil {clear(output);t.Fatal("invalid envelope accepted")}
 })}
}

func TestNewtSecretEnvelopeLimits(t *testing.T) {
 recipient,_:=NewtGenerateRecipientKey()
 now:=time.Now().UTC()
 scope:=NewtSealScope{OperationID:"op",SiteID:1,DeviceID:1,AgentID:"agent",ExpiresAt:now.Add(time.Minute)}
 for _,secret:=range [][]byte{nil,make([]byte,maxNewtSecretBytes+1)} {
  if _,err:=SealNewtSecret(recipient.PublicKey().Bytes(),scope,secret,now);err==nil {t.Fatal("invalid length accepted")}
 }
 scope.ExpiresAt=now.Add(15*time.Minute)
 if _,err:=SealNewtSecret(recipient.PublicKey().Bytes(),scope,[]byte("ok"),now);err==nil {t.Fatal("long TTL accepted")}
}
