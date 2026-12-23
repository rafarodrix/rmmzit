package proto

import (
 "bytes"
 "encoding/json"
 "testing"
)

func TestNewtHelloOptionalKeyBackwardsCompatible(t *testing.T) {
 legacy,err:=json.Marshal(Hello{Protocol:Version,AgentVersion:"0.27.0"})
 if err!=nil {t.Fatal(err)}
 if bytes.Contains(legacy,[]byte("newt_recipient_public_key")) {t.Fatal("legacy hello gained a key")}
 var old Hello
 if err:=json.Unmarshal([]byte(`{"protocol":1,"agent_version":"0.26.0","hostname":"server"}`),&old);err!=nil {t.Fatal(err)}
 if len(old.NewtRecipientPublicKey)!=0 {t.Fatal("legacy hello must have no Newt key")}

 // The optional payload is public-only; no Newt secret or automatic
 // enrollment capability is announced in Hello.
 withKey,err:=json.Marshal(Hello{Protocol:Version,NewtRecipientPublicKey:bytes.Repeat([]byte{0x31},32)})
 if err!=nil {t.Fatal(err)}
 if !bytes.Contains(withKey,[]byte("newt_recipient_public_key")) {t.Fatal("missing public key field")}
 if bytes.Contains(withKey,[]byte("newt.enroll.v1")) {t.Fatal("capability must remain disabled")}
}
