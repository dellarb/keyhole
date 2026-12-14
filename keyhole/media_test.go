package main

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "sync"
)

func TestMediaRegistryGate(t *testing.T) {
 g,_,_:=fixture(t)
 // Create a fresh key through the same persisted admin path used by the UI.
 // Do not mutate the fixture's existing switch-only key.
 grants:=map[string]permission{
  "media_player.living_room_group":{Read:true,Write:true},
  "media_player.speaker":{Read:true,Write:true},
  "media_player.unknown":{Read:true,Write:true},
  "media_player.read_only":{Read:true},
  "media_player.write_only":{Write:true},
 }
 payload,err:=json.Marshal(key{Name:"media regression",Enabled:true,Permissions:grants})
 if err!=nil{t.Fatal(err)}
 create:=httptest.NewRequest("POST","/keys",strings.NewReader(string(payload)))
 create.RemoteAddr="172.30.32.2:12345"
 create.Header.Set("X-Keyhole-CSRF",g.csrf)
 created:=httptest.NewRecorder()
 g.admin(created,create)
 if created.Code!=200{t.Fatalf("create key: %d %s",created.Code,created.Body.String())}
 var response struct{ Key key; Secret string }
 if err=json.Unmarshal(created.Body.Bytes(),&response);err!=nil||response.Secret==""{t.Fatal("invalid key creation response")}
 token:=response.Secret
 stored,err:=g.db.load()
 if err!=nil{t.Fatal(err)}
 for entity,want:=range grants{
  got,ok:=stored.Keys[response.Key.ID].Permissions[entity]
  if !ok||got.Read!=want.Read||got.Write!=want.Write{t.Fatalf("persisted grant mismatch for %s",entity)}
 }
 var mu sync.Mutex
 var calls int
 var result = `["media_player.speaker"]`
 var templateStatus=200
 u:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  mu.Lock();defer mu.Unlock()
  if r.Header.Get("Authorization")!="Bearer upstream-secret"{t.Error("wrong upstream credential")}
  switch {
  case r.URL.Path=="/api/template":
   var b map[string]string
   if err:=json.NewDecoder(r.Body).Decode(&b);err!=nil||len(b)!=1||b["template"]!=mediaCheckTemplate{t.Error("unexpected template")}
   w.WriteHeader(templateStatus);w.Write([]byte(result))
  case strings.HasPrefix(r.URL.Path,"/api/states/"):
   e:=strings.TrimPrefix(r.URL.Path,"/api/states/")
   // No membership attributes: reproduces Cast group state.
   json.NewEncoder(w).Encode(map[string]any{"entity_id":e,"state":"idle","attributes":map[string]any{}})
  case r.URL.Path=="/api/states":
   w.Write([]byte(`[{"entity_id":"media_player.living_room_group","state":"idle","attributes":{}},{"entity_id":"media_player.speaker","state":"idle","attributes":{}}]`))
  case r.URL.Path=="/api/services/media_player/volume_set":
   calls++
   var b map[string]any
   if e:=json.NewDecoder(r.Body).Decode(&b);e!=nil||b["entity_id"]!="media_player.speaker"{t.Error("unexpected upstream target")}
   w.Write([]byte("[]"))
  default:t.Errorf("unexpected upstream request %s",r.URL.Path);w.WriteHeader(404)
  }
 }))
 defer u.Close()
 g.upstream=u.URL+"/api"
 write:=func(entity string)int{return req(g,"POST","/api/services/media_player/volume_set",token,`{"entity_id":"`+entity+`","volume_level":0.5}`).Code}
 checkRead:=func(entity string,want int){
  t.Helper()
  w:=req(g,"GET","/api/states/"+entity,token,"")
  if w.Code!=want{t.Fatalf("read %s: got %d want %d, body %s",entity,w.Code,want,w.Body.String())}
  if want==200{
   var state map[string]any
   if err:=json.Unmarshal(w.Body.Bytes(),&state);err!=nil||state["entity_id"]!=entity{t.Fatalf("wrong read response for %s",entity)}
  }
 }
 checkRead("media_player.living_room_group",200)
 checkRead("media_player.read_only",200)
 checkRead("media_player.write_only",403)
 checkRead("media_player.not_granted",403)
 if got:=write("media_player.living_room_group");got!=403{t.Fatalf("Cast group got %d",got)}
 if got:=write("media_player.unknown");got!=403{t.Fatalf("unverified entity got %d",got)}
 if got:=write("media_player.speaker");got!=200{t.Fatalf("individual player got %d",got)}
 checkRead("media_player.living_room_group",200)
 if got:=req(g,"POST","/api/template",token,`{"template":"anything"}`).Code;got!=403{t.Fatalf("public template endpoint got %d",got)}
 r:=httptest.NewRequest("GET","/entities",nil);r.RemoteAddr="172.30.32.2:12345";w:=httptest.NewRecorder();g.admin(w,r)
 var entities []map[string]any
 if e:=json.Unmarshal(w.Body.Bytes(),&entities);w.Code!=200||e!=nil||len(entities)!=2||entities[0]["group"]!=true||entities[1]["group"]!=false{t.Fatalf("admin group flags: %d %s",w.Code,w.Body.String())}
 for _,bad:=range []string{"null","{}","not json",`["switch.server"]`}{
  mu.Lock();result=bad;mu.Unlock()
  if got:=write("media_player.speaker");got!=502{t.Fatalf("malformed metadata got %d",got)}
 }
 mu.Lock();templateStatus=503;mu.Unlock()
 if got:=write("media_player.speaker");got!=502{t.Fatalf("metadata failure got %d",got)}
 mu.Lock();templateStatus=200;result="[]";mu.Unlock()
 if got:=write("media_player.speaker");got!=403{t.Fatalf("changed registry got %d",got)}
 checkRead("media_player.living_room_group",200)
 mu.Lock();defer mu.Unlock()
 if calls!=1{t.Fatalf("unexpected upstream writes: %d",calls)}
}
