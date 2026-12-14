package main

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

func TestMediaRegistryGate(t *testing.T) {
 g,token,_:=fixture(t)
 id:=strings.Split(token,".")[0]
 k:=g.cfg.Keys[id]
 for _,entity:=range []string{"media_player.living_room_group","media_player.speaker","media_player.unknown"} {
  k.Permissions[entity]=permission{Read:true,Write:true}
 }
 g.cfg.Keys[id]=k
 var calls int
 var result = `["media_player.speaker"]`
 var templateStatus=200
 u:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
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
 if got:=write("media_player.living_room_group");got!=403{t.Fatalf("Cast group got %d",got)}
 if got:=write("media_player.unknown");got!=403{t.Fatalf("unverified entity got %d",got)}
 if got:=write("media_player.speaker");got!=200{t.Fatalf("individual player got %d",got)}
 if got:=req(g,"GET","/api/states/media_player/living_room_group",token,"").Code;got!=200{t.Fatalf("group read got %d",got)}
 if got:=req(g,"POST","/api/template",token,`{"template":"anything"}`).Code;got!=403{t.Fatalf("public template endpoint got %d",got)}
 r:=httptest.NewRequest("GET","/entities",nil);r.RemoteAddr="172.30.32.2:12345";w:=httptest.NewRecorder();g.admin(w,r)
 var entities []map[string]any
 if e:=json.Unmarshal(w.Body.Bytes(),&entities);w.Code!=200||e!=nil||len(entities)!=2||entities[0]["group"]!=true||entities[1]["group"]!=false{t.Fatalf("admin group flags: %d %s",w.Code,w.Body.String())}
 for _,bad:=range []string{"null","{}","not json",`["switch.server"]`}{
  result=bad
  if got:=write("media_player.speaker");got!=502{t.Fatalf("malformed metadata got %d",got)}
 }
 templateStatus=503
 if got:=write("media_player.speaker");got!=502{t.Fatalf("metadata failure got %d",got)}
 templateStatus=200;result="[]"
 if got:=write("media_player.speaker");got!=403{t.Fatalf("changed registry got %d",got)}
 if calls!=1{t.Fatalf("unexpected upstream writes: %d",calls)}
}
