package main

import(
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func fixture(t *testing.T)(*gateway,string,*int){
 t.Helper()
 calls:=0
 upstream:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Header.Get("Authorization")!="Bearer upstream-secret"{t.Error("wrong upstream credential")}
  w.Header().Set("Content-Type","application/json")
  switch r.URL.Path{
  case "/api/":w.Write([]byte("{}"))
  case "/api/states":w.Write([]byte("[{\"entity_id\":\"switch.server\",\"state\":\"on\",\"attributes\":{\"entity_id_secret\":\"secret\",\"friendly_name\":\"Server\"}},{\"entity_id\":\"switch.other\",\"state\":\"on\"}]"))
  case "/api/states/switch.server":w.Write([]byte("{\"entity_id\":\"switch.server\",\"state\":\"on\",\"attributes\":{\"friendly_name\":\"Server\",\"other_secret\":\"secret\"},\"context\":{\"user_id\":\"hidden\"}}"))
  case "/api/states/switch.group":w.Write([]byte("{\"entity_id\":\"switch.group\",\"attributes\":{\"entity_id\":[\"switch.other\"]}}"))
  case "/api/services/switch/turn_off":
   calls++
   var body map[string]any
   if e:=json.NewDecoder(r.Body).Decode(&body);e!=nil||body["entity_id"]!="switch.server"||len(body)!=1{t.Error("unexpected payload")}
   w.Write([]byte("[{\"entity_id\":\"switch.other\",\"state\":\"on\"}]"))
  default:t.Errorf("unexpected upstream request: %s",r.URL.Path);w.WriteHeader(404)
  }
 }))
 t.Cleanup(upstream.Close)
 d,e:=openStore(filepath.Join(t.TempDir(),"test.sqlite"));if e!=nil{t.Fatal(e)};t.Cleanup(d.close)
 g,e:=newGateway(d,upstream.URL+"/api","upstream-secret");if e!=nil{t.Fatal(e)}
 id:=strings.Repeat("a",32);token:=id+"."+strings.Repeat("b",64)
 k:=key{ID:id,Hash:digest(token),Name:"test",Enabled:true,Permissions:map[string]permission{"switch.server":{Read:true,Services:[]string{"switch.turn_off"}},"switch.group":{Write:true}}}
 g.cfg.Keys[id]=k;if e=d.save(g.cfg);e!=nil{t.Fatal(e)}
 return g,token,&calls
}
func req(g *gateway,method,path,token,body string)*httptest.ResponseRecorder{
 r:=httptest.NewRequest(method,path,strings.NewReader(body))
 r.RemoteAddr="192.168.1.10:12345"
 if token!=""{r.Header.Set("Authorization","Bearer "+token)}
 w:=httptest.NewRecorder();g.api(w,r);return w
}
func TestScope(t *testing.T){
 g,token,calls:=fixture(t)
 tests:=[]struct{method,path,token,body string;want int}{
  {"GET","/api/states","","",401},
  {"GET","/api/states",token,"",200},
  {"GET","/api/states/switch.server",token,"",200},
  {"GET","/api/states/switch.other",token,"",403},
  {"GET","/api/states/switch.group",token,"",403},
  {"GET","/api/services",token,"",200},
  {"GET","/api/history/period",token,"",403},
  {"GET","/api/states?foo=1",token,"",403},
  {"GET","/api/states/switch%2eserver",token,"",403},
  {"POST","/api/services/switch/turn_on",token,"{\"entity_id\":\"switch.server\"}",403},
  {"POST","/api/services/switch/turn_off",token,"{\"entity_id\":\"switch.other\"}",403},
  {"POST","/api/services/switch/turn_off",token,"{\"entity_id\":[\"switch.server\",\"switch.other\"]}",403},
  {"POST","/api/services/switch/turn_off",token,"{\"entity_id\":\"switch.server\",\"area_id\":\"all\"}",403},
  {"POST","/api/services/switch/turn_off",token,"{\"entity_id\":\"switch.server\",\"device_id\":\"x\"}",403},
  {"POST","/api/services/switch/turn_off",token,"{\"entity_id\":\"switch.group\"}",403},
  {"POST","/api/services/switch/turn_off",token,"{\"entity_id\":\"switch.server\"} {}",400},
  {"POST","/api/services/homeassistant/turn_off",token,"{\"entity_id\":\"switch.server\"}",403},
  {"POST","/api/services/switch/turn_off?return_response",token,"{\"entity_id\":\"switch.server\"}",403},
  {"POST","/api/services/switch/turn_off",token,"{\"entity_id\":\"switch.server\"}",200},
 }
 for _,tt:=range tests{
  w:=req(g,tt.method,tt.path,tt.token,tt.body)
  if w.Code!=tt.want{t.Errorf("%s %s got %d want %d: %s",tt.method,tt.path,w.Code,tt.want,w.Body.String())}
  for _,bad:=range []string{"switch.other","upstream-secret","other_secret","entity_id_secret","hidden"}{if strings.Contains(w.Body.String(),bad){t.Errorf("response leaked %s",bad)}}
 }
 if *calls!=1{t.Fatalf("upstream action count %d",*calls)}
 rows,e:=g.db.auditRows(0);if e!=nil||len(rows)!=len(tests){t.Fatalf("audit rows %d: %v",len(rows),e)}
}
func TestRateAndRevocation(t *testing.T){
 g,token,_:=fixture(t);id:=strings.Split(token,".")[0];k:=g.cfg.Keys[id]
 k.CIDRs=[]string{"192.168.1.0/24"};k.Rate=1;g.cfg.Keys[id]=k
 if w:=req(g,"GET","/api/states",token,"");w.Code!=200{t.Fatal(w.Code)}
 if w:=req(g,"GET","/api/states",token,"");w.Code!=429{t.Fatal(w.Code)}
 k.Enabled=false;g.cfg.Keys[id]=k;if w:=req(g,"GET","/api/states",token,"");w.Code!=403{t.Fatal(w.Code)}
 k.Enabled=true;k.Expires=time.Now().Unix()-1;g.cfg.Keys[id]=k;if w:=req(g,"GET","/api/states",token,"");w.Code!=403{t.Fatal(w.Code)}
 k.Expires=0;k.CIDRs=[]string{"10.0.0.0/8"};g.cfg.Keys[id]=k
 r:=httptest.NewRequest("GET","/api/states",nil);r.RemoteAddr="192.168.1.10:12345";r.Header.Set("Authorization","Bearer "+token);r.Header.Set("X-Forwarded-For","10.0.0.1")
 w:=httptest.NewRecorder();g.api(w,r);if w.Code!=403{t.Fatal(w.Code)}
}
func TestCooldown(t *testing.T){
 g,token,calls:=fixture(t);id:=strings.Split(token,".")[0];k:=g.cfg.Keys[id];k.Cooldown=60;g.cfg.Keys[id]=k
 for _,want:=range []int{200,429}{if w:=req(g,"POST","/api/services/switch/turn_off",token,"{\"entity_id\":\"switch.server\"}");w.Code!=want{t.Fatal(w.Code)}}
 if *calls!=1{t.Fatal("cooldown bypass")}
}
func TestIngressAndAdmin(t *testing.T){
 g,token,_:=fixture(t)
 admin:=func(ip,method,path,body,csrf string)*httptest.ResponseRecorder{
  r:=httptest.NewRequest(method,path,strings.NewReader(body));r.RemoteAddr=ip+":12345";r.Header.Set("X-Keyhole-CSRF",csrf)
  w:=httptest.NewRecorder();g.admin(w,r);return w
 }
 if w:=admin("192.168.1.10","GET","/manage","","");w.Code!=403{t.Fatal(w.Code)}
 if w:=admin("172.30.32.2","GET","/manage","","");w.Code!=200||strings.Contains(w.Body.String(),digest(token)){t.Fatal("manage leaked hash or failed")}
 if w:=admin("172.30.32.2","POST","/delete","{}","");w.Code!=403{t.Fatal(w.Code)}
 id:=strings.Split(token,".")[0]
 w:=admin("172.30.32.2","POST","/rotate","{\"id\":\""+id+"\"}",g.csrf)
 if w.Code!=200{t.Fatal(w.Body.String())};var v map[string]string;json.Unmarshal(w.Body.Bytes(),&v)
 if w=req(g,"GET","/api/states",token,"");w.Code!=401{t.Fatal(w.Code)}
 if w=req(g,"GET","/api/states",v["secret"],"");w.Code!=200{t.Fatal(w.Code)}
 if w=admin("172.30.32.2","POST","/delete","{\"id\":\""+id+"\"}",g.csrf);w.Code!=200{t.Fatal(w.Code)}
 if w=req(g,"GET","/api/states",v["secret"],"");w.Code!=401{t.Fatal(w.Code)}
 c,e:=g.db.load();if e!=nil||len(c.Keys)!=0{t.Fatal("delete not persisted")}
}
func TestRicherParameters(t *testing.T){
 k:=key{Permissions:map[string]permission{"light.one":{Write:true},"climate.one":{Write:true}}}
 if _,e:=validateAction(k,"light.turn_on",map[string]any{"entity_id":"light.one","brightness":json.Number("128")});e!=nil{t.Fatal(e)}
 for _,b:=range []map[string]any{
  {"entity_id":"light.one","brightness":json.Number("256")},
  {"entity_id":"light.one","brightness":json.Number("1.5")},
  {"entity_id":"light.one","effect":"arbitrary"},
  {"entity_id":"light.one","rgb_color":[]any{json.Number("0"),json.Number("0"),"x"}},
  {"entity_id":"climate.one","temperature":map[string]any{"entity_id":"climate.other"}},
 }{
  svc:="light.turn_on";if b["entity_id"]=="climate.one"{svc="climate.set_temperature"}
  if _,e:=validateAction(k,svc,b);e==nil{t.Fatal("bad parameter accepted")}
 }
}
