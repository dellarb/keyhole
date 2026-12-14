package main

import(
 "bytes"
 "crypto/rand"
 "crypto/sha256"
 "crypto/subtle"
 _ "embed"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "log"
 "net"
 "net/http"
 "net/netip"
 "os"
 "path/filepath"
 "sort"
 "strconv"
 "strings"
 "sync"
 "time"
)

//go:embed ui.html
var ui []byte

type audit struct {
 Time int64 `json:"time"`
 Key string `json:"key"`
 KeyID string `json:"key_id"`
 IP string `json:"ip"`
 Action string `json:"action"`
 Entity string `json:"entity"`
 Result string `json:"result"`
}
type usage struct{ window time.Time; count int; lastWrite time.Time }
type gateway struct{
 mu sync.Mutex
 db *store
 cfg config
 upstream,token,csrf string
 http *http.Client
 usage map[string]*usage
 lastPrune time.Time
}
func randomHex(n int)(string,error){b:=make([]byte,n);_,e:=rand.Read(b);return hex.EncodeToString(b),e}
func digest(s string)string{h:=sha256.Sum256([]byte(s));return hex.EncodeToString(h[:])}
func newGateway(d *store,upstream,token string)(*gateway,error){
 c,e:=d.load();if e!=nil{return nil,e};csrf,e:=randomHex(32);if e!=nil{return nil,e}
 return &gateway{db:d,cfg:c,upstream:upstream,token:token,csrf:csrf,usage:map[string]*usage{},http:&http.Client{Timeout:10*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse},Transport:&http.Transport{MaxIdleConns:4,IdleConnTimeout:60*time.Second}}},nil
}
func source(r *http.Request)netip.Addr{
 h,_,e:=net.SplitHostPort(r.RemoteAddr);if e!=nil{return netip.Addr{}}
 a,_:=netip.ParseAddr(h);return a.Unmap()
}
func writeJSON(w http.ResponseWriter,status int,v any){
 w.Header().Set("Content-Type","application/json");w.Header().Set("Cache-Control","no-store");w.Header().Set("X-Content-Type-Options","nosniff")
 w.WriteHeader(status);_ = json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter,status int,msg string){writeJSON(w,status,map[string]string{"message":msg})}
func decode(w http.ResponseWriter,r *http.Request,dst any,strict bool)error{
 r.Body=http.MaxBytesReader(w,r.Body,512<<10)
 d:=json.NewDecoder(r.Body);d.UseNumber();if strict{d.DisallowUnknownFields()}
 if e:=d.Decode(dst);e!=nil{return e};if d.Decode(new(any))!=io.EOF{return errors.New("trailing JSON")};return nil
}
func(g *gateway) call(method,path string,body any)([]byte,error){
 var b io.Reader
 if body!=nil{v,e:=json.Marshal(body);if e!=nil{return nil,e};b=bytes.NewReader(v)}
 req,e:=http.NewRequest(method,g.upstream+path,b);if e!=nil{return nil,e}
 req.Header.Set("Authorization","Bearer "+g.token)
 if body!=nil{req.Header.Set("Content-Type","application/json")}
 res,e:=g.http.Do(req);if e!=nil{return nil,e};defer res.Body.Close()
 if res.StatusCode<200||res.StatusCode>=300{return nil,errors.New("upstream rejected request")}
 const max=16<<20
 v,e:=io.ReadAll(io.LimitReader(res.Body,max+1));if e!=nil||len(v)>max{return nil,errors.New("invalid upstream response")}
 return v,nil
}
func(g *gateway) state(entity string)(map[string]any,error){
 b,e:=g.call("GET","/states/"+entity,nil);if e!=nil{return nil,e}
 var s map[string]any;e=json.Unmarshal(b,&s)
 if e!=nil||s["entity_id"]!=entity{return nil,errors.New("invalid state")}
 return s,nil
}
func(g *gateway) states()([]map[string]any,error){
 b,e:=g.call("GET","/states",nil);if e!=nil{return nil,e}
 var s []map[string]any;e=json.Unmarshal(b,&s);return s,e
}
// Never expose arbitrary attributes or context (which may identify unrelated
// users/entities). Return a deliberately conservative, useful scalar subset.
func cleanState(s map[string]any)map[string]any{
 out:=map[string]any{}
 for _,f:=range []string{"entity_id","state","last_changed","last_updated","last_reported"}{if v,ok:=s[f].(string);ok{out[f]=v}}
 attrs:=map[string]any{}
 a,_:=s["attributes"].(map[string]any)
 for _,f:=range []string{"friendly_name","unit_of_measurement","device_class","state_class","icon","supported_features","brightness","color_temp_kelvin","temperature","current_temperature","humidity","current_humidity","percentage","current_position","current_tilt_position","volume_level","is_volume_muted","hvac_action","min","max","step"}{
  switch v:=a[f].(type){case string,float64,bool:attrs[f]=v}
 }
 out["attributes"]=attrs
 return out
}
func(g *gateway) auth(r *http.Request)(key,bool){
 a:=r.Header.Values("Authorization");if len(a)!=1||!strings.HasPrefix(a[0],"Bearer "){return key{},false}
 token:=strings.TrimPrefix(a[0],"Bearer ")
 parts:=strings.Split(token,".");if len(parts)!=2||!idRE.MatchString(parts[0])||!hashRE.MatchString(parts[1]){return key{},false}
 k,ok:=g.cfg.Keys[parts[0]];if !ok||subtle.ConstantTimeCompare([]byte(k.Hash),[]byte(digest(token)))!=1{return key{},false}
 return k,true
}
func(g *gateway) prune(now time.Time)error{
 if now.Sub(g.lastPrune)<time.Minute{return nil}
 if e:=g.db.prune(now.Add(-time.Duration(g.cfg.Retention)*24*time.Hour).Unix());e!=nil{return e}
 g.lastPrune=now;return nil
}
func(g *gateway) api(w http.ResponseWriter,r *http.Request){
 // Serialize policy decisions and upstream effects. A successful admin revoke
 // cannot race past a newly authorized call. In-flight writes may finish first.
 g.mu.Lock();defer g.mu.Unlock()
 now:=time.Now();ip:=source(r)
 if e:=g.prune(now);e!=nil{problem(w,503,"audit unavailable");return}
 k,valid:=g.auth(r)
 method:="unsupported method"
 if r.Method=="GET"||r.Method=="POST"{method=r.Method}
 a:=audit{Time:now.Unix(),Key:k.Name,KeyID:k.ID,IP:ip.String(),Action:method,Result:"pending"}
 // Never log arbitrary request paths, headers, bodies, or unknown key data.
 if valid&&len(r.URL.Path)<=256{
  if r.URL.Path=="/api/states"||r.URL.Path=="/api/services"||r.URL.Path=="/api/"{a.Action+=" "+r.URL.Path}
  if strings.HasPrefix(r.URL.Path,"/api/states/"){e:=strings.TrimPrefix(r.URL.Path,"/api/states/");if entityRE.MatchString(e){if _,ok:=k.Permissions[e];ok{a.Entity=e}}}
 }
 id,e:=g.db.startAudit(a);if e!=nil{problem(w,503,"audit unavailable");return}
 finish:=func(status int,v any,result string){
  a.Result=result
  if e:=g.db.finishAudit(id,a);e!=nil{log.Print("audit update failed");problem(w,503,"audit unavailable; an upstream operation may have completed");return}
  writeJSON(w,status,v)
 }
 deny:=func(status int,msg string){finish(status,map[string]string{"message":msg},"denied")}
 failed:=func(){finish(502,map[string]string{"message":"Home Assistant request failed"},"failed")}
 if !valid{deny(401,"invalid API key");return}
 if !ip.IsValid()||!eligible(k,ip,now){deny(403,"key unavailable or source not permitted");return}
 u:=g.usage[k.ID];if u==nil{u=&usage{};g.usage[k.ID]=u}
 if u.window.IsZero()||now.Sub(u.window)>=time.Minute{u.window=now;u.count=0}
 if k.Rate>0&&u.count>=k.Rate{deny(429,"rate limit");return}
 u.count++
 if r.URL.RawPath!=""||r.URL.RawQuery!=""||r.URL.ForceQuery{deny(403,"unsupported URL");return}
 path:=r.URL.Path
 switch{
 case r.Method=="GET"&&path=="/api/":
  if _,e:=g.call("GET","/",nil);e!=nil{failed();return}
  finish(200,map[string]string{"message":"API running."},"allowed")
 case r.Method=="GET"&&path=="/api/states":
  states,e:=g.states();if e!=nil{failed();return}
  out:=make([]map[string]any,0)
  for _,s:=range states{entity,_:=s["entity_id"].(string);if permits(k,entity,"read"){out=append(out,cleanState(s))}}
  finish(200,out,"allowed")
 case r.Method=="GET"&&strings.HasPrefix(path,"/api/states/"):
  entity:=strings.TrimPrefix(path,"/api/states/")
  if !entityRE.MatchString(entity)||!permits(k,entity,"read"){deny(403,"entity not permitted");return}
  a.Entity=entity
  s,e:=g.state(entity);if e!=nil{failed();return}
  finish(200,cleanState(s),"allowed")
 case r.Method=="GET"&&path=="/api/services":
  finish(200,discover(k),"allowed")
 case r.Method=="POST"&&strings.HasPrefix(path,"/api/services/"):
  parts:=strings.Split(strings.TrimPrefix(path,"/api/services/"),"/")
  if len(parts)!=2{deny(403,"unsupported service");return}
  svc:=parts[0]+"."+parts[1]
  if _,ok:=catalogue[svc];!ok{deny(403,"unsupported service");return}
  a.Action=svc
  var body map[string]any
  if decode(w,r,&body,false)!=nil{deny(400,"invalid JSON");return}
  entity,e:=validateAction(k,svc,body)
  if e!=nil{deny(403,e.Error());return}
  a.Entity=entity
  if k.Cooldown>0&&!u.lastWrite.IsZero()&&now.Sub(u.lastWrite)<time.Duration(k.Cooldown)*time.Second{deny(429,"write cooldown");return}
  s,e:=g.state(entity);if e!=nil{failed();return}
  if grouped(s){deny(403,"group or aggregate entity");return}
  if domainOf(entity)=="media_player"{
   allowed,e:=g.mediaWriteAllowed();if e!=nil{failed();return}
   if !allowed[entity]{deny(403,"media group or unverified media entity");return}
  }
  // Persist the authorized target before the upstream side effect.
  if e=g.db.finishAudit(id,a);e!=nil{problem(w,503,"audit unavailable");return}
  u.lastWrite=time.Now()
  if _,e=g.call("POST","/services/"+parts[0]+"/"+parts[1],body);e!=nil{failed();return}
  // HA service results may include unrelated states. Do not forward them.
  finish(200,[]any{},"allowed")
 default:deny(403,"endpoint not permitted")
 }
}
func discover(k key)[]map[string]any{
 domains:=map[string]map[string]any{}
 for e:=range k.Permissions{
  for s,fields:=range catalogue{
   if !permits(k,e,s){continue}
   p:=strings.SplitN(s,".",2)
   if domains[p[0]]==nil{domains[p[0]]=map[string]any{}}
   fm:=map[string]any{}
   for f:=range fields{fm[f]=map[string]any{"description":"Supported by Keyhole"}}
   domains[p[0]][p[1]]=map[string]any{"fields":fm,"description":"Scoped by Keyhole; explicit entity_id required"}
  }
 }
 out:=make([]map[string]any,0)
 names:=make([]string,0,len(domains));for d:=range domains{names=append(names,d)};sort.Strings(names)
 for _,d:=range names{out=append(out,map[string]any{"domain":d,"services":domains[d]})}
 return out
}
func(g *gateway) admin(w http.ResponseWriter,r *http.Request){
 // The only admin listener is unexposed, and only Supervisor may access it.
 if source(r).String()!="172.30.32.2"{problem(w,403,"Ingress only");return}
 w.Header().Set("Cache-Control","no-store")
 w.Header().Set("X-Content-Type-Options","nosniff")
 w.Header().Set("Referrer-Policy","no-referrer")
 if r.URL.Path=="/"&&r.Method=="GET"{
  w.Header().Set("Content-Type","text/html; charset=utf-8")
  w.Header().Set("Content-Security-Policy","default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'")
  _,_=w.Write(ui);return
 }
 g.mu.Lock();defer g.mu.Unlock()
 if r.Method!="GET"&&subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Keyhole-CSRF")),[]byte(g.csrf))!=1{problem(w,403,"invalid admin request");return}
 switch{
 case r.URL.Path=="/manage"&&r.Method=="GET":
  keys:=make([]key,0,len(g.cfg.Keys))
  for _,k:=range g.cfg.Keys{k.Hash="";keys=append(keys,k)}
  sort.Slice(keys,func(i,j int)bool{return keys[i].Name<keys[j].Name})
  svcs:=make([]string,0,len(catalogue));for s:=range catalogue{svcs=append(svcs,s)};sort.Strings(svcs)
  writeJSON(w,200,map[string]any{"keys":keys,"csrf":g.csrf,"retention":g.cfg.Retention,"services":svcs})
 case r.URL.Path=="/entities"&&r.Method=="GET":
  states,e:=g.states();if e!=nil{problem(w,502,"Home Assistant unavailable");return}
  out:=make([]map[string]any,0)
  var mediaAllowed map[string]bool
  for _,s:=range states{
   if e,ok:=s["entity_id"].(string);ok&&domainOf(e)=="media_player"{
    mediaAllowed,_=g.mediaWriteAllowed();break
   }
  }
  for _,s:=range states{
   if e,ok:=s["entity_id"].(string);ok&&entityRE.MatchString(e){
    v:=cleanState(s);v["group"]=grouped(s)||(domainOf(e)=="media_player"&&!mediaAllowed[e]);out=append(out,v)
   }
  };writeJSON(w,200,out)
 case r.URL.Path=="/audit"&&r.Method=="GET":
  if e:=g.prune(time.Now());e!=nil{problem(w,503,"database unavailable");return}
  before,_:=strconv.ParseInt(r.URL.Query().Get("before"),10,64)
  a,e:=g.db.auditRows(before);if e!=nil{problem(w,503,"audit unavailable");return};writeJSON(w,200,a)
 case r.URL.Path=="/settings"&&r.Method=="POST":
  var v struct{Retention int `json:"retention"`}
  if decode(w,r,&v,true)!=nil||v.Retention<1||v.Retention>3650{problem(w,400,"retention must be 1–3650 days");return}
  c:=g.cfg;c.Retention=v.Retention
  if g.db.save(c)!=nil{problem(w,503,"database unavailable");return};g.cfg=c;g.lastPrune=time.Time{}
  writeJSON(w,200,map[string]bool{"ok":true})
 case r.URL.Path=="/keys"&&r.Method=="POST":
  var k key
  if decode(w,r,&k,true)!=nil{problem(w,400,"invalid key");return}
  creating:=k.ID==""
  secret:=""
  if creating{
   if len(g.cfg.Keys)>=1000{problem(w,400,"key limit");return}
   var e error;k.ID,e=randomHex(16);if e!=nil{problem(w,500,"randomness unavailable");return}
   s,e:=randomHex(32);if e!=nil{problem(w,500,"randomness unavailable");return};secret=k.ID+"."+s;k.Hash=digest(secret)
  }else{
   old,ok:=g.cfg.Keys[k.ID];if !ok{problem(w,404,"key not found");return};k.Hash=old.Hash
  }
  if e:=validateKey(k);e!=nil{problem(w,400,e.Error());return}
  c:=g.copyConfig();c.Keys[k.ID]=k
  if g.db.save(c)!=nil{problem(w,503,"database unavailable");return};g.cfg=c
  k.Hash="";writeJSON(w,200,map[string]any{"key":k,"secret":secret})
 case r.URL.Path=="/rotate"&&r.Method=="POST",r.URL.Path=="/delete"&&r.Method=="POST":
  var v struct{ID string `json:"id"`}
  if decode(w,r,&v,true)!=nil||!idRE.MatchString(v.ID){problem(w,400,"invalid key");return}
  c:=g.copyConfig();k,ok:=c.Keys[v.ID];if !ok{problem(w,404,"key not found");return}
  secret:=""
  if r.URL.Path=="/delete"{delete(c.Keys,v.ID)}else{
   s,e:=randomHex(32);if e!=nil{problem(w,500,"randomness unavailable");return};secret=k.ID+"."+s;k.Hash=digest(secret);c.Keys[k.ID]=k
  }
  if g.db.save(c)!=nil{problem(w,503,"database unavailable");return};g.cfg=c
  if r.URL.Path=="/delete"{delete(g.usage,v.ID)}
  writeJSON(w,200,map[string]string{"secret":secret})
 default:problem(w,404,"not found")
 }
}
func(g *gateway)copyConfig()config{
 c:=g.cfg;c.Keys=make(map[string]key,len(g.cfg.Keys));for id,k:=range g.cfg.Keys{c.Keys[id]=k};return c
}
func main(){
 token:=os.Getenv("SUPERVISOR_TOKEN");if token==""{log.Fatal("SUPERVISOR_TOKEN is required; run as a Home Assistant add-on")}
 if e:=os.MkdirAll("/data",0700);e!=nil{log.Fatal(e)}
 path:=filepath.Join("/data","keyhole.sqlite")
 // Keep policy and audit database private even if data directory already exists.
 f,e:=os.OpenFile(path,os.O_CREATE|os.O_RDWR,0600);if e!=nil{log.Fatal(e)};f.Close()
 if e=os.Chmod(path,0600);e!=nil{log.Fatal(e)}
 d,e:=openStore(path);if e!=nil{log.Fatal(e)};defer d.close()
 g,e:=newGateway(d,"http://supervisor/core/api",token);if e!=nil{log.Fatal(e)}
 server:=func(addr string,h http.HandlerFunc)*http.Server{return &http.Server{Addr:addr,Handler:h,ReadHeaderTimeout:5*time.Second,ReadTimeout:15*time.Second,WriteTimeout:45*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:16<<10}}
 log.Print("Keyhole: scoped API on 8765; administration via Ingress only")
 go func(){log.Fatal(server(":8099",g.admin).ListenAndServe())}()
 // Periodic pruning also runs when no clients are calling.
 go func(){for range time.NewTicker(time.Minute).C{g.mu.Lock();if e:=g.prune(time.Now());e!=nil{log.Print("audit retention failed")};g.mu.Unlock()}}()
 log.Fatal(fmt.Errorf("API server: %w",server(":8765",g.api).ListenAndServe()))
}
