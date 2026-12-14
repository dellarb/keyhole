package main

import(
 "encoding/json"
 "errors"
 "math"
 "regexp"
 "strings"
 "net/netip"
 "time"
)

type permission struct {
 Read bool `json:"read"`
 Write bool `json:"write"`
 Services []string `json:"services"`
}
type key struct {
 ID string `json:"id"`
 Name string `json:"name"`
 Hash string `json:"hash,omitempty"`
 Enabled bool `json:"enabled"`
 Expires int64 `json:"expires"`
 CIDRs []string `json:"cidrs"`
 Rate int `json:"rate"`
 Cooldown int `json:"cooldown"`
 Permissions map[string]permission `json:"permissions"`
}
type config struct {
 Keys map[string]key `json:"keys"`
 Retention int `json:"retention"`
}
var entityRE=regexp.MustCompile("^[a-z0-9_]+\\.[a-z0-9_]+$")
var idRE=regexp.MustCompile("^[a-f0-9]{32}$")
var hashRE=regexp.MustCompile("^[a-f0-9]{64}$")
type rule struct { min,max float64; kind string }
type spec map[string]rule
var catalogue=map[string]spec{}
func add(domain string,actions []string,fields spec){
 for _,a:=range actions{catalogue[domain+"."+a]=fields}
}
func init(){
 empty:=spec{}
 for _,d:=range []string{"switch","input_boolean","fan","humidifier"}{add(d,[]string{"turn_on","turn_off","toggle"},empty)}
 add("light",[]string{"turn_off"},spec{"transition":{0,300,"number"}})
 add("light",[]string{"turn_on","toggle"},spec{"brightness":{0,255,"integer"},"brightness_pct":{0,100,"number"},"color_temp_kelvin":{1000,10000,"integer"},"transition":{0,300,"number"},"rgb_color":{0,255,"rgb"}})
 add("fan",[]string{"set_percentage"},spec{"percentage":{0,100,"integer"}})
 add("fan",[]string{"oscillate"},spec{"oscillating":{0,0,"bool"}})
 add("cover",[]string{"open_cover","close_cover","stop_cover","open_cover_tilt","close_cover_tilt","stop_cover_tilt"},empty)
 add("cover",[]string{"set_cover_position"},spec{"position":{0,100,"integer"}})
 add("cover",[]string{"set_cover_tilt_position"},spec{"tilt_position":{0,100,"integer"}})
 add("climate",[]string{"turn_on","turn_off"},empty)
 add("climate",[]string{"set_temperature"},spec{"temperature":{-100,150,"number"},"target_temp_high":{-100,150,"number"},"target_temp_low":{-100,150,"number"},"hvac_mode":{0,0,"string"}})
 for _,a:=range []string{"hvac_mode","fan_mode","swing_mode","preset_mode"}{add("climate",[]string{"set_"+a},spec{a:{0,0,"string"}})}
 add("number",[]string{"set_value"},spec{"value":{-1e12,1e12,"number"}})
 add("input_number",[]string{"set_value"},spec{"value":{-1e12,1e12,"number"}})
 for _,d:=range []string{"select","input_select"}{add(d,[]string{"select_option"},spec{"option":{0,0,"string"}})}
 add("humidifier",[]string{"set_humidity"},spec{"humidity":{0,100,"number"}})
 add("media_player",[]string{"turn_on","turn_off","media_play","media_pause","media_stop","volume_up","volume_down"},empty)
 add("media_player",[]string{"volume_set"},spec{"volume_level":{0,1,"number"}})
 add("media_player",[]string{"volume_mute"},spec{"is_volume_muted":{0,0,"bool"}})
 add("lock",[]string{"lock","unlock"},empty)
}
func domainOf(e string)string{return strings.SplitN(e,".",2)[0]}
func permits(k key,entity,service string)bool{
 p,ok:=k.Permissions[entity];if !ok{return false}
 if service=="read"{return p.Read}
 if _,ok=catalogue[service];!ok||domainOf(entity)!=domainOf(service){return false}
 if p.Write{return true}
 for _,s:=range p.Services{if s==service{return true}}
 return false
}
func validateKey(k key)error{
 if !idRE.MatchString(k.ID)||!hashRE.MatchString(k.Hash)||len(strings.TrimSpace(k.Name))==0||len(k.Name)>120||k.Expires<0||k.Rate<0||k.Rate>60000||k.Cooldown<0||k.Cooldown>86400||len(k.Permissions)>2000||len(k.CIDRs)>100{return errors.New("invalid key settings")}
 for _,s:=range k.CIDRs{
  if _,e:=netip.ParsePrefix(s);e!=nil{if _,e=netip.ParseAddr(s);e!=nil{return errors.New("invalid IP or CIDR")}}
 }
 for e,p:=range k.Permissions{
  if !entityRE.MatchString(e){return errors.New("invalid entity")}
  for _,s:=range p.Services{if _,ok:=catalogue[s];!ok||domainOf(e)!=domainOf(s){return errors.New("unsupported custom service")}}
 }
 return nil
}
func eligible(k key,ip netip.Addr,now time.Time)bool{
 if !k.Enabled||(k.Expires!=0&&now.Unix()>=k.Expires){return false}
 if len(k.CIDRs)==0{return true}
 for _,s:=range k.CIDRs{
  if p,e:=netip.ParsePrefix(s);e==nil&&p.Contains(ip){return true}
  if a,e:=netip.ParseAddr(s);e==nil&&a.Unmap()==ip{return true}
 }
 return false
}
func checkValue(v any,r rule)bool{
 switch r.kind{
 case "string":s,ok:=v.(string);return ok&&len(s)>0&&len(s)<=256
 case "bool":_,ok:=v.(bool);return ok
 case "rgb":
  a,ok:=v.([]any);if !ok||len(a)!=3{return false}
  for _,x:=range a{if !checkValue(x,rule{r.min,r.max,"integer"}){return false}};return true
 default:
  n,ok:=v.(json.Number);if !ok{return false};f,e:=n.Float64()
  return e==nil&&!math.IsNaN(f)&&!math.IsInf(f,0)&&f>=r.min&&f<=r.max&&(r.kind!="integer"||math.Trunc(f)==f)
 }
}
// Only a single explicit entity target; rebuild the payload from parsed data.
// Unknown fields, alternate targets, templates and global selectors are rejected.
func validateAction(k key,svc string,body map[string]any)(string,error){
 fields,ok:=catalogue[svc];if !ok{return "",errors.New("unsupported service")}
 entity,ok:=body["entity_id"].(string)
 if !ok||!entityRE.MatchString(entity)||!permits(k,entity,svc){return "",errors.New("target not permitted")}
 for f,v:=range body{
  if f=="entity_id"{continue}
  r,ok:=fields[f];if !ok||!checkValue(v,r){return entity,errors.New("unsupported parameter")}
 }
 if strings.Contains(svc,".set_")||svc=="fan.oscillate"||svc=="media_player.volume_mute"||strings.HasSuffix(svc,".select_option"){
  if len(body)<2{return entity,errors.New("parameter required")}
 }
 return entity,nil
}
// HA integrations may have indirect side effects even without these attributes.
// Block recognizable group/aggregate entities, but this is not a sandbox.
func grouped(s map[string]any)bool{
 a,_:=s["attributes"].(map[string]any)
 for _,f:=range []string{"entity_id","entity_ids","group_members","members","grouped_entities","member_entities"}{if _,ok:=a[f];ok{return true}}
 if b,_:=a["is_group"].(bool);b{return true}
 return false
}
