package main

import (
 "encoding/json"
 "errors"
 "strings"
)

// Fixed, server-owned template. Never interpolate caller data. HA Cast
// entities store their discovery model in the device registry even when
// the state has no group membership attribute. No client template endpoint.
const mediaCheckTemplate = `{%- set cast = integration_entities('cast') -%}
{%- set groups = integration_entities('group') -%}
{%- set universal = integration_entities('universal') -%}
{%- set ns = namespace(allowed=[]) -%}
{%- for s in states.media_player -%}
  {%- set model = device_attr(s.entity_id, 'model') | default('', true) | string | lower | trim -%}
  {%- if s.entity_id not in groups and s.entity_id not in universal and model != 'google cast group' and not (s.entity_id in cast and (not model or model in ['unknown', 'none', 'unavailable'] or 'group' in model)) -%}
    {%- set ns.allowed = ns.allowed + [s.entity_id] -%}
  {%- endif -%}
{%- endfor -%}
{{ ns.allowed | to_json }}`

// Missing, malformed or failed checks never authorize media writes. No
// caching: registry changes must take effect on the next write.
func (g *gateway) mediaWriteAllowed() (map[string]bool, error) {
 b, err := g.call("POST", "/template", map[string]string{"template": mediaCheckTemplate})
 if err != nil { return nil, err }
 var ids []string
 if err = json.Unmarshal(b, &ids); err != nil || ids == nil { return nil, errors.New("invalid media registry check") }
 allowed := make(map[string]bool, len(ids))
 for _, id := range ids {
  if !entityRE.MatchString(id) || !strings.HasPrefix(id, "media_player.") { return nil, errors.New("invalid media registry entity") }
  allowed[id] = true
 }
 return allowed, nil
}
