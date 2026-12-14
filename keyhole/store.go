package main

/*
#cgo LDFLAGS: -lsqlite3
#include <sqlite3.h>
#include <stdlib.h>
*/
import "C"

import (
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "unsafe"
)

// All database calls are serialized by gateway.mu. Values are encoded as SQL
// hex literals, never interpolated as SQL syntax.
type store struct { db *C.sqlite3 }

func openStore(path string) (*store,error) {
 var db *C.sqlite3
 s:=C.CString(path); defer C.free(unsafe.Pointer(s))
 if C.sqlite3_open_v2(s,&db,C.SQLITE_OPEN_READWRITE|C.SQLITE_OPEN_CREATE,nil)!=C.SQLITE_OK {
  if db!=nil { C.sqlite3_close(db) }
  return nil,errors.New("open database failed")
 }
 d:=&store{db}
 if err:=d.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, value TEXT NOT NULL); CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);");err!=nil{d.close();return nil,err}
 return d,nil
}
func (d *store) close(){ C.sqlite3_close(d.db) }
func (d *store) exec(q string) error {
 s:=C.CString(q);defer C.free(unsafe.Pointer(s))
 if C.sqlite3_exec(d.db,s,nil,nil,nil)!=C.SQLITE_OK{return errors.New("database write failed")}
 return nil
}
func (d *store) rows(q string)([][]byte,error){
 s:=C.CString(q);defer C.free(unsafe.Pointer(s))
 var stmt *C.sqlite3_stmt
 if C.sqlite3_prepare_v2(d.db,s,-1,&stmt,nil)!=C.SQLITE_OK{return nil,errors.New("database query failed")}
 defer C.sqlite3_finalize(stmt)
 var result [][]byte
 for {
  switch C.sqlite3_step(stmt){
  case C.SQLITE_DONE:return result,nil
  case C.SQLITE_ROW:
   n:=C.sqlite3_column_bytes(stmt,0)
   result=append(result,C.GoBytes(unsafe.Pointer(C.sqlite3_column_text(stmt,0)),n))
  default:return nil,errors.New("database read failed")
  }
 }
}
func sqlValue(b []byte)string{return "CAST(X'"+hex.EncodeToString(b)+"' AS TEXT)"}
func (d *store) save(c config)error{
 b,e:=json.Marshal(c);if e!=nil{return e}
 return d.exec("INSERT INTO config VALUES(1,"+sqlValue(b)+") ON CONFLICT(id) DO UPDATE SET value=excluded.value")
}
func (d *store) load()(config,error){
 c:=config{Keys:map[string]key{},Retention:30}
 r,e:=d.rows("SELECT value FROM config WHERE id=1");if e!=nil{return c,e}
 if len(r)>0{
  if e=json.Unmarshal(r[0],&c);e!=nil{return c,e}
  if c.Keys==nil||c.Retention<1||c.Retention>3650{return c,errors.New("invalid stored configuration")}
  for _,k:=range c.Keys{if e=validateKey(k);e!=nil{return c,e}}
 }
 return c,nil
}
func (d *store) startAudit(a audit)(int64,error){
 b,e:=json.Marshal(a);if e!=nil{return 0,e}
 e=d.exec(fmt.Sprintf("INSERT INTO audit(ts,value) VALUES(%d,%s)",a.Time,sqlValue(b)))
 if e!=nil{return 0,e}
 return int64(C.sqlite3_last_insert_rowid(d.db)),nil
}
func (d *store) finishAudit(id int64,a audit)error{
 b,e:=json.Marshal(a);if e!=nil{return e}
 return d.exec(fmt.Sprintf("UPDATE audit SET value=%s WHERE id=%d",sqlValue(b),id))
}
func(d *store) prune(cutoff int64)error{
 return d.exec(fmt.Sprintf("DELETE FROM audit WHERE ts<%d OR id <= (SELECT COALESCE(MAX(id),0)-100000 FROM audit)",cutoff))
}
func(d *store) auditRows(before int64)([]json.RawMessage,error){
 where:="";if before>0{where=fmt.Sprintf(" WHERE id<%d",before)}
 r,e:=d.rows("SELECT json_set(value,'$.id',id) FROM audit"+where+" ORDER BY id DESC LIMIT 500")
 if e!=nil{return nil,e}
 out:=make([]json.RawMessage,0,len(r));for _,b:=range r{out=append(out,json.RawMessage(b))}
 return out,nil
}
