import test from "node:test";
import assert from "node:assert/strict";
import {deflateSync,gunzipSync,gzipSync,inflateSync} from "node:zlib";
import {scanner,marker} from "../redact.js";
import {cleanBody} from "../payload.js";
import {guardEdit} from "../server.js";
const cases = [
 ["API_KEY=hunter2","API_KEY="+marker],
 ["log: DB_PASSWORD='a b'", "log: DB_PASSWORD='"+marker+"'"],
 ['{"clientSecret":"tiny"}','{"clientSecret":"[REDACTED]"}'],
 ["API_KEY=${MY_KEY}", "API_KEY=${MY_KEY}"],
 ["Authorization: Bearer abc.def","Authorization: Bearer "+marker],
 ["postgres://alice:hunter2@db/app","postgres://alice:[REDACTED]@db/app"],
 ["1: -----BEGIN CERTIFICATE-----\n2: YWJjZA==\n3: -----END CERTIFICATE-----\n4: fine","1: [REDACTED]\n4: fine"],
 ["-----BEGIN PRIVATE KEY-----\nYWJjZA==\nINFO next record","[REDACTED]\nINFO next record"],
 ["-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: mock\n\nYWJjZA==\n-----END PGP PUBLIC KEY BLOCK-----",marker],
 ["-----BEGIN CERTIFICATE REQUEST-----\nYWJjZA==\n-----END CERTIFICATE REQUEST-----",marker],
 ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA comment",marker],
 ["0fddbc738b14e6784945cae03b3d01ab",marker],
 ["API_KEY=[REDACTED]","API_KEY=[REDACTED]"],
 ["/home/coder/external/ai-container/README.md", "/home/coder/external/ai-container/README.md"],
 ["### Basic " + "usage", "### Basic " + "usage"],
 ["/home/coder/external/ai-container/tests/hiddentest.py", "/home/coder/external/ai-container/tests/hiddentest.py"],
 ["Authorization: Basic " + "dXNlcjpwYXNz", "Authorization: Basic " + marker],
];
for (const [source,expected] of cases) test(source.slice(0,35),()=>assert.equal(scanner().text(source),expected));
test("base64 images survive",()=>{
 const b64=Buffer.from([0x89,0x50,0x4e,0x47, ...Array.from({length:300},(_,i)=>(i*37)%256)]).toString("base64");
 const url="data:image/png;base64,"+b64;
 assert.equal(scanner().text(b64),b64);
 assert.equal(scanner().text("![shot]("+url+")"),"![shot]("+url+")");
 const {raw}=cleanBody(JSON.stringify({messages:[{role:"tool",content:{output:{data:b64}}}]}));
 assert.ok(raw.includes(b64));
});
test("split text, tool arguments, and protocol identifiers",()=>{
 const id="call_3rK8z7JoP9hXS42gzYbQ0T78";
 const {raw}=cleanBody(JSON.stringify({messages:[{role:"user",content:[{type:"text",text:"API_"},{type:"text",text:"KEY=hunter2"}]},
 {role:"assistant",tool_calls:[{id,function:{name:"foo",arguments:'{"apiKey":"tiny"}'}}]}]}));
 assert.ok(!raw.includes("hunter2") && !raw.includes("tiny") && raw.includes(id));
});
test("guard allows unrelated changes and rejects marker writes",()=>{
 guardEdit({tool:"edit",input:{newString:"other line"}});
 for(const [tool,input] of [["write",{content:marker}],["edit",{newString:marker}],["apply_patch",{patchText:"+"+marker}]]){
   assert.throws(()=>guardEdit({tool,input}),/narrower/);
 }
});
test("refuse unknown wire formats",()=>assert.throws(()=>cleanBody('{"other":1}')));

import plugin from "../server.js";
import tui from "../tui.js";
function harness() {
  const hooks = {};
  const events = [];
  const ctx = {
    rpc:{register:async()=>({events:{emit:async(_,data)=>events.push(data)}})},
    session:{hook:async(name,fn)=>{hooks[name]=fn;}},
    tool:{hook:async(name,fn)=>{hooks[name]=fn;}}
  };
  return {hooks,events,ready:plugin.setup(ctx)};
}
test("wire hook masks residual secrets, leaves provider credentials intact",async()=>{
  const h=harness(); await h.ready;
  const request=new Request("http://localhost/v1/chat/completions", {method:"POST",headers:{
    authorization:"Bearer local-test", "content-type":"application/json"
  },body:JSON.stringify({messages:[{role:"user",content:"client_secret=tiny"}]})});
  const event={request,sessionID:"one"};
  await h.hooks["http.request"](event);
  assert.notEqual(event.request,request);
  assert.equal(event.request.headers.get("authorization"),"Bearer local-test");
  assert.equal((await event.request.json()).messages[0].content,"client_secret=[REDACTED]");
  assert.equal(h.events[0].count,1);
});
test("invalid or unsupported-encoding HTTP requests stop without leaking error context",async()=>{
  const h=harness(); await h.ready;
  for(const encoding of ["identity","zstd"]){
    const request=new Request("http://localhost",{method:"POST",headers:{
      "content-type":"application/json","content-encoding":encoding},body:'{"secret":"do-not-log"'});
    await assert.rejects(h.hooks["http.request"]({request}),{message:"Secret redaction failed; model request stopped."});
  }
});
test("gzip and deflate requests are decoded and re-encoded around scanning",async()=>{
  const h=harness(); await h.ready;
  for(const [encoding,pack,unpack] of [["gzip",gzipSync,gunzipSync],["deflate",deflateSync,inflateSync]]){
    const request=new Request("http://localhost",{method:"POST",headers:{
      "content-type":"application/json","content-encoding":encoding
    },body:pack(JSON.stringify({messages:[{role:"user",content:"API_KEY=tiny"}]}))});
    const event={request,sessionID:"one"};
    await h.hooks["http.request"](event);
    assert.equal(event.request.headers.get("content-encoding"),encoding);
    const body=JSON.parse(unpack(Buffer.from(await event.request.arrayBuffer())).toString());
    assert.equal(body.messages[0].content,"API_KEY=[REDACTED]");
  }
});
test("compressed requests without secrets pass through untouched",async()=>{
  const h=harness(); await h.ready;
  const request=new Request("http://localhost",{method:"POST",headers:{
    "content-type":"application/json","content-encoding":"gzip"
  },body:gzipSync(JSON.stringify({messages:[{role:"user",content:"hello"}]}))});
  const event={request,sessionID:"one"};
  await h.hooks["http.request"](event);
  assert.equal(event.request,request);
});
test("WebSocket response.create content and unknown frames",async()=>{
  const h=harness(); await h.ready;
  const event={sessionID:"one",frame:JSON.stringify({type:"response.create",input:"API_KEY=tiny"})};
  await h.hooks["experimental.ws.send"](event);
  assert.equal(JSON.parse(event.frame).input,"API_KEY=[REDACTED]");
  await assert.rejects(h.hooks["experimental.ws.send"]({frame:'{}'}),/request stopped/);
});
test("session notice is scoped and carries only a count",()=>{
  let callback,toast;
  tui.setup({client:{rpc:()=>({events:{on:(_,fn)=>{callback=fn;}}})},ui:{toast:{show:t=>{toast=t;}}}});
  callback({data:{sessionID:"one",count:2,stage:"context"}});
  assert.equal(toast.sessionID,"one");
  assert.match(toast.message,/Masked 2/);
});
